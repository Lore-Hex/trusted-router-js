// A certificate authority, a certificate log and a one-leaf transparency log,
// all made in the test: signed lists for the Sigstore packages to verify, and a
// server certificate for the stand-in trust hosts.
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { createRequire } from "node:module";
import { join } from "node:path";
import { ISSUER, loadSigstore, SIGNER } from "../../dist/internal/sealed-custody.js";

export const NOW = 1_801_100_000;
const b64 = (data) => Buffer.from(data).toString("base64");
const sha = (data) => createHash("sha256").update(data).digest();
// JSON with sorted members, as both logs sign it.
export const wire = (value) => Buffer.from(JSON.stringify(value, (_, member) =>
  member && typeof member === "object" && !Array.isArray(member)
    ? Object.fromEntries(Object.entries(member).sort(([a], [b]) => (a < b ? -1 : 1))) : member));

// --- DER ---

const bytes = (...parts) => Buffer.concat(parts.map((part) => Buffer.from(part)));
function der(tag, ...parts) {
  const body = bytes(...parts);
  const size = body.length < 128 ? [body.length]
    : body.length < 256 ? [0x81, body.length] : [0x82, body.length >> 8, body.length & 255];
  return bytes([tag, ...size], body);
}
const sequence = (...parts) => der(0x30, ...parts);
const octets = (...parts) => der(0x04, ...parts);
const boolean = (value) => der(0x01, [value ? 0xff : 0]);
function oid(text) {
  const [first, second, ...rest] = text.split(".").map(Number);
  return der(0x06, [first * 40 + second], ...rest.map((arc) => {
    const digits = [arc & 127];
    for (let left = Math.floor(arc / 128); left > 0; left = Math.floor(left / 128)) digits.unshift((left & 127) | 128);
    return digits;
  }));
}
const extension = (id, critical, value) => sequence(oid(id), ...(critical ? [boolean(true)] : []), octets(value));
/** As X.509 has it: a year before 2050 has two digits, and strict verifiers take no other form. */
function time(seconds) {
  const text = new Date(seconds * 1000).toISOString().replace(/[-:T]|\.\d+/g, "");
  return text < "2050" ? der(0x17, text.slice(2)) : der(0x18, text);
}
const commonName = (name) => name ? sequence(der(0x31, sequence(oid("2.5.4.3"), der(0x0c, name)))) : sequence();
const algorithm = sequence(oid("1.2.840.10045.4.3.2")); // ECDSA with SHA-256
const sized = (data) => bytes([data.length >> 8, data.length & 255], data);

const newKey = () => generateKeyPairSync("ec", { namedCurve: "P-256" });
const spki = ({ publicKey }) => publicKey.export({ format: "der", type: "spki" });
const signed = ({ privateKey }, data) => sign("sha256", data, privateKey);
const pem = (label, data) => `-----BEGIN ${label}-----\n${b64(data).match(/.{1,64}/g).join("\n")}\n-----END ${label}-----\n`;

export class Authority {
  constructor() {
    [this.ca, this.ct, this.log] = [newKey(), newKey(), newKey()];
    this.made = new Map(); // each signing certificate, with the names in it
    this.keyId = sha(spki(this.ca)).subarray(0, 20);
    this.root = this.#certificate({
      name: "Unit test", key: this.ca, from: 946_684_800, to: 4_070_908_800, extensions: [
        extension("2.5.29.19", true, sequence(boolean(true))), extension("2.5.29.15", true, der(0x03, [1, 0x86])),
        extension("2.5.29.14", false, octets(this.keyId)),
      ],
    }).cert;
  }

  #certificate({ name, key, from, to, extensions, serial = randomBytes(8) }) {
    const tbs = sequence(der(0xa0, der(0x02, [2])), der(0x02, [1], serial), algorithm, commonName("Unit test"),
      sequence(time(from), time(to)), commonName(name), spki(key), der(0xa3, sequence(...extensions)));
    return { tbs, cert: sequence(tbs, algorithm, der(0x03, [0], signed(this.ca, tbs))) };
  }

  #leafExtensions(usage, names) {
    return [
      extension("2.5.29.19", true, sequence()), extension("2.5.29.15", true, der(0x03, [7, 0x80])),
      extension("2.5.29.37", false, sequence(oid(usage))),
      extension("2.5.29.35", false, sequence(der(0x80, this.keyId))),
      extension("2.5.29.17", true, sequence(...names)),
    ];
  }

  /** A server certificate for these host names, in PEM, and the authority that signed it. */
  server(hosts) {
    const key = newKey();
    const { cert } = this.#certificate({
      name: hosts[0], key, from: 946_684_800, to: 4_070_908_800,
      extensions: this.#leafExtensions("1.3.6.1.5.5.7.3.1", hosts.map((host) => der(0x82, host))),
    });
    return {
      cert: pem("CERTIFICATE", cert), key: key.privateKey.export({ format: "pem", type: "pkcs8" }),
      ca: pem("CERTIFICATE", this.root),
    };
  }

  /** The Sigstore trusted root, in its JSON form, that names this authority. */
  trustedRoot() {
    const logOf = (key) => ({
      baseUrl: "https://test.invalid", hashAlgorithm: "SHA2_256", logId: { keyId: b64(sha(spki(key))) },
      publicKey: { rawBytes: b64(spki(key)), keyDetails: "PKIX_ECDSA_P256_SHA_256", validFor: { start: "2000-01-01T00:00:00Z" } },
    });
    return {
      mediaType: "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
      certificateAuthorities: [{
        subject: { organization: "Unit", commonName: "Unit test" }, uri: "https://test.invalid",
        certChain: { certificates: [{ rawBytes: b64(this.root) }] }, validFor: { start: "2000-01-01T00:00:00Z" },
      }],
      tlogs: [logOf(this.log)], ctlogs: [logOf(this.ct)], timestampAuthorities: [],
    };
  }

  // A signing certificate that lasts a minute to each side of `at`, with the certificate log's timestamp in it.
  signer({ at, identity, issuer, brokenTimestamp, withTimestamp }) {
    const key = newKey();
    const parts = {
      name: "", key, from: at - 60, to: at + 60, serial: randomBytes(8),
      extensions: [...this.#leafExtensions("1.3.6.1.5.5.7.3.3", [der(0x86, identity)]),
        extension("1.3.6.1.4.1.57264.1.1", false, issuer)],
    };
    // The log signs the certificate as it is before its timestamps are added.
    const { tbs: before, cert } = this.#certificate(parts);
    if (!withTimestamp) return { key, cert };
    const stamp = Buffer.alloc(8);
    stamp.writeBigUInt64BE(BigInt(at) * 1000n);
    const covered = bytes([0, 0], stamp, [0, 1], sha(spki(this.ca)),
      [before.length >> 16, (before.length >> 8) & 255, before.length & 255], before, [0, 0]);
    const signature = signed(this.ct, brokenTimestamp ? bytes(covered, "x") : covered);
    const item = bytes([0], sha(spki(this.ct)), stamp, [0, 0, 4, 3], sized(signature));
    const stamps = extension("1.3.6.1.4.1.11129.2.4.2", false, octets(sized(sized(item))));
    return { key, ...this.#certificate({ ...parts, extensions: [...parts.extensions, stamps] }) };
  }

  /** The bundle of a list's exact bytes, as a value to change and spell out. */
  bundle(raw, options = {}) {
    const { at = NOW, signedAt = at, identity = SIGNER, issuer = ISSUER, brokenTimestamp = false,
      withTimestamp = true, brokenSignature = false, recorded = null, logged = raw } = options;
    const { key, cert } = this.signer({ at: signedAt, identity, issuer, brokenTimestamp, withTimestamp });
    const covered = brokenSignature ? bytes(raw, "x") : raw;
    this.made.set(b64(cert), { identity, issuer, covered });
    const signature = b64(signed(key, covered));
    const body = wire({
      kind: "hashedrekord", apiVersion: "0.0.1", spec: {
        signature: { content: signature, publicKey: { content: b64(pem("CERTIFICATE", recorded ?? cert)) } },
        data: { hash: { algorithm: "sha256", value: sha(logged).toString("hex") } },
      },
    });
    const logId = sha(spki(this.log));
    const root = b64(sha(bytes([0], body)));
    const note = `test.invalid\n1\n${root}\n`;
    const checkpoint = `${note}\n\u2014 test.invalid ${b64(bytes(logId.subarray(0, 4), signed(this.log, Buffer.from(note))))}\n`;
    const promise = signed(this.log, wire({ body: b64(body), integratedTime: at, logID: logId.toString("hex"), logIndex: 0 }));
    return {
      mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
      verificationMaterial: {
        certificate: { rawBytes: b64(cert) },
        tlogEntries: [{
          logIndex: "0", logId: { keyId: b64(logId) }, kindVersion: { kind: "hashedrekord", version: "0.0.1" },
          integratedTime: String(at), inclusionPromise: { signedEntryTimestamp: b64(promise) },
          inclusionProof: { logIndex: "0", rootHash: root, treeSize: "1", hashes: [], checkpoint: { envelope: checkpoint } },
          canonicalizedBody: b64(body),
        }],
      },
      messageSignature: { messageDigest: { algorithm: "SHA2_256", digest: b64(sha(raw)) }, signature },
    };
  }
}

// --- the Sigstore packages, where this machine has them ---

const beside = process.env.SIGSTORE_PACKAGES;
function find() {
  for (const file of [beside && join(beside, "resolve.js"), import.meta.url]) {
    if (!file) continue;
    try {
      const sigstore = loadSigstore(file);
      const require = createRequire(createRequire(file).resolve("@sigstore/tuf"));
      return { sigstore, TrustedRoot: require("@sigstore/protobuf-specs").TrustedRoot };
    } catch {
      // Not there. The next place is tried.
    }
  }
  return null;
}
export const installed = find();
if (beside && !installed) throw new Error("SIGSTORE_PACKAGES names no folder that holds the @sigstore packages");
/** For `test(name, needsSigstore, ...)`: says why a test does not run. */
export const needsSigstore = installed ? {} : {
  skip: "the @sigstore packages are not installed; SIGSTORE_PACKAGES can name a node_modules folder that has them",
};
/** The verifier for a trusted root in its JSON form. */
export const verifierOf = (trustedRoot) => installed.sigstore.verifierFor(installed.TrustedRoot.fromJSON(trustedRoot));

/**
 * A stand-in for the packages, for the rules around a signature, which must be
 * tested where the packages are not installed too. A bundle verifies when one of
 * the authorities that the root names made it for these bytes. As the package, it
 * reads no bundle that leaves out the digest.
 */
export const standIn = {
  bundleFromJSON(bundle) {
    if (!bundle.messageSignature.messageDigest?.digest) throw new Error("invalid bundle");
    return bundle;
  },
  toSignedEntity: (bundle, raw) => ({ bundle, raw }),
  verifierFor: (...authorities) => ({
    verify({ bundle, raw }) {
      const made = authorities.map(({ made }) => made.get(bundle.verificationMaterial.certificate.rawBytes)).find(Boolean);
      if (!made?.covered.equals(raw)) throw new Error("it does not verify");
      return { identity: { subjectAlternativeName: made.identity, extensions: { issuer: made.issuer } } };
    },
  }),
};
