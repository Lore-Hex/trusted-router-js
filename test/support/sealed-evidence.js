// What a gateway's GET /sealing-key and the trust hosts answer, all of it made
// here: an epoch with its keys, the key document, an attestation token over it,
// and a custody list. Every part takes an `edit`, so that a test can change one
// thing and leave the rest as it is.
import { createHash, createPublicKey, createPrivateKey, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { documentBinding } from "../../dist/internal/sealed-evidence.js";
import { keyId, SUITE_X25519 } from "../../dist/internal/sealed-formats.js";
import { x25519FromSeed, x25519Public } from "../../dist/internal/sealed-hpke.js";
import { NOW } from "./sealed-authority.js";

const sha = (data) => createHash("sha256").update(data).digest("hex");
const clone = (value) => JSON.parse(JSON.stringify(value));
const json = (value) => Buffer.from(JSON.stringify(value));
export const digestOf = (name) => "sha256:" + sha(name);
export const IMAGE = digestOf("the gateway's image");

export function signingPair(seed = randomBytes(32)) {
  const privateKey = createPrivateKey({
    format: "der", type: "pkcs8", key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]),
  });
  const { x } = createPublicKey(privateKey).export({ format: "jwk" });
  return { publicKey: Buffer.from(x, "base64url"), sign: (message) => sign(null, message, privateKey) };
}

const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });

/** A holder of one epoch: what it publishes, and what it can open and sign. */
export class Holder {
  constructor({ now = NOW } = {}) {
    this.now = now;
    this.recipient = x25519FromSeed(randomBytes(32));
    this.signing = signingPair();
    this.epochId = randomBytes(16).toString("hex");
    this.rsa = rsa;
    this.kid = "unit-1";
  }

  list(edit = () => {}) {
    const value = {
      schema: "tr.custody-accepted/1", plane: "gcp", issued_at: this.now - 3600, expires_at: this.now + 7 * 86_400,
      image_digests: [IMAGE, digestOf("another image")].sort(),
    };
    edit(value);
    return json(value);
  }

  document(edit = () => {}, list = this.list()) {
    const publicKey = x25519Public(this.recipient);
    const value = {
      v: 1, as_of: this.now - 60, custody_list: { issued_at: this.now - 3600, sha256: sha(list) },
      epochs: [{
        epoch_id: this.epochId, created_at: this.now - 86_400, seal_not_after: this.now + 86_400,
        open_not_after: this.now + 5 * 86_400, rule: "unit", genesis_digest: IMAGE,
        genesis_list_issued_at: this.now - 90_000,
        keys: [{ key_id: keyId(SUITE_X25519, publicKey), suite: SUITE_X25519, public_key: publicKey.toString("base64") }],
        result_signing_key: { alg: "Ed25519", public_key: this.signing.publicKey.toString("base64") },
        preferred: true,
      }],
    };
    edit(value);
    return json(value);
  }

  keySet(edit = () => {}) {
    const value = clone({ keys: [{ ...this.rsa.publicKey.export({ format: "jwk" }), kid: this.kid, alg: "RS256" }] });
    edit(value);
    return value;
  }

  claims(document) {
    return {
      iss: "https://confidentialcomputing.googleapis.com", aud: "trustedrouter-sealing-key-v1",
      iat: this.now - 60, nbf: this.now - 60, exp: this.now + 3000, eat_nonce: documentBinding(document),
      swname: "CONFIDENTIAL_SPACE", dbgstat: "disabled-since-boot", hwmodel: "GCP_INTEL_TDX",
      google_service_accounts: ["quill-workload@quill-cloud-proxy.iam.gserviceaccount.com"],
      submods: {
        confidential_space: { support_attributes: ["LATEST", "STABLE", "USABLE"] },
        gce: { project_number: "44325983244", instance_id: "1", zone: "unit" },
        container: { image_digest: IMAGE },
      },
    };
  }

  // The three parts are made and joined here, each time.
  att(document, { edit = () => {}, header = {}, key = this.rsa.privateKey, text = null } = {}) {
    const claims = this.claims(document);
    edit(claims);
    const parts = [json({ alg: "RS256", typ: "JWT", kid: this.kid, ...header }), text ?? json(claims)]
      .map((part) => Buffer.from(part).toString("base64url"));
    return [...parts, sign("RSA-SHA256", Buffer.from(parts.join(".")), key).toString("base64url")].join(".");
  }

  /** The body of a 200 answer to GET /sealing-key. */
  answer({ document = this.document(), att = this.att(document) } = {}) {
    return json({ document: document.toString("base64"), att, att_kind: "gcp-cs-jwt" });
  }
}
