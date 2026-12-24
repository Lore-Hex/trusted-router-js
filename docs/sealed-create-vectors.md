# Checking sealed create vectors

The internal encoder and reply verifier use the public Appendix C examples from
[the gateway](https://github.com/Lore-Hex/quill-cloud-proxy/tree/cb8874bbba31f19d439dd82b0dcddead96d1fed2/testdata/sealed-batches).
CI checks five pinned JSON files as data, with no package installation.
The local test uses `test/fixtures/create-wire.json`. It contains all header
cases, the single changed input for each refusal, every request's additional
data and ciphertext, and a SHA-256 digest of each complete create body.
The existing sender tests supply the X25519 randomness and plaintexts.

The reply tests use `test/fixtures/create-replies.json`. Its inputs are
`receipt-refusal-detail.json`, the public verification fields of
`epochs.json` and the matching result fields of `answers.json`.
The projection keeps the X25519 test scalars for opening details and
omits signing seeds. The receiver uses every framing example, restoring
runs of spaces immediately after the opening brace by their exact count.
It checks signatures for both result suites. Opening details requires
X25519. A signed refusal reports what one holder did. It cannot establish
that the batch was never accepted.

## The copy of the whole directory

`test/fixtures/sealed-batches/` is an exact copy of that directory, for the tests of
`client.batches`. `test/fixtures/sealed-batches.source.json` names its commit, which can
be a later one than the pin above, and the SHA-256 of each file. The tests run every case
that applies to this library, and fail for a file that differs from its digest or holds
a set that no test names. To refresh the copy, take the files of a reviewed commit, set
the commit and the digests, and give each new set a test.

`test/fixtures/signed-release/` holds a public document of the gateway with its Sigstore
bundle. Its `source.json` says where both come from.

## Checking for changes

A comparison to a pinned revision cannot detect changes made after it. In a
gateway clone with an up-to-date `origin/main`, use the revision recorded
in `create-wire.json` as `REV`. Review changes across the entire vector
directory so new files are visible too.

```sh
git log --oneline "$REV"..origin/main -- testdata/sealed-batches
git diff --name-status "$REV" origin/main -- testdata/sealed-batches
```

## Refreshing the projection

1. Choose a reviewed gateway commit. Compare the five input files and their
   accompanying format rules. Review new cases and new sets for SDK coverage.
   Where the shared sealing input has changed, check the existing X25519
   projection too. Keep its source digest in sync with the reviewed input.
2. Set the full commit in `scripts/check-sealed-create.mjs`, the
   `sealed-create-vectors` job in `.github/workflows/ci.yml` and the link
   above. Update the five SHA-256 values in the script from that commit.
3. From the SDK, with `VECTORS` pointing to that commit's
   `testdata/sealed-batches`, generate a separate copy for review.

```sh
node scripts/check-sealed-create.mjs "$VECTORS" --print > create-wire.next.json
diff -u test/fixtures/create-wire.json create-wire.next.json
node scripts/check-sealed-create.mjs "$VECTORS" --print-replies > create-replies.next.json
diff -u test/fixtures/create-replies.json create-replies.next.json
```

4. Review the changes against the gateway inputs, then replace both fixtures
   with the reviewed output. Check the counts and assertions in
   `test/sealed-create.test.js` and `test/sealed-reply.test.js`. Run the
   comparison below and `npm test`.

```sh
node scripts/check-sealed-create.mjs "$VECTORS"
```
