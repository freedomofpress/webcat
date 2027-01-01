// Compares pages/public-sigstore.js with sigstore/root-signing's trusted_root.json:
// every Fulcio root hash and Rekor log id upstream must be in the file, and
// the file must list nothing else.
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";

const UPSTREAM =
  "https://raw.githubusercontent.com/sigstore/root-signing/main/targets/trusted_root.json";
const FILE = new URL("../pages/public-sigstore.js", import.meta.url);

const root = await (await fetch(UPSTREAM)).json();
const expected = [
  ...root.certificateAuthorities.map((ca) =>
    createHash("sha256")
      .update(Buffer.from(ca.certChain.certificates.at(-1).rawBytes, "base64"))
      .digest("hex"),
  ),
  ...root.tlogs.map((tlog) => tlog.logId.keyId),
];
const file = await readFile(FILE, "utf8");
const listed = [...file.matchAll(/"([A-Za-z0-9+/]{43}=|[0-9a-f]{64})"/g)].map(
  (m) => m[1],
);
const missing = expected.filter((v) => !listed.includes(v));
const extra = listed.filter((v) => !expected.includes(v));
if (missing.length || extra.length) {
  console.error("pages/public-sigstore.js differs from upstream", {
    missing,
    extra,
  });
  process.exit(1);
}
console.log(
  `pages/public-sigstore.js matches upstream, ${expected.length} values`,
);
