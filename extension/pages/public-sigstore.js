/* eslint-disable @typescript-eslint/no-unused-vars -- globals for the pages */
// The public Sigstore instance, from sigstore/root-signing's trusted_root.json.
// scripts/check-public-sigstore.mjs compares this file with upstream in CI.

// SHA-256 of the Fulcio root certificates, 2021 and 2022
const PUBLIC_SIGSTORE_ROOTS = [
  "03a38ffb1f450100c2596d1d10b900ac4d504058006dda58199576bbeb9c73d0",
  "3ba7b6cc4e95469d4d334b49cb257ad8537076fa84b0ca87ff4ecfe6a54680c1",
];

// Log ids (SHA-256 of the key) of rekor.sigstore.dev (v1) and
// log2025-1.rekor.sigstore.dev (v2)
const PUBLIC_REKOR_V1 = "wNI9atQGlz+VWfO6LRygH4QUfY/8W4RFwiT5i5WRgB0=";
const PUBLIC_REKOR_LOG_IDS = [
  PUBLIC_REKOR_V1,
  "zxGZFVvd0FEmjR8WrFwMdcAJ9vtaY/QXf44Y1wUeP6A=",
];
