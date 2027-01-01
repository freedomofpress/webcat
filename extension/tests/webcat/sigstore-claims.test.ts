import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

vi.mock("../../src/browser/permissions", () => ({
  default: {
    require: vi.fn().mockReturnValue(vi.fn()),
  },
}));

const mockVerifyArtifactPolicy = vi.fn();

vi.mock("@freedomofpress/sigstore-browser", () => {
  class PolicyError extends Error {}

  class AllOf {
    constructor(private policies: Array<{ verify: (cert: unknown) => void }>) {}

    verify(cert: unknown) {
      for (const policy of this.policies) {
        policy.verify(cert);
      }
    }
  }

  class SigstoreVerifier {
    async loadSigstoreRoot() {
      return;
    }

    async verifyArtifactPolicy(
      policy: { verify: (cert: unknown) => void },
      bundle: { cert: unknown },
    ) {
      mockVerifyArtifactPolicy(policy, bundle);
      policy.verify(bundle.cert);
      return true;
    }
  }

  return {
    AllOf,
    EXTENSION_OID_OTHERNAME: "othername-oid",
    PolicyError,
    SigstoreVerifier,
  };
});

import {
  Manifest,
  SigstoreEnrollment,
  SigstoreSignatures,
} from "../../src/webcat/interfaces/bundle";
import {
  WebcatError,
  WebcatErrorCode,
} from "../../src/webcat/interfaces/errors";
import { verifySigstoreManifest } from "../../src/webcat/validators";

function createSanCert(san: string) {
  return {
    extSubjectAltName: {
      uri: san,
      otherName: () => undefined,
    },
    extension: () => undefined,
    notBefore: new Date(),
  };
}

function createExtensionCert(oid: string, value: string) {
  return {
    extSubjectAltName: undefined,
    extension: (extOid: string) => {
      if (extOid !== oid) {
        return undefined;
      }

      return {
        value: new TextEncoder().encode(value),
        valueObj: {},
      };
    },
    notBefore: new Date(),
  };
}

function baseEnrollment(claims: Record<string, string>): SigstoreEnrollment {
  return {
    trusted_root: {
      tlogs: [{ logId: { keyId: "log" } }],
    } as unknown as SigstoreEnrollment["trusted_root"],
    max_age: 3600,
    claims,
  };
}

const manifest: Manifest = {
  version: 1,
  timestamp: "0",
  hashes: { a: "b" },
};

describe("verifySigstoreManifest claim matching", () => {
  beforeAll(() => vi.useFakeTimers({ now: new Date("2026-08-19T09:57:23Z") }));
  afterAll(() => vi.useRealTimers());

  it("matches SAN prefixes when claim is prefixed with ^", async () => {
    const enrollment = baseEnrollment({
      "2.5.29.17": "^https://github.com/example/",
    });

    const signatures = [
      { cert: createSanCert("https://github.com/example/repo") },
    ] as unknown as SigstoreSignatures;

    const result = await verifySigstoreManifest(
      enrollment,
      manifest,
      signatures,
    );

    expect(result).toBe(1787137043);
    expect(mockVerifyArtifactPolicy).toHaveBeenCalled();
  });

  it("matches extension prefixes when claim is prefixed with ^", async () => {
    const oid = "1.2.3.4";
    const enrollment = baseEnrollment({
      [oid]: "^https://issuer.example/",
    });

    const signatures = [
      { cert: createExtensionCert(oid, "https://issuer.example/value") },
    ] as unknown as SigstoreSignatures;

    const result = await verifySigstoreManifest(
      enrollment,
      manifest,
      signatures,
    );

    expect(result).toBe(1787137043);
  });

  it("returns NOT_YET_VALID when the signing certificate is from the future", async () => {
    const enrollment = baseEnrollment({
      "2.5.29.17": "https://github.com/example/repo",
    });

    const cert = createSanCert("https://github.com/example/repo");
    cert.notBefore = new Date(Date.now() + 60 * 60 * 1000);
    const signatures = [{ cert }] as unknown as SigstoreSignatures;

    const result = await verifySigstoreManifest(
      enrollment,
      manifest,
      signatures,
    );

    expect(result).toBeInstanceOf(WebcatError);
    expect((result as WebcatError).code).toBe(
      WebcatErrorCode.Manifest.NOT_YET_VALID,
    );
  });

  it("returns EXPIRED when the signing certificate is older than max_age", async () => {
    const enrollment = baseEnrollment({
      "2.5.29.17": "https://github.com/example/repo",
    });

    const cert = createSanCert("https://github.com/example/repo");
    cert.notBefore = new Date(Date.now() - 2 * enrollment.max_age * 1000);
    const signatures = [{ cert }] as unknown as SigstoreSignatures;

    const result = await verifySigstoreManifest(
      enrollment,
      manifest,
      signatures,
    );

    expect(result).toBeInstanceOf(WebcatError);
    expect((result as WebcatError).code).toBe(WebcatErrorCode.Manifest.EXPIRED);
  });

  it("reports why each bundle was rejected instead of logging it", async () => {
    const enrollment = baseEnrollment({
      "2.5.29.17": "https://github.com/example/repo",
    });
    const log = vi.spyOn(console, "log").mockImplementation(() => {});

    const signatures = [
      { cert: createSanCert("https://github.com/other/repo") },
      { cert: createSanCert("https://github.com/another/repo") },
    ] as unknown as SigstoreSignatures;

    const result = await verifySigstoreManifest(
      enrollment,
      manifest,
      signatures,
    );

    expect(result).toBeInstanceOf(WebcatError);
    expect((result as WebcatError).code).toBe(
      WebcatErrorCode.Manifest.VERIFY_FAILED,
    );
    expect((result as WebcatError).details).toEqual([
      expect.stringMatching(/^bundle 0: SAN mismatch/),
      expect.stringMatching(/^bundle 1: SAN mismatch/),
    ]);
    expect(log).not.toHaveBeenCalled();
    log.mockRestore();
  });

  it("keeps exact matching when claim is not wrapped", async () => {
    const enrollment = baseEnrollment({
      "2.5.29.17": "https://github.com/example",
    });

    const signatures = [
      { cert: createSanCert("https://github.com/example/repo") },
    ] as unknown as SigstoreSignatures;

    const result = await verifySigstoreManifest(
      enrollment,
      manifest,
      signatures,
    );

    expect(result).not.toBeNull();
  });

  it("records the identity and Fulcio extensions of the passing certificate", async () => {
    const run = "https://github.com/example/repo/actions/runs/1/attempts/1";
    const cert = {
      ...createSanCert(
        "https://github.com/example/repo/.github/workflows/r.yml@refs/heads/main",
      ),
      extension: (oid: string) =>
        oid === "1.3.6.1.4.1.57264.1.21"
          ? { value: new TextEncoder().encode(run), valueObj: {} }
          : undefined,
    };
    const provenance: Record<string, string> = {};
    const result = await verifySigstoreManifest(
      baseEnrollment({ "2.5.29.17": "^https://github.com/example/" }),
      manifest,
      [
        {
          cert,
          verificationMaterial: {
            tlogEntries: [{ logIndex: "42", logId: { keyId: "log" } }],
          },
        },
      ] as unknown as SigstoreSignatures,
      provenance,
    );
    expect(result).toBe(1787137043);
    expect(provenance).toEqual({
      "2.5.29.17":
        "https://github.com/example/repo/.github/workflows/r.yml@refs/heads/main",
      "1.3.6.1.4.1.57264.1.21": run,
      logIndex: "42",
      logId: "log",
    });
  });

  it("records the log entry from a trusted log, not the first in the bundle", async () => {
    const provenance: Record<string, string> = {};
    await verifySigstoreManifest(
      baseEnrollment({ "2.5.29.17": "^https://github.com/example/" }),
      manifest,
      [
        {
          cert: createSanCert("https://github.com/example/repo/w.yml"),
          verificationMaterial: {
            tlogEntries: [
              { logIndex: "1", logId: { keyId: "unknown" } },
              { logIndex: "42", logId: { keyId: "log" } },
            ],
          },
        },
      ] as unknown as SigstoreSignatures,
      provenance,
    );
    expect(provenance).toMatchObject({ logIndex: "42", logId: "log" });
  });
});
