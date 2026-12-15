import { afterEach, beforeEach, describe, expect, it, Mock, vi } from "vitest";

vi.mock("../../src/browser/permissions", () => ({
  default: {
    require: vi.fn().mockReturnValue(vi.fn()),
  },
}));

import {
  canonicalizeJCS,
  canonicalizeOLPC,
  sha256,
} from "@freedomofpress/crypto-browser";
import { stringToUint8Array } from "@freedomofpress/crypto-browser";
import { TrustedRoot } from "@freedomofpress/sigstore-browser";

import { defaults } from "../../src/config";
import { CacheKey } from "../../src/webcat/cache";
import { WebcatDatabase } from "../../src/webcat/db";
import {
  Bundle,
  Enrollment,
  EnrollmentTypes,
  Manifest,
  SigstoreEnrollment,
  SigstoreSignatures,
  SigsumEnrollment,
  SigsumSignatures,
} from "../../src/webcat/interfaces/bundle";
import {
  WebcatError,
  WebcatErrorCode,
} from "../../src/webcat/interfaces/errors";
import { BundleFetcher, OriginState } from "../../src/webcat/originstate";

// --- Mocks ---
vi.mock("../../src/webcat/validators", async () => {
  const actual = await vi.importActual<
    typeof import("../../src/webcat/validators")
  >("../../src/webcat/validators");
  const defaultNow = Math.floor(Date.now() / 1000);
  const witnessTimestampsFromCosignedTreeHead = vi.fn(
    async (_policy, _head) => {
      return [defaultNow - 5000, defaultNow - 100000, defaultNow - 200000];
    },
  );

  return {
    ...actual,
    validateCSP: vi.fn(async () => {}),
    witnessTimestampsFromCosignedTreeHead,
    verifySigsumManifest: vi.fn(
      async (
        enrollment: {
          signers: string[];
          threshold: number;
          max_age: number;
        },
        manifest: { timestamp?: string },
        signatures: Record<string, string>,
      ) => {
        let validCount = 0;
        for (const pubKey of Object.keys(signatures)) {
          if (enrollment.signers.includes(pubKey)) {
            validCount++;
          }
        }

        if (validCount < enrollment.threshold) {
          return new WebcatError(
            WebcatErrorCode.Manifest.THRESHOLD_UNSATISFIED,
            [String(validCount), String(enrollment.threshold)],
          );
        }

        if (!manifest.timestamp) {
          return new WebcatError(WebcatErrorCode.Manifest.TIMESTAMP_MISSING);
        }

        const timestamps = await witnessTimestampsFromCosignedTreeHead(
          new Uint8Array(),
          manifest.timestamp,
        );

        const timestamp = timestamps.sort((a, b) => a - b)[
          Math.floor((timestamps.length - 1) / 2)
        ];
        const now = Math.floor(Date.now() / 1000);

        if (now - timestamp > enrollment.max_age) {
          return new WebcatError(WebcatErrorCode.Manifest.EXPIRED, [
            String(enrollment.max_age),
            String(timestamp),
          ]);
        }

        return null;
      },
    ),
    verifySigstoreManifest: vi.fn(async () => null),
  };
});

vi.stubGlobal("fetch", vi.fn());
vi.stubGlobal("browser", { history: {} });

function makeDummyFetcher(): BundleFetcher {
  return new BundleFetcher("https://example.com", defaults);
}

// Helper: compute hash exactly as production does
async function computeEnrollmentHash(
  enrollment: Enrollment,
): Promise<Uint8Array> {
  const bytes = stringToUint8Array(canonicalizeJCS(enrollment));
  return sha256(bytes);
}

// Dummy policy & signers
const TEST_POLICY_B64URL = "c29tZS1zaWdzdW0tcG9saWN5";
const SIGNER1 = "c2lnbmVyMQ";
const SIGNER2 = "c2lnbmVyMg";
const SIGNER3 = "c2lnbmVyMw";

describe("OriginState.isRequestSent", () => {
  it("returns true when status is request_sent", () => {
    const state = new OriginState(
      {} as WebcatDatabase,
      makeDummyFetcher(),
      new Uint8Array(),
      {
        firstParty: "https://example.com",
        cookieStoreId: "firefox-default",
      },
    );
    expect(state.isRequestSent()).toBe(true);
  });

  it("returns false when status is not request_sent", () => {
    const state = new OriginState(
      {} as WebcatDatabase,
      makeDummyFetcher(),
      new Uint8Array(),
      {
        firstParty: "https://example.com",
        cookieStoreId: "firefox-default",
      },
    );
    state.status = "verified_enrollment";
    expect(state.isRequestSent()).toBe(false);
  });

  it("returns false when enrollment is set", () => {
    const state = new OriginState(
      {} as WebcatDatabase,
      makeDummyFetcher(),
      new Uint8Array(),
      {
        firstParty: "https://example.com",
        cookieStoreId: "firefox-default",
      },
    );
    state.enrollment = {} as Enrollment;
    expect(state.isRequestSent()).toBe(false);
  });

  it("returns false when manifest is set", () => {
    const state = new OriginState(
      {} as WebcatDatabase,
      makeDummyFetcher(),
      new Uint8Array(),
      {
        firstParty: "https://example.com",
        cookieStoreId: "firefox-default",
      },
    );
    state.manifest = {} as Manifest;
    expect(state.isRequestSent()).toBe(false);
  });

  it("returns false when error is set", () => {
    const state = new OriginState(
      {} as WebcatDatabase,
      makeDummyFetcher(),
      new Uint8Array(),
      {
        firstParty: "https://example.com",
        cookieStoreId: "firefox-default",
      },
    );
    state.error = {} as WebcatError;
    expect(state.isRequestSent()).toBe(false);
  });
});

//
// ─────────────────────────────────────────────
//   OriginStateInitial.verifyEnrollment
// ─────────────────────────────────────────────
//
describe("OriginState.verifyEnrollment", () => {
  let enrollment: SigsumEnrollment;
  let enrollmentHash: Uint8Array;
  let state: OriginState;
  let db: WebcatDatabase;
  const cachePartition = {
    firstParty: "https://example.com",
    cookieStoreId: "firefox-default",
  };

  beforeEach(async () => {
    enrollment = {
      type: EnrollmentTypes.Sigsum,
      policy: TEST_POLICY_B64URL,
      signers: [SIGNER1, SIGNER2, SIGNER3],
      threshold: 2,
      max_age: 360000,
      cas_url: "https://cas.example.com",
      logs: {
        log1: "https://log.example.com",
      },
    };

    enrollmentHash = await computeEnrollmentHash(enrollment);
    db = {
      getFQDNEnrollment: vi.fn(),
    } as unknown as WebcatDatabase;
    state = new OriginState(
      db,
      makeDummyFetcher(),
      enrollmentHash,
      cachePartition,
    );
  });

  it("accepts a valid enrollment that matches hash", async () => {
    await state.verifyEnrollment(enrollment);

    expect(state.isEnrollmentVerified()).toBe(true);
    expect(state.enrollment).toEqual(enrollment);
  });

  it("accepts a valid enrollment from the fetcher", async () => {
    state.fetcher.current.value = { enrollment } as Bundle;
    await state.verifyEnrollment();

    expect(state.isEnrollmentVerified()).toBe(true);
    expect(state.enrollment).toEqual(enrollment);
  });

  it("fails when enrollment hash mismatches", async () => {
    const different: SigsumEnrollment = { ...enrollment, threshold: 3 };

    await state.verifyEnrollment(different);

    expect(state.isFailed()).toBe(true);
    expect(state.error?.code).toBe(WebcatErrorCode.Enrollment.MISMATCH);
  });

  it("fails when enrollment is not canonicalizable", async () => {
    const noncanonicalizable: SigsumEnrollment = {
      ...enrollment,
      threshold: NaN,
    };

    await state.verifyEnrollment(noncanonicalizable);

    expect(state.isFailed()).toBe(true);
    expect(state.error?.code).toBe(WebcatErrorCode.Enrollment.MISMATCH);
  });

  it("fails when fetcher reports an error", async () => {
    state.fetcher.current.error = new WebcatError(
      WebcatErrorCode.Bundle.ENROLLMENT_MISSING,
    );

    await state.verifyEnrollment();

    expect(state.isFailed()).toBe(true);
    expect(state.error).toBe(state.fetcher.current.error);
  });

  it("throws when no enrollment is available", async () => {
    await expect(state.verifyEnrollment()).rejects.toThrow(
      "verifyEnrollment called before fetcher is ready",
    );
  });

  it("falls back to previous enrollment when the current one is a mismatch", async () => {
    state.fetcher.current.value = {
      enrollment: { ...enrollment, threshold: 3 },
    } as Bundle;
    state.fetcher.previous.value = { enrollment } as Bundle;

    await state.verifyEnrollment();

    expect(state.isEnrollmentVerified()).toBe(true);
    expect(state.enrollment).toBe(enrollment);
  });

  it("fails when the fallback enrollment is a mismatch", async () => {
    state.fetcher.current.value = {
      enrollment: { ...enrollment, threshold: 3 },
    } as Bundle;
    state.fetcher.previous.value = {
      enrollment: { ...enrollment, threshold: 3 },
    } as Bundle;

    await state.verifyEnrollment();

    expect(state.isFailed()).toBe(true);
    expect(state.error?.code).toBe(WebcatErrorCode.Enrollment.MISMATCH);
  });

  it("fails on invalid enrollment type", async () => {
    enrollment = { ...enrollment, type: "custom" as EnrollmentTypes.Sigsum };
    enrollmentHash = await computeEnrollmentHash(enrollment);
    state = new OriginState(
      db,
      makeDummyFetcher(),
      enrollmentHash,
      cachePartition,
    );

    await state.verifyEnrollment(enrollment);

    expect(state.isFailed()).toBe(true);
    expect(state.error?.code).toBe(WebcatErrorCode.Enrollment.TYPE_INVALID);
  });

  // Enrollments hash under RFC 8785 with or without enrollment_schema.
  const hashWith = async (
    encode: (e: object) => string,
    e: SigsumEnrollment,
  ): Promise<Uint8Array> => sha256(stringToUint8Array(encode(e)));

  it("accepts a legacy enrollment committed under RFC 8785", async () => {
    const legacy = {
      ...enrollment,
      logs: { log1: "https://log.example.com\n" },
    };
    const legacyState = new OriginState(
      db,
      makeDummyFetcher(),
      await hashWith(canonicalizeJCS, legacy),
      cachePartition,
    );

    await legacyState.verifyEnrollment(legacy);

    expect(legacyState.isEnrollmentVerified()).toBe(true);
  });

  it("rejects an enrollment older than the configured minimum schema", async () => {
    const fetcher = new BundleFetcher("https://example.com", {
      ...defaults,
      minEnrollmentSchema: 1,
    });
    const minState = new OriginState(
      db,
      fetcher,
      await hashWith(canonicalizeJCS, enrollment),
      cachePartition,
    );

    await minState.verifyEnrollment(enrollment);

    expect(minState.error?.code).toBe(
      WebcatErrorCode.Enrollment.SCHEMA_DEPRECATED,
    );
  });

  it("rejects an enrollment committed under OLPC canonical JSON", async () => {
    const { cas_url: _, ...rest } = enrollment;
    const versioned: SigsumEnrollment = {
      ...rest,
      enrollment_schema: 1,
      logs: { log1: "https://log.example.com\n" },
    };
    const versionedState = new OriginState(
      db,
      makeDummyFetcher(),
      await hashWith(canonicalizeOLPC, versioned),
      cachePartition,
    );

    await versionedState.verifyEnrollment(versioned);

    expect(versionedState.error?.code).toBe(
      WebcatErrorCode.Enrollment.MISMATCH,
    );
  });

  it("fails when signers is not an array", async () => {
    // eslint-disable-next-line
    const mutated = { ...enrollment, signers: null as any };

    const mutatedHash = await computeEnrollmentHash(mutated);
    const mutatedState = new OriginState(
      db,
      makeDummyFetcher(),
      mutatedHash,
      cachePartition,
    );

    await mutatedState.verifyEnrollment(mutated);

    expect(mutatedState.isFailed()).toBe(true);
    expect(mutatedState.error?.code).toBe(
      WebcatErrorCode.Enrollment.SIGNERS_MALFORMED,
    );
  });

  it("fails when signers is empty", async () => {
    const mutated = { ...enrollment, signers: [] };

    const mutatedHash = await computeEnrollmentHash(mutated);
    const mutatedState = new OriginState(
      db,
      makeDummyFetcher(),
      mutatedHash,
      cachePartition,
    );

    await mutatedState.verifyEnrollment(mutated);

    expect(mutatedState.isFailed()).toBe(true);
    expect(mutatedState.error?.code).toBe(
      WebcatErrorCode.Enrollment.SIGNERS_EMPTY,
    );
  });

  it("fails when threshold <= 0", async () => {
    const mutated = { ...enrollment, threshold: 0 };

    const mutatedHash = await computeEnrollmentHash(mutated);
    const mutatedState = new OriginState(
      db,
      makeDummyFetcher(),
      mutatedHash,
      cachePartition,
    );

    await mutatedState.verifyEnrollment(mutated);

    expect(mutatedState.isFailed()).toBe(true);
    expect(mutatedState.error?.code).toBe(
      WebcatErrorCode.Enrollment.THRESHOLD_MALFORMED,
    );
  });

  it("fails when threshold > signers length", async () => {
    const mutated = { ...enrollment, threshold: 10 };

    const mutatedHash = await computeEnrollmentHash(mutated);
    const mutatedState = new OriginState(
      db,
      makeDummyFetcher(),
      mutatedHash,
      cachePartition,
    );

    await mutatedState.verifyEnrollment(mutated);

    expect(mutatedState.isFailed()).toBe(true);
    expect(mutatedState.error?.code).toBe(
      WebcatErrorCode.Enrollment.THRESHOLD_IMPOSSIBLE,
    );
  });

  it("accepts a delegation that matches the enrollment hash", async () => {
    vi.mocked(db.getFQDNEnrollment).mockResolvedValueOnce(enrollmentHash);
    await state.verifyEnrollment(enrollment, "example.com");

    expect(state.isEnrollmentVerified()).toBe(true);
    expect(state.enrollment).toEqual(enrollment);
    expect(state.delegation).toEqual("example.com");
  });

  it("rejects a delegation that doesn't match the enrollment hash", async () => {
    vi.mocked(db.getFQDNEnrollment).mockResolvedValueOnce(new Uint8Array());
    await state.verifyEnrollment(enrollment, "example.com");

    expect(state.isEnrollmentVerified()).toBe(true);
    expect(state.enrollment).toEqual(enrollment);
    expect(state.delegation).toBeUndefined();
  });
});

//
// ─────────────────────────────────────────────
//   OriginState.verifyEnrollment (sigstore)
// ─────────────────────────────────────────────
//
describe("OriginState.verifyEnrollment (sigstore)", () => {
  let enrollment: SigstoreEnrollment;
  let enrollmentHash: Uint8Array;
  let state: OriginState;
  let db: WebcatDatabase;
  const trustedRoot = {} as unknown as SigstoreEnrollment["trusted_root"];
  const cachePartition = {
    firstParty: "https://example.com",
    cookieStoreId: "firefox-default",
  };

  beforeEach(async () => {
    enrollment = {
      type: EnrollmentTypes.Sigstore,
      trusted_root: trustedRoot,
      claims: {
        "2.5.29.17": "https://github.com/example/repo",
      },
      max_age: 3600,
    };

    enrollmentHash = await computeEnrollmentHash(enrollment);
    db = {} as WebcatDatabase;
    state = new OriginState(
      db,
      makeDummyFetcher(),
      enrollmentHash,
      cachePartition,
    );
  });

  it("accepts a valid sigstore enrollment that matches hash", async () => {
    await state.verifyEnrollment(enrollment);

    expect(state.isEnrollmentVerified()).toBe(true);
    expect(state.enrollment).toEqual(enrollment);
  });

  it("fails when trusted_root is missing", async () => {
    const mutated: SigstoreEnrollment = {
      ...enrollment,
      trusted_root: null as unknown as TrustedRoot,
    };

    const mutatedHash = await computeEnrollmentHash(mutated);
    const mutatedState = new OriginState(
      db,
      makeDummyFetcher(),
      mutatedHash,
      cachePartition,
    );

    await mutatedState.verifyEnrollment(mutated);

    expect(mutatedState.isFailed()).toBe(true);
    expect(mutatedState.error?.code).toBe(
      WebcatErrorCode.Enrollment.TRUSTED_ROOT_MISSING,
    );
  });

  it("fails when claims is empty", async () => {
    const mutated: Enrollment = {
      type: EnrollmentTypes.Sigstore,
      trusted_root: trustedRoot,
      claims: {},
      max_age: 3600,
    };

    const mutatedHash = await computeEnrollmentHash(mutated);
    const mutatedState = new OriginState(
      db,
      makeDummyFetcher(),
      mutatedHash,
      cachePartition,
    );

    await mutatedState.verifyEnrollment(mutated);

    expect(mutatedState.isFailed()).toBe(true);
    expect(mutatedState.error?.code).toBe(
      WebcatErrorCode.Enrollment.CLAIMS_EMPTY,
    );
  });
});

//
// ─────────────────────────────────────────────
//   OriginState.verifyManifest
// ─────────────────────────────────────────────
//
describe("OriginState.verifyManifest", () => {
  let enrollment: Enrollment;
  let enrollmentHash: Uint8Array;
  let state: OriginState;
  let db: WebcatDatabase;
  const cachePartition = {
    firstParty: "https://example.com",
    cookieStoreId: "firefox-default",
  };

  const defaultCSP =
    "default-src 'none'; script-src 'self'; style-src 'self'; object-src 'none'";

  let manifest: Manifest;
  let signatures: SigsumSignatures;

  beforeEach(async () => {
    enrollment = {
      type: EnrollmentTypes.Sigsum,
      policy: TEST_POLICY_B64URL,
      signers: [SIGNER1, SIGNER2, SIGNER3],
      threshold: 2,
      max_age: 360000,
      cas_url: "https://cas.example.com",
      logs: {
        log1: "https://log.example.com",
      },
    };

    enrollmentHash = await computeEnrollmentHash(enrollment);
    db = {} as WebcatDatabase;
    state = new OriginState(
      db,
      makeDummyFetcher(),
      enrollmentHash,
      cachePartition,
    );

    await state.verifyEnrollment(enrollment);

    manifest = {
      app: "test-app",
      version: "1.0.0",
      default_csp: defaultCSP,
      extra_csp: {},
      default_index: "index.html",
      default_fallback: "/index.html",
      timestamp: new Date().toISOString(),
      files: {
        "/index.html": "hash1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      },
      wasm: [],
    };

    signatures = {
      [SIGNER1]: "signature1",
      [SIGNER2]: "signature2",
    };
  });

  it("accepts a valid manifest", async () => {
    await state.verifyManifest(manifest, signatures);

    expect(state.isManifestVerified()).toBe(true);
    expect(state.manifest).toEqual(manifest);
  });

  it("throws when called before verifyEnrollment", async () => {
    state.status = "request_sent";
    state.enrollment = undefined;

    await expect(state.verifyManifest(manifest, signatures)).rejects.toThrow(
      "verifyManifest called before verifyEnrollment",
    );
  });

  it("accepts a valid manifest from the bundle", async () => {
    state.status = "request_sent";
    state.enrollment = undefined;
    state.fetcher.current.value = {
      enrollment,
      manifest,
      signatures,
    };

    await state.verifyEnrollment();
    await state.verifyManifest();

    expect(state.isManifestVerified()).toBe(true);
    expect(state.manifest).toEqual(manifest);
  });

  it("fails when no manifest is available", async () => {
    await state.verifyManifest();

    expect(state.isFailed()).toBe(true);
    expect(state.error?.code).toBe(WebcatErrorCode.Bundle.MANIFEST_MISSING);
  });

  it("fails when not enough signatures", async () => {
    const tooFew: SigsumSignatures = { [SIGNER1]: "signature1" };

    await state.verifyManifest(manifest, tooFew);

    expect(state.isFailed()).toBe(true);
    expect(state.error?.code).toBe(
      WebcatErrorCode.Manifest.THRESHOLD_UNSATISFIED,
    );
  });

  it("fails when files list empty", async () => {
    const emptyFiles = { ...manifest, files: {} };

    await state.verifyManifest(emptyFiles, signatures);

    expect(state.isFailed()).toBe(true);
    expect(state.error?.code).toBe(WebcatErrorCode.Manifest.FILES_MISSING);
  });

  it("fails when default_csp missing", async () => {
    const badManifest = { ...manifest, default_csp: "" };

    await state.verifyManifest(badManifest, signatures);

    expect(state.isFailed()).toBe(true);
    expect(state.error?.code).toBe(
      WebcatErrorCode.Manifest.DEFAULT_CSP_MISSING,
    );
  });

  it("fails when fallback_hashes is malformed", async () => {
    // fallback_hashes exists from manifest_schema 1 on, without the legacy fields.
    const {
      app: _app,
      default_index: _i,
      default_fallback: _f,
      ...rest
    } = manifest;
    const badManifest = {
      ...rest,
      manifest_schema: 1 as const,
      fallback_hashes: ["/missing.html"],
    };

    await state.verifyManifest(badManifest, signatures);

    expect(state.isFailed()).toBe(true);
    expect(state.error?.code).toBe(
      WebcatErrorCode.Manifest.FALLBACK_HASHES_MALFORMED,
    );
  });

  it("rewrites legacy default_index and default_fallback", async () => {
    const legacy = {
      ...manifest,
      default_index: "index.html",
      default_fallback: "/404.html",
      files: {
        "/index.html": "hash1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "/docs/index.html": "hash2_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "/404.html": "hash3_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      },
    };

    await state.verifyManifest(legacy, signatures);

    expect(state.isManifestVerified()).toBe(true);
    expect(state.manifest?.files["/"]).toBe(legacy.files["/index.html"]);
    expect(state.manifest?.files["/docs/"]).toBe(
      legacy.files["/docs/index.html"],
    );
    expect(state.manifest?.fallback_hashes).toEqual([
      legacy.files["/404.html"],
    ]);
  });

  it("fails when version missing", async () => {
    const badManifest = { ...manifest };
    // @ts-expect-error simulate missing version
    delete badManifest.version;

    await state.verifyManifest(badManifest, signatures);

    expect(state.error?.code).toBe(WebcatErrorCode.Manifest.VERSION_MISSING);
  });

  it("fails when wasm missing", async () => {
    const badManifest = { ...manifest };
    // @ts-expect-error simulate missing wasm
    delete badManifest.wasm;

    await state.verifyManifest(badManifest, signatures);

    expect(state.isFailed()).toBe(true);
    expect(state.error?.code).toBe(WebcatErrorCode.Manifest.WASM_MISSING);
  });

  it("fails when expired", async () => {
    const validators = await import("../../src/webcat/validators");
    const mock = validators.witnessTimestampsFromCosignedTreeHead as Mock;

    // Force timestamps extremely old, for this call only
    mock.mockResolvedValueOnce([10, 20, 30]);

    await state.verifyManifest(manifest, signatures);

    expect(state.isFailed()).toBe(true);
    expect(state.error?.code).toBe(WebcatErrorCode.Manifest.EXPIRED);
  });

  it("fails on invalid enrollment type", async () => {
    enrollment.type = "custom" as EnrollmentTypes;
    await state.verifyManifest(manifest, signatures);

    expect(state.isFailed()).toBe(true);
    expect(state.error?.code).toBe(WebcatErrorCode.Enrollment.TYPE_INVALID);
  });

  it("fails on invalid default CSP", async () => {
    const validators = await import("../../src/webcat/validators");
    const mock = validators.validateCSP as Mock;
    mock.mockThrowOnce(new Error());

    await state.verifyManifest(manifest, signatures);

    expect(state.isFailed()).toBe(true);
    expect(state.error?.code).toBe(
      WebcatErrorCode.Manifest.DEFAULT_CSP_INVALID,
    );
  });

  it("fails on invalid extra CSP", async () => {
    const validators = await import("../../src/webcat/validators");
    const mock = validators.validateCSP as Mock;
    mock.mockReturnValueOnce(undefined).mockThrowOnce(new Error());

    manifest.extra_csp["/path"] = "not a csp";
    await state.verifyManifest(manifest, signatures);

    expect(state.isFailed()).toBe(true);
    expect(state.error?.code).toBe(WebcatErrorCode.Manifest.EXTRA_CSP_INVALID);
  });

  it("fails on malformed extra CSP object", async () => {
    manifest.extra_csp = Object.create({ "/path": "not a csp" });
    await state.verifyManifest(manifest, signatures);

    expect(state.isFailed()).toBe(true);
    expect(state.error?.code).toBe(
      WebcatErrorCode.Manifest.EXTRA_CSP_MALFORMED,
    );
  });

  describe("verifyBaseline", () => {
    type Seen = { version: string; hash: string };
    const areas: Record<string, Record<string, Seen>> = {};
    const baselines = {
      get: async (k: string, a = "local") => areas[a]?.[k],
      set: async (items: Record<string, Seen>, a = "local") =>
        Object.assign((areas[a] ??= {}), items),
    };
    const key = (
      cookieStoreId = "firefox-default",
      firstParty = cachePartition.firstParty,
    ) =>
      CacheKey("example.com", { ...cachePartition, firstParty, cookieStoreId });
    const verified = async (
      cookieStoreId = "firefox-default",
      firstParty = cachePartition.firstParty,
    ) => {
      const s = new OriginState(db, makeDummyFetcher(), enrollmentHash, {
        ...cachePartition,
        cookieStoreId,
        firstParty,
      });
      await s.verifyEnrollment(enrollment);
      await s.verifyManifest(structuredClone(manifest), signatures);
      await s.verifyBaseline("example.com");
      return s;
    };

    beforeEach(() => {
      Object.assign(db, { baselines });
      for (const a in areas) delete areas[a];
    });

    it("records the first manifest and accepts it again", async () => {
      const first = await verified();
      expect(areas.local[key()]).toEqual({
        version: "1.0.0",
        hash: first.manifestHash,
      });
      expect((await verified()).isManifestVerified()).toBe(true);
    });

    it("rejects a lower version", async () => {
      areas.local = { [key()]: { version: "1.0.1", hash: "x" } };
      const s = await verified();
      expect(s.error?.code).toBe(WebcatErrorCode.Baseline.DOWNGRADE);
    });

    it("rejects another manifest under a seen version", async () => {
      areas.local = { [key()]: { version: "v1.0.0", hash: "x" } };
      const s = await verified();
      expect(s.error?.code).toBe(WebcatErrorCode.Baseline.FORK);
    });

    it("replaces the baseline with a newer version", async () => {
      areas.local = { [key()]: { version: "0.9.0", hash: "x" } };
      const s = await verified();
      expect(areas.local[key()]).toEqual({
        version: "1.0.0",
        hash: s.manifestHash,
      });
    });

    it("shares nothing across first parties or containers", async () => {
      areas.local = { [key()]: { version: "1.0.1", hash: "x" } };
      const other = "https://other.example";
      expect((await verified(undefined, other)).isManifestVerified()).toBe(
        true,
      );
      expect((await verified("firefox-container-2")).isManifestVerified()).toBe(
        true,
      );
      expect(Object.keys(areas.local).sort()).toEqual(
        [key(), key(undefined, other), key("firefox-container-2")].sort(),
      );
    });

    it("uses only the session area without the history API", async () => {
      vi.stubGlobal("browser", {});
      try {
        const s = await verified();
        expect(areas.local).toBeUndefined();
        expect(areas.session[key()].hash).toBe(s.manifestHash);
      } finally {
        vi.stubGlobal("browser", { history: {} });
      }
    });

    it("neither reads nor writes the local area in private windows", async () => {
      areas.local = { [key()]: { version: "1.0.1", hash: "x" } };
      const s = await verified("firefox-private");
      expect(s.isManifestVerified()).toBe(true);
      expect(Object.keys(areas.local)).toEqual([key()]);
      expect(areas.session[key("firefox-private")].hash).toBe(s.manifestHash);
      areas.session[key("firefox-private")].version = "1.0.1";
      expect((await verified("firefox-private")).error?.code).toBe(
        WebcatErrorCode.Baseline.DOWNGRADE,
      );
    });
  });
});

//
// ─────────────────────────────────────────────
//   OriginState.verifyManifest (sigstore)
// ─────────────────────────────────────────────
//
describe("OriginState.verifyManifest (sigstore)", () => {
  let enrollment: Enrollment;
  let enrollmentHash: Uint8Array;
  let state: OriginState;
  let manifest: Manifest;
  let signatures: SigstoreSignatures;
  let db: WebcatDatabase;
  const trustedRoot = {} as unknown as SigstoreEnrollment["trusted_root"];
  const cachePartition = {
    firstParty: "https://example.com",
    cookieStoreId: "firefox-default",
  };

  const defaultCSP =
    "default-src 'none'; script-src 'self'; style-src 'self'; object-src 'none'";

  beforeEach(async () => {
    enrollment = {
      type: EnrollmentTypes.Sigstore,
      trusted_root: trustedRoot,
      claims: {
        "2.5.29.17": "https://github.com/example/repo",
      },
      max_age: 3600,
    };

    enrollmentHash = await computeEnrollmentHash(enrollment);
    db = {} as WebcatDatabase;
    state = new OriginState(
      db,
      makeDummyFetcher(),
      enrollmentHash,
      cachePartition,
    );

    await state.verifyEnrollment(enrollment);

    manifest = {
      app: "test-app",
      version: "1.0.0",
      default_csp: defaultCSP,
      extra_csp: {},
      files: {
        "/index.html": "hash1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "/index.html.br": "hash2_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "/index.html.gz": "hash3_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "/index.html.zst": "hash4_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "/index.html.xz": "hash5_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "/index.html.bz2": "hash6_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "/index.html.lz4": "hash7_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      },
      wasm: [],
    };

    signatures = [{} as SigstoreSignatures[number]];
  });

  it("accepts a valid sigstore manifest", async () => {
    await state.verifyManifest(manifest, signatures);

    expect(state.isManifestVerified()).toBe(true);
    expect(state.manifest).toEqual(manifest);
  });

  it("fails when sigstore verification fails", async () => {
    const validators = await import("../../src/webcat/validators");
    const mock = validators.verifySigstoreManifest as Mock;

    mock.mockResolvedValueOnce(
      new WebcatError(WebcatErrorCode.Manifest.VERIFY_FAILED),
    );

    await state.verifyManifest(manifest, signatures);

    expect(state.isFailed()).toBe(true);
    expect(state.error?.code).toBe(WebcatErrorCode.Manifest.VERIFY_FAILED);
  });
});

//
// ─────────────────────────────────────────────
//   OriginStateVerifiedManifest.verifyCSP
// ─────────────────────────────────────────────
//
describe("OriginStateVerifiedManifest.verifyCSP", () => {
  let enrollment: Enrollment;
  let enrollmentHash: Uint8Array;
  let state: OriginState;
  let db: WebcatDatabase;

  const cachePartition = {
    firstParty: "https://example.com",
    cookieStoreId: "firefox-default",
  };
  const defaultCSP =
    "default-src 'none'; script-src 'self'; style-src 'self'; object-src 'none'";

  beforeEach(async () => {
    enrollment = {
      type: EnrollmentTypes.Sigsum,
      policy: TEST_POLICY_B64URL,
      signers: [SIGNER1, SIGNER2],
      threshold: 1,
      max_age: 360000,
      cas_url: "https://cas.example.com",
      logs: {
        log1: "https://log.example.com",
      },
    };

    enrollmentHash = await computeEnrollmentHash(enrollment);
    db = {} as WebcatDatabase;
    state = new OriginState(
      db,
      makeDummyFetcher(),
      enrollmentHash,
      cachePartition,
    );

    await state.verifyEnrollment(enrollment);

    const manifest: Manifest = {
      manifest_schema: 1,
      version: "1.0.0",
      default_csp: defaultCSP,
      extra_csp: {
        "/admin": "default-src 'none'; script-src 'self' 'unsafe-inline';",
      },
      fallback_hashes: ["hash1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
      timestamp: new Date().toISOString(),
      files: {
        "/index.html": "hash1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "/admin/index.html": "hash2_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      },
      wasm: [],
    };

    await state.verifyManifest(manifest, {
      [SIGNER1]: "signature1",
      [SIGNER2]: "signature2",
    });
  });

  it("matches default CSP for /", () => {
    expect(state.verifyCSP(defaultCSP, "/")).toBe(true);
  });

  it("matches extra CSP for exact path", () => {
    const csp = "default-src 'none'; script-src 'self' 'unsafe-inline';";
    expect(state.verifyCSP(csp, "/admin")).toBe(true);
  });

  it("matches extra CSP for prefix match", () => {
    const csp = "default-src 'none'; script-src 'self' 'unsafe-inline';";
    expect(state.verifyCSP(csp, "/admin/index.html")).toBe(true);
  });

  it("falls back to default CSP", () => {
    expect(state.verifyCSP(defaultCSP, "/other")).toBe(true);
  });

  it("returns false for incorrect CSP", () => {
    const badCsp = "default-src 'self'; script-src 'self';";
    expect(state.verifyCSP(badCsp, "/")).toBe(false);
  });

  it("throws when called before verifyManifest", () => {
    state.status = "verified_enrollment";
    state.manifest = undefined;
    state.validUntil = undefined;
    expect(() => state.verifyCSP(defaultCSP, "/")).toThrow(
      "verifyCSP called before verifyManifest",
    );
  });
});

describe("OriginState.toPOJO", () => {
  let enrollment: Enrollment;
  let enrollmentHash: Uint8Array;
  let state: OriginState;
  let db: WebcatDatabase;

  const cachePartition = {
    firstParty: "https://example.com",
    cookieStoreId: "firefox-default",
  };
  const defaultCSP =
    "default-src 'none'; script-src 'self'; style-src 'self'; object-src 'none'";

  beforeEach(async () => {
    enrollment = {
      type: EnrollmentTypes.Sigsum,
      policy: TEST_POLICY_B64URL,
      signers: [SIGNER1, SIGNER2],
      threshold: 1,
      max_age: 360000,
      cas_url: "https://cas.example.com",
      logs: {
        log1: "https://log.example.com",
      },
    };

    enrollmentHash = await computeEnrollmentHash(enrollment);
    db = {} as WebcatDatabase;
    state = new OriginState(
      db,
      makeDummyFetcher(),
      enrollmentHash,
      cachePartition,
    );

    await state.verifyEnrollment(enrollment);

    const manifest: Manifest = {
      manifest_schema: 1,
      version: "1.0.0",
      default_csp: defaultCSP,
      extra_csp: {
        "/admin": "default-src 'none'; script-src 'self' 'unsafe-inline';",
      },
      fallback_hashes: ["hash1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
      timestamp: new Date().toISOString(),
      files: {
        "/index.html": "hash1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "/admin/index.html": "hash2_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      },
      wasm: [],
    };

    await state.verifyManifest(manifest, {
      [SIGNER1]: "signature1",
      [SIGNER2]: "signature2",
    });
  });

  it("round-trips", () => {
    const pojo = state.toPOJO();
    const json = JSON.stringify(pojo);
    const other = OriginState.fromPOJO(JSON.parse(json));
    expect(other).not.toBe(state);
    expect(other.isManifestVerified()).toBe(true);
    expect(other.manifest).toStrictEqual(state.manifest);
  });

  it("throws when called before verifyManifest", () => {
    state.status = "verified_enrollment";
    state.manifest = undefined;
    state.validUntil = undefined;
    expect(() => state.toPOJO()).toThrow(
      "cannot serialize OriginState before verifying the manifest",
    );
  });

  it("throws when restoring from invalid state", () => {
    const pojo = state.toPOJO();
    pojo.status = "verified_enrollment" as typeof pojo.status;
    expect(() => OriginState.fromPOJO(pojo)).toThrow(
      "cannot deserialize an unverified OriginState",
    );
  });
});

describe("BundleFetcher", () => {
  function mockFetch(bundle: null | string | Error, status = 200) {
    vi.mocked(fetch).mockImplementation(async (url: string | URL | Request) => {
      if (url.toString().endsWith(defaults.bundlePath)) {
        if (bundle instanceof Error) {
          throw bundle;
        }
        return new Response(bundle, { status });
      } else {
        return new Response(
          JSON.stringify({
            enrollment: {},
            manifest: {},
            signatures: {},
          }),
        );
      }
    });
  }

  afterEach(() => {
    vi.mocked(fetch).mockReset();
    Reflect.deleteProperty(browser, "torIsolation");
  });

  it("uses ordinary no-store fetch without Tor isolation", async () => {
    mockFetch(null, 404);
    await makeDummyFetcher().awaitAll();
    for (const path of [defaults.bundlePath, defaults.bundlePrevPath]) {
      expect(fetch).toHaveBeenCalledWith(`https://example.com${path}`, {
        cache: "no-store",
      });
    }
  });

  it.each([
    ["firefox-default", 0],
    ["firefox-private", 0],
    ["firefox-container-17", 17],
  ])(
    "fetches both bundles on the initiating circuit for %s",
    async (cookieStoreId, id) => {
      const fetchIsolated = vi.fn(async () =>
        Response.json({
          enrollment: {},
          manifest: {},
          signatures: {},
        }),
      );
      Object.assign(browser, { torIsolation: { fetchIsolated } });
      const fetcher = new BundleFetcher("https://example.com", defaults, {
        firstPartyDomain: "embedder.org",
        cookieStoreId,
      });
      await fetcher.awaitAll();

      expect(fetch).not.toHaveBeenCalled();
      expect(fetchIsolated).toHaveBeenCalledTimes(2);
      for (const path of [defaults.bundlePath, defaults.bundlePrevPath]) {
        expect(fetchIsolated).toHaveBeenCalledWith(
          `https://example.com${path}`,
          "embedder.org",
          id,
          { cache: "no-store" },
        );
      }
      expect(fetcher.current.value).toBeDefined();
      expect(fetcher.previous.value).toBeDefined();
    },
  );

  it.each([undefined, "", "embedder.org"])(
    "never falls back to ordinary fetch if isolation fails for domain %s",
    async (firstPartyDomain) => {
      const fetchIsolated = vi.fn().mockRejectedValue(new Error("not allowed"));
      Object.assign(browser, { torIsolation: { fetchIsolated } });
      const fetcher = new BundleFetcher("https://example.com", defaults, {
        firstPartyDomain,
      });
      await fetcher.awaitAll();

      expect(fetchIsolated).toHaveBeenCalledTimes(firstPartyDomain ? 2 : 0);
      expect(fetch).not.toHaveBeenCalled();
      expect(fetcher.current.error?.code).toBe(
        WebcatErrorCode.Fetch.FETCH_ERROR,
      );
      expect(fetcher.previous.error?.code).toBe(
        WebcatErrorCode.Fetch.FETCH_ERROR,
      );
    },
  );

  it("should report an error when fetch fails", async () => {
    mockFetch(new TypeError());
    const fetcher = makeDummyFetcher();
    await fetcher.awaitAll();
    expect(fetcher.current.error?.code).toBe(WebcatErrorCode.Fetch.FETCH_ERROR);
    expect(fetcher.current.value).toBeUndefined();
    expect(fetcher.previous.error).toBeUndefined();
    expect(fetcher.previous.value).toBeDefined();
  });

  it("should report an error when fetch returns non-200", async () => {
    mockFetch(null, 404);
    const fetcher = makeDummyFetcher();
    await fetcher.awaitAll();
    expect(fetcher.current.error?.code).toBe(WebcatErrorCode.Fetch.FETCH_ERROR);
    expect(fetcher.current.value).toBeUndefined();
    expect(fetcher.previous.error).toBeUndefined();
    expect(fetcher.previous.value).toBeDefined();
  });

  it("should report an error when fetched JSON is invalid", async () => {
    mockFetch("x");
    const fetcher = makeDummyFetcher();
    await fetcher.awaitAll();
    expect(fetcher.current.error?.code).toBe(WebcatErrorCode.Bundle.MALFORMED);
    expect(fetcher.current.value).toBeUndefined();
    expect(fetcher.previous.error).toBeUndefined();
    expect(fetcher.previous.value).toBeDefined();
  });

  it("should report an error when fetched JSON is missing enrollment", async () => {
    mockFetch(
      JSON.stringify({
        manifest: {},
        signatures: {},
      }),
    );
    const fetcher = makeDummyFetcher();
    await fetcher.awaitAll();
    expect(fetcher.current.error?.code).toBe(
      WebcatErrorCode.Bundle.ENROLLMENT_MISSING,
    );
    expect(fetcher.current.value).toBeUndefined();
    expect(fetcher.previous.error).toBeUndefined();
    expect(fetcher.previous.value).toBeDefined();
  });

  it("should report an error when fetched JSON is missing manifest", async () => {
    mockFetch(
      JSON.stringify({
        enrollment: {},
        signatures: {},
      }),
    );
    const fetcher = makeDummyFetcher();
    await fetcher.awaitAll();
    expect(fetcher.current.error?.code).toBe(
      WebcatErrorCode.Bundle.MANIFEST_MISSING,
    );
    expect(fetcher.current.value).toBeUndefined();
    expect(fetcher.previous.error).toBeUndefined();
    expect(fetcher.previous.value).toBeDefined();
  });

  it("should report an error when fetched JSON is missing signatures", async () => {
    mockFetch(
      JSON.stringify({
        enrollment: {},
        manifest: {},
      }),
    );
    const fetcher = makeDummyFetcher();
    await fetcher.awaitAll();
    expect(fetcher.current.error?.code).toBe(
      WebcatErrorCode.Bundle.SIGNATURES_MISSING,
    );
    expect(fetcher.current.value).toBeUndefined();
    expect(fetcher.previous.error).toBeUndefined();
    expect(fetcher.previous.value).toBeDefined();
  });

  it("should fetch and parse bundles only once", async () => {
    mockFetch(new TypeError());
    const fetcher = makeDummyFetcher();
    await fetcher.awaitAll();
    const error = fetcher.current.error;
    expect(error?.code).toBe(WebcatErrorCode.Fetch.FETCH_ERROR);
    expect(fetcher.current.value).toBeUndefined();
    const bundle = fetcher.previous.value;
    expect(fetcher.previous.error).toBeUndefined();
    expect(bundle).toBeDefined();
    expect(fetch).toHaveBeenCalledTimes(2);

    await fetcher.awaitAll();
    expect(fetcher.current.error).toBe(error);
    expect(fetcher.current.value).toBeUndefined();
    expect(fetcher.previous.error).toBeUndefined();
    expect(fetcher.previous.value).toBe(bundle);
    expect(fetch).toHaveBeenCalledTimes(2);
  });
});
