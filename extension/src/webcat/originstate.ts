import {
  base64ToUint8Array,
  canonicalizeJCS,
  sha256,
  stringToUint8Array,
  uint8ArrayEqual,
  Uint8ArrayToBase64,
} from "@freedomofpress/crypto-browser";

import { CacheKey } from "./cache";
import { hasSchema } from "./canonicalize";
import {
  Bundle,
  Enrollment,
  EnrollmentTypes,
  Manifest,
  SigstoreSignatures,
  SigsumSignatures,
} from "./interfaces/bundle";
import { Database } from "./interfaces/database";
import { WebcatError, WebcatErrorCode } from "./interfaces/errors";
import {
  CachePartition,
  OriginState as IOriginState,
  OriginStateFailed,
  OriginStateObject,
  OriginStateVerifiedEnrollment,
  OriginStateVerifiedManifest,
} from "./interfaces/originstate";
import { isNewerSemver } from "./semver";
import {
  signedBytes,
  validateCSP,
  validateSigstoreEnrollment,
} from "./validators";
import {
  validateManifest,
  validateSigsumEnrollment,
  verifySigstoreManifest,
  verifySigsumManifest,
} from "./validators";

type BundleFetch = {
  promise: Promise<Response>;
  error?: WebcatError;
  value?: Bundle;
};

export type BundleFetcherConfig = {
  /** The path to `bundle.json`. */
  bundlePath: string;
  /** The path to `bundle-prev.json`. */
  bundlePrevPath: string;
  /** Oldest `enrollment_schema` accepted; 0 also accepts enrollments without the field. */
  minEnrollmentSchema: number;
  /** Oldest `manifest_schema` accepted; 0 also accepts manifests without the field. */
  minManifestSchema: number;
};

/** @internal */
export class BundleFetcher {
  readonly current: BundleFetch;
  readonly previous: BundleFetch;
  readonly config: BundleFetcherConfig;

  constructor(
    base: string,
    config: BundleFetcherConfig,
    {
      firstPartyDomain,
      cookieStoreId,
    }: {
      firstPartyDomain?: string;
      cookieStoreId?: string;
    } = {},
  ) {
    this.config = config;
    const fetchBundle = async (path: string) => {
      const url = `${base}${path}`;
      const init: RequestInit = { cache: "no-store" };
      if (typeof browser.torIsolation?.fetchIsolated !== "function") {
        return fetch(url, init);
      }

      // Use the triggering channel's circuit, even for frames and workers.
      // Never retry on the extension's circuit if isolation fails.
      if (!firstPartyDomain) throw new Error("Missing first-party domain");
      const container = cookieStoreId?.match(/^firefox-container-(\d+)$/);
      const userContextId = container ? Number(container[1]) : 0;
      return browser.torIsolation.fetchIsolated(
        url,
        firstPartyDomain,
        userContextId,
        init,
      );
    };

    this.current = { promise: fetchBundle(config.bundlePath) };
    this.previous = { promise: fetchBundle(config.bundlePrevPath) };
  }

  async awaitAll(): Promise<void> {
    for (const slot of [this.current, this.previous]) {
      if (slot.value || slot.error) {
        continue;
      }

      let response: Response;
      try {
        response = await slot.promise;
      } catch {
        slot.error = new WebcatError(WebcatErrorCode.Fetch.FETCH_ERROR);
        continue;
      }

      if (!response.ok) {
        slot.error = new WebcatError(WebcatErrorCode.Fetch.FETCH_ERROR);
        continue;
      }

      let bundle: Bundle;
      try {
        bundle = (await response.json()) as Bundle;
      } catch {
        slot.error = new WebcatError(WebcatErrorCode.Bundle.MALFORMED);
        continue;
      }

      if (!bundle.enrollment) {
        slot.error = new WebcatError(WebcatErrorCode.Bundle.ENROLLMENT_MISSING);
        continue;
      }

      if (!bundle.manifest) {
        slot.error = new WebcatError(WebcatErrorCode.Bundle.MANIFEST_MISSING);
        continue;
      }

      if (!bundle.signatures) {
        slot.error = new WebcatError(WebcatErrorCode.Bundle.SIGNATURES_MISSING);
        continue;
      }

      slot.value = bundle;
    }
  }
}

// The OriginState class caches origins and assumes safe defaults. We assume we are enrolled and nothing is verified.
export class OriginState implements IOriginState {
  status:
    "request_sent" | "verified_enrollment" | "verified_manifest" | "failed";

  readonly #db: Database;
  readonly #cachePartition: CachePartition;
  readonly enrollment_hash: Uint8Array;

  #bundle?: Bundle;
  fetcher: BundleFetcher;
  enrollment?: Enrollment;
  manifest?: Manifest;
  /** Base64 SHA-256 of the signed manifest bytes. */
  manifestHash?: string;
  delegation?: string;
  error?: WebcatError;
  validUntil?: number;

  stale = false;

  // Due to list logic, we support only one app per domain, and that should be a privileged one
  // But that is enforced in request.ts
  constructor(
    db: Database,
    fetcher: BundleFetcher,
    enrollment_hash: Uint8Array,
    cachePartition: CachePartition,
    delegation?: string,
  ) {
    this.#db = db;
    this.fetcher = fetcher;
    this.enrollment_hash = enrollment_hash;
    this.#cachePartition = cachePartition;
    this.delegation = delegation;
    this.status = "request_sent";
  }

  isRequestSent(): boolean {
    return (
      this.status === "request_sent" &&
      this.enrollment === undefined &&
      this.manifest === undefined &&
      this.error === undefined
    );
  }

  #fail(error: WebcatError) {
    this.status = "failed";
    this.error = error;
  }

  isFailed(): this is OriginStateFailed {
    return this.status === "failed";
  }

  #setVerifiedEnrollment(enrollment: Enrollment, delegation?: string) {
    this.status = "verified_enrollment";
    this.enrollment = enrollment;
    this.delegation = delegation;
  }

  isEnrollmentVerified(): this is OriginStateVerifiedEnrollment {
    return (
      this.status === "verified_enrollment" &&
      this.enrollment !== undefined &&
      this.manifest === undefined &&
      this.error === undefined
    );
  }

  #setVerifiedManifest(manifest: Manifest, validUntil: number) {
    this.status = "verified_manifest";
    this.manifest = manifest;
    this.validUntil = validUntil;
  }

  isManifestVerified(): this is OriginStateVerifiedManifest {
    return (
      this.status === "verified_manifest" &&
      this.manifest !== undefined &&
      this.validUntil !== undefined
    );
  }

  async #verifyDelegation(delegation: string): Promise<boolean> {
    const delegation_hash = await this.#db.getFQDNEnrollment(
      delegation,
      this.#cachePartition,
    );
    return (
      delegation_hash && uint8ArrayEqual(delegation_hash, this.enrollment_hash)
    );
  }

  // Enrollments hash under RFC 8785 (spec server.md §1.0).
  async #enrollmentMatches(enrollment: Enrollment): Promise<boolean> {
    let canonical: string;
    try {
      canonical = canonicalizeJCS(enrollment);
    } catch {
      return false;
    }
    const hash = await sha256(stringToUint8Array(canonical));
    return uint8ArrayEqual(this.enrollment_hash, hash);
  }

  // This functiont ries to verify the enrollment information against the value in the local list
  // It will also return errors while fetching the bundles (though they are generated in awaitBundles)
  // and tell the next stages whether they should use the current or the previous bundle
  async verifyEnrollment(enrollment?: Enrollment, delegation?: string) {
    let verified_delegation;
    if (delegation && (await this.#verifyDelegation(delegation))) {
      verified_delegation = delegation;
    }

    // Enrollment info can be fetched from a manifest bundle,
    // or we should support supplying it differently, such is in http headers
    if (!enrollment) {
      if (!this.fetcher.current.value) {
        if (!this.fetcher.current.error) {
          throw new Error("verifyEnrollment called before fetcher is ready");
        }
        return this.#fail(this.fetcher.current.error);
      }
      enrollment = this.fetcher.current.value.enrollment;
    }

    // If it doesn't match, stop early
    const match = await this.#enrollmentMatches(enrollment);
    // In this case, we already tried both bundles and we should bail
    // Or we got direct enrollment passed, and we shpuldn't fallback automatically
    if (match) {
      this.#bundle = this.fetcher.current.value;
    } else {
      // If we are here, and the previous fetch failed, we fail on MISMATCH
      // because it means the main enrollment MISMATCHED and there's no fallback
      if (!this.fetcher.previous.value) {
        return this.#fail(new WebcatError(WebcatErrorCode.Enrollment.MISMATCH));
      }
      enrollment = this.fetcher.previous.value.enrollment;

      // If this also fails it's fatal
      if (!(await this.#enrollmentMatches(enrollment))) {
        return this.#fail(new WebcatError(WebcatErrorCode.Enrollment.MISMATCH));
      }
      this.#bundle = this.fetcher.previous.value;
    }

    let err: WebcatError | null = null;

    if (enrollment.type === EnrollmentTypes.Sigsum) {
      err = validateSigsumEnrollment(
        enrollment,
        this.fetcher.config.minEnrollmentSchema,
      );
    } else if (enrollment.type === EnrollmentTypes.Sigstore) {
      err = validateSigstoreEnrollment(
        enrollment,
        this.fetcher.config.minEnrollmentSchema,
      );
    } else {
      err = new WebcatError(WebcatErrorCode.Enrollment.TYPE_INVALID);
    }

    if (err) {
      return this.#fail(err);
    }

    //const ONE_YEAR_SECONDS = 365 * 24 * 60 * 60;
    //if (enrollment.max_age <= 0 || enrollment.max_age > ONE_YEAR_SECONDS) {
    //  return fail("max_age must be >0 and <1 year (seconds)");
    //}

    // we probably don't care about validating it in the client as it is useful for monitoring

    // TODO: we currently use the orginal raw enrollment data structure
    // However we should import signing keys once as cryptokeys and
    // parse the compiled sigsum policy once here instead of doing that
    // at every verification. Currently the sigsum-ts lib does not support that
    // and maybe more abstraction there would be useful
    return this.#setVerifiedEnrollment(enrollment, verified_delegation);
  }

  async verifyManifest(
    manifest?: Manifest,
    signatures?: SigsumSignatures | SigstoreSignatures,
  ): Promise<void> {
    if (!this.isEnrollmentVerified()) {
      throw new Error("verifyManifest called before verifyEnrollment");
    }
    // Manifest info can be fetched from a manifest bundle,
    // or we should support supplying it differently
    // If enrollment information is passed from headers or another source, then we do not support
    // a fallback bundle at the moment
    if (!manifest || !signatures) {
      // The bundle may be absent (header enrollment with a failed fetch).
      if (!this.#bundle) {
        return this.#fail(
          new WebcatError(WebcatErrorCode.Bundle.MANIFEST_MISSING),
        );
      }
      manifest = this.#bundle.manifest;
      signatures = this.#bundle.signatures;
    }

    let verify_result: WebcatError | number;

    switch (this.enrollment.type) {
      case EnrollmentTypes.Sigsum:
        verify_result = await verifySigsumManifest(
          this.enrollment,
          manifest,
          signatures as SigsumSignatures,
        );
        break;

      case EnrollmentTypes.Sigstore:
        verify_result = await verifySigstoreManifest(
          this.enrollment,
          manifest,
          signatures as SigstoreSignatures,
        );
        break;

      default:
        verify_result = new WebcatError(
          WebcatErrorCode.Enrollment.TYPE_INVALID,
        );
    }

    if (verify_result instanceof WebcatError) {
      return this.#fail(verify_result);
    }
    // The signed bytes, taken before the legacy rewrites below change them.
    const bytes = signedBytes(manifest);
    if (!bytes) {
      return this.#fail(
        new WebcatError(WebcatErrorCode.Manifest.VERIFY_FAILED),
      );
    }
    this.manifestHash = Uint8ArrayToBase64(await sha256(bytes));

    const format_error = validateManifest(
      manifest,
      this.fetcher.config.minManifestSchema,
    );
    if (format_error) {
      return this.#fail(format_error);
    }

    // A manifest without manifest_schema names its index and fallback files;
    // they become directory keys and fallback_hashes (#263).
    if (!hasSchema(manifest)) {
      if (manifest.default_index) {
        const suffix = "/" + manifest.default_index;
        for (const path of Object.keys(manifest.files)) {
          if (path.endsWith(suffix)) {
            manifest.files[path.slice(0, 1 - suffix.length)] ??=
              manifest.files[path];
          }
        }
      }
      if (manifest.default_fallback) {
        manifest.fallback_hashes = [manifest.files[manifest.default_fallback]];
      }
    }

    // Validate the default CSP
    try {
      validateCSP(manifest.default_csp);
    } catch (e) {
      //return new OriginStateFailed(this, `failed parsing default_csp: ${e}`);
      return this.#fail(
        new WebcatError(WebcatErrorCode.Manifest.DEFAULT_CSP_INVALID, [
          String(e),
        ]),
      );
    }

    // Validate all extra CSP
    for (const path in manifest.extra_csp) {
      if (manifest.extra_csp.hasOwnProperty(path)) {
        const csp = manifest.extra_csp[path];
        try {
          validateCSP(csp);
        } catch (e) {
          return this.#fail(
            new WebcatError(WebcatErrorCode.Manifest.EXTRA_CSP_INVALID, [
              String(e),
            ]),
          );
        }
      } else {
        return this.#fail(
          new WebcatError(WebcatErrorCode.Manifest.EXTRA_CSP_MALFORMED, [
            String(path),
          ]),
        );
      }
    }
    return this.#setVerifiedManifest(manifest, verify_result);
  }

  /**
   * Versions only go up and a version binds one manifest (spec manifest.md),
   * checked against what this profile verified before for fqdn in the same
   * cache partition, so that the baseline is no cross-site state.
   */
  async verifyBaseline(fqdn: string): Promise<void> {
    if (!this.isManifestVerified()) return;
    const { version } = this.manifest;
    const seen = { version, hash: this.manifestHash };
    type Seen = typeof seen;
    const partition = this.#cachePartition;
    const isPrivate = partition.cookieStoreId === "firefox-private";
    const key = CacheKey(fqdn, partition);
    // Like HSTS in Firefox, private windows never read persisted state.
    // Firefox for Android has no history API, so a deletion by the user is not
    // observable and baselines cannot be kept persistently there.
    const area = isPrivate || !browser.history ? "session" : "local";
    const own: Seen | undefined = await this.#db.baselines.get(key, area);
    if (own) {
      if (isNewerSemver(own.version, version)) {
        return this.#fail(
          new WebcatError(WebcatErrorCode.Baseline.DOWNGRADE, [
            own.version,
            version,
          ]),
        );
      }
      if (!isNewerSemver(version, own.version) && own.hash !== seen.hash) {
        return this.#fail(
          new WebcatError(WebcatErrorCode.Baseline.FORK, [version]),
        );
      }
    }
    // TODO: behind a setting, prompt the user when version is newer than own.
    if (!own || isNewerSemver(version, own.version)) {
      await this.#db.baselines.set({ [key]: seen }, area);
    }
  }

  verifyCSP(csp: string, pathname: string): boolean {
    if (!this.isManifestVerified()) {
      throw new Error("verifyCSP called before verifyManifest");
    }
    // Consider only the first CSP. See
    // https://github.com/freedomofpress/webcat/issues/160
    csp = csp.split(",")[0];

    const extraCSP = this.manifest.extra_csp || {};
    const defaultCSP = this.manifest.default_csp;

    // Try direct match first (exact path used in extra_csp)
    if (extraCSP[pathname]) {
      return csp === extraCSP[pathname];
    }

    // Otherwise, try longest-prefix match
    let bestMatch: string | null = null;
    let bestMatchLength = 0;

    for (const prefix in extraCSP) {
      if (pathname.startsWith(prefix) && prefix.length > bestMatchLength) {
        bestMatch = prefix;
        bestMatchLength = prefix.length;
      }
    }

    const correctCSP = bestMatch ? extraCSP[bestMatch] : defaultCSP;

    return csp === correctCSP;
  }

  toPOJO(): OriginStateObject {
    if (!this.isManifestVerified()) {
      throw new Error(
        "cannot serialize OriginState before verifying the manifest",
      );
    }

    return {
      status: "verified_manifest",
      enrollment_hash: Uint8ArrayToBase64(this.enrollment_hash),
      manifest: this.manifest,
      delegation: this.delegation,
      validUntil: this.validUntil,
    };
  }

  static fromPOJO(pojo: OriginStateObject) {
    if (pojo.status !== "verified_manifest") {
      throw new Error("cannot deserialize an unverified OriginState");
    }
    const restored = new OriginState(
      {} as Database,
      {} as BundleFetcher,
      base64ToUint8Array(pojo.enrollment_hash),
      {} as CachePartition,
    );
    restored.status = pojo.status;
    restored.manifest = pojo.manifest;
    restored.delegation = pojo.delegation;
    restored.validUntil = pojo.validUntil;
    return restored;
  }
}
