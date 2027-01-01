import {
  Enrollment,
  Manifest,
  SigstoreSignatures,
  SigsumSignatures,
} from "./bundle";
import { WebcatError } from "./errors";

export type CachePartition = {
  firstParty: string;
  /** Container the request belongs to; "firefox-private" for private windows */
  cookieStoreId: string;
};

export type OriginStateObject = {
  status: "verified_manifest";
  enrollment_hash: string;
  manifest: Manifest;
  // Shown by the popup
  enrollment?: Enrollment;
  signatures?: SigsumSignatures | SigstoreSignatures;
  /** Identity and Fulcio extensions of the Sigstore certificate that passed. */
  provenance?: Record<string, string>;
  delegation?: string;
  validUntil: number;
};

export interface OriginState {
  readonly enrollment_hash: Uint8Array;
  readonly enrollment?: Enrollment;
  readonly manifest?: Manifest;
  readonly delegation?: string;
  readonly error?: WebcatError;
  readonly validUntil?: number;

  stale: boolean;

  verifyEnrollment(enrollment?: Enrollment, delegation?: string): Promise<void>;
  verifyManifest(
    manifest?: Manifest,
    signatures?: SigsumSignatures | SigstoreSignatures,
  ): Promise<void | number>;
  verifyBaseline(fqdn: string): Promise<void>;
  verifyCSP(csp: string, pathname: string): boolean;

  isRequestSent(): boolean;
  isEnrollmentVerified(): this is OriginStateVerifiedEnrollment;
  isManifestVerified(): this is OriginStateVerifiedManifest;
  isFailed(): this is OriginStateFailed;
}

export type OriginStateVerifiedEnrollment = OriginState & {
  enrollment: Enrollment;
  manifest: undefined;
  error: undefined;
};
export type OriginStateVerifiedManifest = OriginState & {
  manifest: Manifest;
  error: undefined;
  validUntil: number;
  toPOJO(): OriginStateObject;
};
export type OriginStateFailed = OriginState & {
  error: WebcatError;
};
