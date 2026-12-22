import {
  BrowserChromeControllerConfig,
  PathTemplateProperties,
} from "./browser/chrome";
import validator_set from "./validator_set";
import { WebcatDatabaseConfig } from "./webcat/db";
import { HookBuilderConfig } from "./webcat/hookbuilder";
import { BundleFetcherConfig } from "./webcat/originstate";
import { EnrollmentUpdaterConfig } from "./webcat/updater";

/**
 * Global WEBCAT configuration. See {@link defaults}.
 *
 * @interface
 */
export type WebcatConfig = BundleFetcherConfig &
  WebcatDatabaseConfig &
  HookBuilderConfig &
  Omit<EnrollmentUpdaterConfig, "database"> &
  BrowserChromeControllerConfig;

/** Default {@link WebcatConfig} values. */
export const defaults = {
  /** {@inheritDoc WebcatConfig.namespace} */
  namespace: "WEBCAT",
  /** {@inheritDoc WebcatConfig.originCacheSize} */
  originCacheSize: 32,
  /** {@inheritDoc WebcatConfig.nonOriginCacheSize} */
  nonOriginCacheSize: 8192,

  /** {@inheritDoc WebcatConfig.bundlePath} */
  bundlePath: "/.well-known/webcat/bundle.json",
  /** {@inheritDoc WebcatConfig.bundlePrevPath} */
  bundlePrevPath: "/.well-known/webcat/bundle-prev.json",
  /** {@inheritDoc WebcatConfig.minEnrollmentSchema} */
  minEnrollmentSchema: 0,
  /** {@inheritDoc WebcatConfig.minManifestSchema} */
  minManifestSchema: 0,

  /** {@inheritDoc WebcatConfig.endpoint} */
  endpoint: "https://webcat.freedom.press/",
  /** {@inheritDoc WebcatConfig.localDataPath} */
  localDataPath: "data",
  /** {@inheritDoc WebcatConfig.validatorSet} */
  validatorSet: validator_set,
  chainId: "webcat-test-02",
  // During alpha, update every hour. Wall-clock based so that sleep/suspend
  // doesn't silently postpone updates.
  /** {@inheritDoc WebcatConfig.updateInterval} */
  updateInterval: 60 * 60 * 1000, // 1 hour
  /** {@inheritDoc WebcatConfig.checkInterval} */
  checkInterval: 5 * 60 * 1000, // poll every 5 minutes
  /** {@inheritDoc WebcatConfig.fetchTimeout} */
  fetchTimeout: 3000, // 3 second timeout for fetches

  /** {@inheritDoc WebcatConfig.staticHookPath} */
  staticHookPath: "dist/hooks/content.js",
  /** {@inheritDoc WebcatConfig.connectionName} */
  connectionName: "WEBCAT",
  /** {@inheritDoc WebcatConfig.iconPaths} */
  iconPaths: (p: PathTemplateProperties) => `icons/${p.name}.SVG`,
  /** {@inheritDoc WebcatConfig.pagePaths} */
  pagePaths: (p: PathTemplateProperties) => `pages/${p.name}.html`,
} as const satisfies WebcatConfig;

/** @internal */
export const test: WebcatConfig = Object.assign(Object.assign({}, defaults), {
  originCacheSize: 2,
  endpoint: globalThis.browser?.runtime?.getURL?.("updates/"),
});
