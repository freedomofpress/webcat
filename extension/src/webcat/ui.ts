import {
  BrowserChromeController,
  BrowserChromeControllerConfig,
  IconOptions,
  TargetOptions,
} from "../browser/chrome";
import { NamespacedKVStore } from "../browser/kvstore";
import { NavigationEvent } from "../browser/navigation";
import permissions from "../browser/permissions";
import { RequestDetails } from "../browser/requests";
import { CacheKey } from "./cache";
import { Database } from "./interfaces/database";
import { WebcatError, WebcatErrorCode } from "./interfaces/errors";
import { RequestState, Stateful } from "./interfaces/requeststate";
import { logger } from "./logger";
import { clearBrowserCaches, getFQDN, validateProtocolAndPort } from "./utils";

/**
 * Manages the UI for WEBCAT.
 */
@permissions.require("webNavigation")
export class WebcatUI extends BrowserChromeController {
  readonly #db: Database;
  readonly #warnings: NamespacedKVStore;

  #showWarnings = false;
  // What each tab's popup shows: the state, the verified origin and the
  // verified sub-frames as they arrive. Cleared when the tab navigates.
  readonly #popups = new Map<number, URLSearchParams>();

  /**
   * @param db The database to load enrollments from.
   * @param store The store to use for persistence.
   * @param config
   */
  constructor(
    db: Database,
    store: NamespacedKVStore,
    config: BrowserChromeControllerConfig,
  ) {
    super(config);
    this.#db = db;
    this.#warnings = store.namespace("warnings");
    permissions.addEventListener(
      "permissionerror",
      this.#onPermissionsChanged.bind(this),
    );
    permissions.addEventListener(
      "permissionrestored",
      this.#onPermissionsChanged.bind(this),
    );
    this.navigation.addEventListener("navigate", (event) => {
      this.#popups.delete(event.tabId);
      if (event.url.startsWith(this.getPageURL("error"))) {
        this.#onErrorPageNavigation(event);
      }
    });
    browser.tabs.onRemoved.addListener((tabId) => this.#popups.delete(tabId));
  }

  /**
   * Sets a tab's icon and popup together, and remembers the popup if the tab
   * is still on the targeted document.
   */
  async #showState(
    tabId: number,
    fragment: URLSearchParams,
    options: IconOptions & TargetOptions,
  ) {
    const shown = await super.showIcon(tabId, {
      ...options,
      popup: { name: "popup", fragment },
    });
    if (shown) {
      this.#popups.set(tabId, fragment);
    }
    return shown;
  }

  /**
   * Displays the default WEBCAT icon in the browser's URL bar. If the UI has
   * warnings, shows the warning icon instead.
   *
   * @param tabId The ID of the tab to display the icon in.
   * @param options Icon options.
   */
  async showIcon(tabId: number, options?: IconOptions & TargetOptions) {
    if (this.#showWarnings) {
      return this.showWarningIcon(tabId, {
        documentId: options?.documentId,
        targetDetails: options?.targetDetails,
      });
    }
    return this.#showState(tabId, new URLSearchParams({ state: "verifying" }), {
      name: options?.name ?? "webcat",
      title:
        options?.title ?? browser.i18n.getMessage("WEBCAT_webcatIsVerifying"),
      documentId: options?.documentId,
      targetDetails: options?.targetDetails,
    });
  }

  /**
   * Displays the warning icon in the browser's URL bar. Clicking on the icon
   * opens the popup with full warning info.
   *
   * @param tabId The ID of the tab to display the icon in.
   */
  async showWarningIcon(tabId: number, options?: TargetOptions) {
    const warnings = {} as Record<string, { message: string; url?: string }>;
    for (const key of await this.#warnings.getKeys()) {
      warnings[key] = await this.#warnings.get(key);
    }
    return super.showIcon(tabId, {
      // We don't have a separate icon for warnings, at least for now
      name: "webcat-error",
      title: browser.i18n.getMessage("WEBCAT_webcatNotOperational"),
      popup: {
        name: "popup",
        fragment: new URLSearchParams({ warnings: JSON.stringify(warnings) }),
      },
      documentId: options?.documentId,
      targetDetails: options?.targetDetails,
    });
  }

  /**
   * Displays the OK icon in the browser's URL bar. If the UI has warnings,
   * shows the warning icon instead.
   *
   * @param tabId The ID of the tab to display the icon in.
   * @param state The verified request state, shown in the popup.
   * @param delegation Optional delegation information to include in the title
   *   text.
   */
  async showOKIcon(
    tabId: number,
    state: RequestState,
    delegation?: string,
    options?: TargetOptions,
  ) {
    if (this.#showWarnings) {
      await this.showWarningIcon(tabId, options);
      return;
    }
    logger.addLog(
      "info",
      delegation
        ? `Setting ok icon (delegation: ${delegation})`
        : "Setting ok icon",
      tabId,
      "",
    );
    let title = browser.i18n.getMessage("WEBCAT_webcatVerificationSuccessful");
    if (delegation) {
      title += ` (${delegation})`;
    }
    // The popup reads the verified origin from storage; only its key goes in
    // the URL. Frames verified before the page finished are kept.
    const fragment = new URLSearchParams({
      state: "verified",
      origin: this.#popupEntry(state),
    });
    if (delegation) {
      fragment.set("delegation", delegation);
    }
    for (const frame of this.#popups.get(tabId)?.getAll("frame") ?? []) {
      fragment.append("frame", frame);
    }
    await this.#showState(tabId, fragment, {
      name: "webcat-ok",
      title,
      documentId: options?.documentId,
      targetDetails: options?.targetDetails,
    });
  }

  #popupEntry(state: RequestState) {
    return JSON.stringify({
      fqdn: state.fqdn,
      key: this.#db.originKey(CacheKey(state.fqdn, state.cachePartition)),
    });
  }

  /**
   * Records a verified sub-frame on its tab: a tab whose top-level site is
   * not enrolled gets the partial icon, and the frame is listed in the popup
   * of partial and OK tabs. Verifying and error tabs keep their state.
   *
   * @param tabId The ID of the tab containing the frame.
   * @param state The verified request state of the frame.
   */
  async showPartialIcon(
    tabId: number,
    state: RequestState,
    options?: TargetOptions,
  ) {
    if (tabId < 0) {
      return;
    }
    if (this.#showWarnings) {
      await this.showWarningIcon(tabId, options);
      return;
    }
    const current = this.#popups.get(tabId);
    const fragment = new URLSearchParams(current ?? { state: "notCovered" });
    const entry = this.#popupEntry(state);
    // The same frame verifies once at headers time and again after the body
    if (fragment.getAll("frame").includes(entry)) {
      return;
    }
    fragment.append("frame", entry);
    // Only a page that is not enrolled changes icon; the others keep theirs
    const partial = !current;
    await this.#showState(tabId, fragment, {
      name: partial ? "webcat" : undefined,
      title: partial
        ? browser.i18n.getMessage("WEBCAT_webcatPartiallyVerified")
        : undefined,
      documentId: options?.documentId,
      targetDetails: options?.targetDetails,
    });
  }

  /**
   * Displays the error icon in the browser's URL bar.
   *
   * @param tabId The ID of the tab to display the icon in.
   */
  async showErrorIcon(
    tabId: number,
    options?: TargetOptions,
    error?: { code: string; host: string },
  ) {
    await this.#showState(
      tabId,
      new URLSearchParams({ state: "failed", ...error }),
      {
        name: "webcat-error",
        title: browser.i18n.getMessage("WEBCAT_webcatVerificationFailed"),
        documentId: options?.documentId,
        targetDetails: options?.targetDetails,
      },
    );
  }

  /**
   * Loads the error page in the tab(s) indicated by details.
   *
   * @param details Details for the request that triggered the error.
   * @param error The error information.
   * @param replace true to replace the current history entry, false to add a
   *   new one.
   */
  async showErrorPage(
    details: Stateful<RequestDetails>,
    error: WebcatError,
    replace = !details.state.isFrame,
  ) {
    const tabIds = new Set<number>();
    const frameLookups = [];
    if (details.tabId < 0) {
      const tabs = await browser.tabs.query({});
      for (const tab of tabs) {
        if (
          tab.url &&
          tab.id &&
          validateProtocolAndPort(new URL(tab.url)) &&
          details.state.fqdn === getFQDN(tab.url)
        ) {
          tabIds.add(tab.id);
        } else if (tab.id) {
          frameLookups.push(
            browser.webNavigation
              .getAllFrames({ tabId: tab.id })
              .then((frames) =>
                frames.forEach((frame) => {
                  if (
                    validateProtocolAndPort(new URL(frame.url)) &&
                    details.state.fqdn === getFQDN(frame.url)
                  ) {
                    tabIds.add(frame.tabId);
                  }
                }),
              ),
          );
        }
      }
      await Promise.all(frameLookups);
    } else {
      tabIds.add(details.tabId);
    }

    const code = error.code;

    const params = new URLSearchParams({ code, host: details.state.fqdn });

    if (
      (code === WebcatErrorCode.File.MISMATCH ||
        code === WebcatErrorCode.File.MISSING) &&
      error?.details?.[0]
    ) {
      params.set("file", error.details[0]);
    }

    const tabUpdates: Promise<void>[] = [];
    tabIds.forEach((tabId) =>
      tabUpdates.push(
        this.loadPage(tabId, "error", {
          fragment: params,
          replace,
        }),
      ),
    );
    await Promise.all(tabUpdates);

    await clearBrowserCaches([details.state.fqdn]);
  }

  /**
   * Sets the message for the specified warning.
   *
   * @param id The ID of the warning.
   * @param args The arguments of the warning. Must be serializable as JSON.
   */
  async setWarning(id: string, ...args: unknown[]) {
    await this.#warnings.set({ [id]: args });
    if (this.#showWarnings === false) {
      // Warnings are not yet being shown, so make sure to show them
      this.navigation.addEventListener("navigate", this.#onNavigation);
      const tabs = await browser.tabs.query({});
      // For all tabs not already showing the error icon, show the warning icon
      await Promise.all(
        tabs.map(async (tab) => {
          const title = await browser.pageAction.getTitle({
            tabId: tab.id as number,
          });
          if (
            title !== browser.i18n.getMessage("WEBCAT_webcatVerificationFailed")
          ) {
            await this.showWarningIcon(tab.id as number);
          }
        }),
      );
    }
    this.#showWarnings = true;
  }

  /**
   * Clears a specific warning from the UI.
   *
   * @param id The ID of the warning to clear.
   */
  async clearWarning(id: string) {
    await this.#warnings.remove(id);
    const warnings = await this.#warnings.getKeys();
    if (warnings.length === 0) {
      this.#showWarnings = false;
      this.navigation.removeEventListener("navigate", this.#onNavigation);
      const tabs = await browser.tabs.query({});
      await Promise.all(
        tabs.map(async (tab) => {
          const title = await browser.pageAction.getTitle({
            tabId: tab.id as number,
          });
          if (
            title === browser.i18n.getMessage("WEBCAT_webcatNotOperational")
          ) {
            await this.resetIcon(tab.id as number);
          }
        }),
      );
    }
  }

  async #onPermissionsChanged() {
    const missing = permissions.getMissing();
    if (missing.size > 0) {
      await this.setWarning("permissions", Array.from(missing).sort());
    } else {
      await clearBrowserCaches(await this.#db.listAllFQDNs());
      await this.clearWarning("permissions");
    }
  }

  async #onErrorPageNavigation(event: NavigationEvent) {
    // The error page carries its code and host in its fragment
    const { code, host } = Object.fromEntries(
      new URLSearchParams(new URL(event.url).hash.slice(1)),
    );
    await this.showErrorIcon(
      event.tabId,
      { documentId: event.documentId },
      {
        code: code ?? "UNKNOWN",
        host: host ?? "",
      },
    );
  }

  readonly #onNavigation = async function (
    this: WebcatUI,
    event: NavigationEvent,
  ) {
    // If not already showing the error icon, show the warning icon
    const title = await browser.pageAction.getTitle({ tabId: event.tabId });
    if (title !== browser.i18n.getMessage("WEBCAT_webcatVerificationFailed")) {
      await this.showWarningIcon(event.tabId, {
        documentId: event.documentId,
      });
    }
  }.bind(this);
}
