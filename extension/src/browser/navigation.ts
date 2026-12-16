import permissions from "./permissions";

export class NavigationEvent extends Event {
  public readonly url: string;
  public readonly tabId: number;
  public readonly documentId: string;
  public readonly qualifiers: browser.webNavigation.TransitionQualifier[];

  constructor(details: browser.webNavigation._OnCommittedDetails) {
    super("navigate");
    this.url = details.url;
    this.tabId = details.tabId;
    this.documentId = details.documentId;
    this.qualifiers = details.transitionQualifiers;
  }
}

// eslint-disable-next-line @typescript-eslint/no-unsafe-declaration-merging
export interface NavigationHandler extends EventTarget {
  addEventListener: EventTarget["addEventListener"] &
    ((type: "navigate", callback: (event: NavigationEvent) => void) => void);
  removeEventListener: EventTarget["removeEventListener"] &
    ((type: "navigate", callback: (event: NavigationEvent) => void) => void);
}

/**
 * Tracks the navigation state of tabs. The stored state is ephemeral, not
 * persisted across across background script reloads.
 */
@permissions.require("tabs")
@permissions.require("webNavigation")
// eslint-disable-next-line @typescript-eslint/no-unsafe-declaration-merging
export class NavigationHandler extends EventTarget {
  #documentIds = new Map<number, string>();
  #documentIdResolvers = new Map<
    number,
    {
      promise: Promise<[id: string, url: string]>;
      resolve: (result: [id: string, url: string]) => void;
      reject: (error: Error) => void;
    }
  >();

  constructor() {
    super();
    browser.webNavigation.onCommitted.addListener(this.#onCommitted);
    browser.tabs.onRemoved.addListener(this.#onTabClosed);
  }

  /**
   * @param tabId
   * @returns The documentId of the top-level document in the tab indicated by
   * tabId, or undefined if the information is unavailable.
   */
  getTopLevelDocumentIdForTab(tabId: number) {
    return this.#documentIds.get(tabId);
  }

  /**
   * Resolves the documentId of the top-level document associated with the
   * request indicated by the details object. Must be called from a blocking
   * webRequest handler.
   *
   * @param details
   * @returns A Promise that resolves to a documentId or undefined if the
   * information is unavailable.
   */
  async getTopLevelDocumentIdForPendingRequest(
    details: browser.webRequest._OnBeforeRequestDetails,
  ) {
    if (details.documentId) {
      return details.documentId;
    }
    if (details.tabId < 0) {
      return undefined;
    }
    if (details.frameId > 0) {
      return this.getTopLevelDocumentIdForTab(details.tabId);
    }
    const { promise } = this.#documentIdResolvers.getOrInsertComputed(
      details.tabId,
      () => Promise.withResolvers<[id: string, url: string]>(),
    );
    const [id, url] = await promise;
    if (url === details.url) {
      return id;
    }
    throw new Error("navigation skipped");
  }

  readonly #onCommitted = function (
    this: NavigationHandler,
    details: browser.webNavigation._OnCommittedDetails,
  ) {
    if (details.frameId !== 0) return;
    this.#documentIds.set(details.tabId, details.documentId);
    this.dispatchEvent(new NavigationEvent(details));
    const { resolve } = this.#documentIdResolvers.get(details.tabId) ?? {};
    if (resolve) {
      resolve([details.documentId, details.url]);
      this.#documentIdResolvers.delete(details.tabId);
    }
  }.bind(this);

  readonly #onTabClosed = function (this: NavigationHandler, tabId: number) {
    const { reject } = this.#documentIdResolvers.get(tabId) ?? {};
    if (reject) {
      reject(new Error("tab closed"));
      this.#documentIdResolvers.delete(tabId);
    }
    this.#documentIds.delete(tabId);
  }.bind(this);
}
