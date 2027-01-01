import { beforeEach, describe, expect, it, vi } from "vitest";

import { NamespacedKVStore } from "../../src/browser/kvstore";
import { defaults } from "../../src/config";
import { Database } from "../../src/webcat/interfaces/database";
import {
  WebcatError,
  WebcatErrorCode,
} from "../../src/webcat/interfaces/errors";
import { RequestState } from "../../src/webcat/interfaces/requeststate";
import { WebcatUI } from "../../src/webcat/ui";

const getPermissionCallbacks = vi.fn(() => ({
  permissionerror: null as null | (() => Promise<void>),
  permissionrestored: null as null | (() => Promise<void>),
}));

vi.mock("../../src/browser/permissions", async () => {
  vi.stubGlobal("browser", {
    permissions: {
      onAdded: { addListener: vi.fn() },
      onRemoved: { addListener: vi.fn() },
    },
  });
  const actual = await vi.importActual<
    typeof import("../../src/browser/permissions")
  >("../../src/browser/permissions");
  return {
    ...actual,
    default: {
      require: vi.fn().mockReturnValue(vi.fn()),
      addEventListener: vi.fn(
        (
          type: "permissionerror" | "permissionrestored",
          callback: () => Promise<void>,
        ) => {
          const callbacks = getPermissionCallbacks();
          callbacks[type] = callback;
          getPermissionCallbacks.mockReturnValue(callbacks);
        },
      ),
      getMissing: vi.fn(() => new Set()),
    },
  };
});

vi.mock("../../src/webcat/utils", async () => {
  const actual = await vi.importActual<typeof import("../../src/webcat/utils")>(
    "../../src/webcat/utils",
  );
  return {
    ...actual,
    clearBrowserCaches: vi.fn(),
  };
});

const browser = {
  webNavigation: {
    onCommitted: {
      addListener: vi.fn(),
      removeListener: vi.fn(),
    },
    getAllFrames: vi.fn(async (details: { tabId: number }) => {
      switch (details.tabId) {
        case 7:
          return [
            {
              tabId: 7,
              url: "https://example.org/",
            },
          ];
        case 34:
          return [
            {
              tabId: 34,
              url: "https://example.com/",
            },
          ];
        case 1:
          return [
            {
              tabId: 1,
              url: "https://webcat.tech/",
            },
          ];
        case 12:
          return [
            {
              tabId: 12,
              url: "https://example.net/",
            },
            {
              tabId: 12,
              url: "https://example.com/",
            },
          ];
        default:
          return [];
      }
    }),
  },
  runtime: {
    getPlatformInfo: async () => ({ os: "linux" }),
    getURL: vi.fn((path: string) => `moz-extension://webcat/${path}`),
  },
  tabs: {
    query: vi.fn(async ({}) => [
      {
        id: 7,
        url: "https://example.org/",
        _pageActionTitle: browser.i18n.getMessage(
          "WEBCAT_webcatVerificationFailed",
        ),
      },
      {
        id: 34,
        url: "https://example.com/",
        _pageActionTitle: browser.i18n.getMessage("WEBCAT_webcatIsVerifying"),
      },
      {
        id: 1,
        url: "https://webcat.tech/",
        _pageActionTitle: browser.i18n.getMessage(
          "WEBCAT_webcatVerificationSuccessful",
        ),
      },
      {
        id: 12,
        url: "https://example.net/",
        _pageActionTitle: browser.i18n.getMessage("WEBCAT_webcatNotEnrolled"),
      },
    ]),
    update: vi.fn(),
    onRemoved: {
      addListener: vi.fn(),
    },
  },
  pageAction: {
    getTitle: vi.fn(async (details: { tabId: number }) => {
      const tabs = await browser.tabs.query({});
      return tabs.find((tab) => tab.id === details.tabId)?._pageActionTitle;
    }),
    setTitle: vi.fn(),
    setIcon: vi.fn(),
    setPopup: vi.fn(),
    getPopup: vi.fn(async () => ""),
    show: vi.fn(),
  },
  browsingData: {
    remove: vi.fn(),
  },
  i18n: {
    getMessage: vi.fn((message: string) => message),
  },
};
vi.stubGlobal("browser", browser);

const state = (fqdn: string): RequestState => ({
  fqdn,
  isFrame: false,
  cachePartition: {
    firstParty: "example.com",
    cookieStoreId: "firefox-default",
  },
});

describe("WebcatUI", () => {
  const db = {
    listAllFQDNs: vi.fn(() => ["example.org", "example.com", "webcat.tech"]),
    originKey: (key: string) => `db:origins:${key}`,
  };
  const store = {
    _data: {} as Record<string, unknown>,
    namespace: vi.fn((_: string) => {
      return store;
    }),
    get: vi.fn(async (key: string) => store._data[key]),
    set: vi.fn(async (items: Record<string, unknown>) => {
      Object.assign(store._data, items);
    }),
    getKeys: vi.fn(async () => Object.keys(store._data)),
    remove: vi.fn(async (key: string) => delete store._data[key]),
  };
  let ui: WebcatUI;

  beforeEach(() => {
    vi.resetAllMocks();
    ui = new WebcatUI(
      db as unknown as Database,
      store as unknown as NamespacedKVStore,
      defaults,
    );
  });

  it("shows the warning in all tabs when set, excluding ones already showing an error", async () => {
    await ui.setWarning("my-warning");
    expect(browser.pageAction.setTitle).toHaveBeenCalledTimes(3);
    expect(browser.pageAction.setTitle).toHaveBeenCalledWith({
      tabId: 34,
      title: browser.i18n.getMessage("WEBCAT_webcatNotOperational"),
    });
    expect(browser.pageAction.setTitle).toHaveBeenCalledWith({
      tabId: 1,
      title: browser.i18n.getMessage("WEBCAT_webcatNotOperational"),
    });
    expect(browser.pageAction.setTitle).toHaveBeenCalledWith({
      tabId: 12,
      title: browser.i18n.getMessage("WEBCAT_webcatNotOperational"),
    });
    expect(browser.pageAction.setIcon).toHaveBeenCalledTimes(3);
    expect(browser.pageAction.setIcon).toHaveBeenCalledWith({
      tabId: 34,
      path: defaults.iconPaths({ name: "webcat-error" }),
    });
    expect(browser.pageAction.setIcon).toHaveBeenCalledWith({
      tabId: 1,
      path: defaults.iconPaths({ name: "webcat-error" }),
    });
    expect(browser.pageAction.setIcon).toHaveBeenCalledWith({
      tabId: 12,
      path: defaults.iconPaths({ name: "webcat-error" }),
    });
    expect(browser.pageAction.show).toHaveBeenCalledTimes(3);
    expect(browser.pageAction.show).toHaveBeenCalledWith(34);
    expect(browser.pageAction.show).toHaveBeenCalledWith(1);
    expect(browser.pageAction.show).toHaveBeenCalledWith(12);
  });

  it("shows the default icon when requested", async () => {
    await ui.showIcon(34);
    expect(browser.pageAction.setTitle).toHaveBeenCalledExactlyOnceWith({
      tabId: 34,
      title: browser.i18n.getMessage("WEBCAT_webcatIsVerifying"),
    });
    expect(browser.pageAction.setIcon).toHaveBeenCalledExactlyOnceWith({
      tabId: 34,
      path: defaults.iconPaths({ name: "webcat" }),
    });
    expect(browser.pageAction.show).toHaveBeenCalledExactlyOnceWith(34);
  });

  it("shows the OK icon when requested", async () => {
    await ui.showOKIcon(34, state("example.com"));
    expect(browser.pageAction.setTitle).toHaveBeenCalledExactlyOnceWith({
      tabId: 34,
      title: browser.i18n.getMessage("WEBCAT_webcatVerificationSuccessful"),
    });
    expect(browser.pageAction.setIcon).toHaveBeenCalledExactlyOnceWith({
      tabId: 34,
      path: defaults.iconPaths({ name: "webcat-ok" }),
    });
    expect(browser.pageAction.show).toHaveBeenCalledExactlyOnceWith(34);
  });

  it("shows delegation information with the OK icon", async () => {
    await ui.showOKIcon(34, state("example.com"), "example.com");
    expect(browser.pageAction.setTitle).toHaveBeenCalledExactlyOnceWith({
      tabId: 34,
      title:
        browser.i18n.getMessage("WEBCAT_webcatVerificationSuccessful") +
        " (example.com)",
    });
    expect(browser.pageAction.setIcon).toHaveBeenCalledExactlyOnceWith({
      tabId: 34,
      path: defaults.iconPaths({ name: "webcat-ok" }),
    });
    expect(browser.pageAction.show).toHaveBeenCalledExactlyOnceWith(34);
  });

  it("shows the partial icon on a non-enrolled site when requested", async () => {
    await ui.showPartialIcon(12, state("example.com"));
    expect(browser.pageAction.setTitle).toHaveBeenCalledExactlyOnceWith({
      tabId: 12,
      title: browser.i18n.getMessage("WEBCAT_webcatPartiallyVerified"),
    });
    expect(browser.pageAction.setIcon).toHaveBeenCalledExactlyOnceWith({
      tabId: 12,
      path: defaults.iconPaths({ name: "webcat" }),
    });
    expect(browser.pageAction.show).toHaveBeenCalledExactlyOnceWith(12);
  });

  it("keeps the icon of an enrolled site when a frame verifies", async () => {
    await ui.showOKIcon(34, state("example.com"));
    vi.clearAllMocks();
    await ui.showPartialIcon(34, state("frame.com"));
    expect(browser.pageAction.setTitle).not.toHaveBeenCalled();
    expect(browser.pageAction.setIcon).not.toHaveBeenCalled();
    expect(browser.pageAction.setPopup).toHaveBeenCalledOnce();
  });

  it("does not attempt to show the partial icon on tab ID -1", async () => {
    await ui.showPartialIcon(-1, state("example.com"));
    expect(browser.pageAction.setTitle).not.toHaveBeenCalled();
    expect(browser.pageAction.setIcon).not.toHaveBeenCalled();
    expect(browser.pageAction.show).not.toHaveBeenCalled();
  });

  it("shows a warning in place of the default icon when warnings exist", async () => {
    await ui.setWarning("my-warning");
    vi.clearAllMocks();
    await ui.showIcon(34);
    expect(browser.pageAction.setTitle).toHaveBeenCalledExactlyOnceWith({
      tabId: 34,
      title: browser.i18n.getMessage("WEBCAT_webcatNotOperational"),
    });
    expect(browser.pageAction.setIcon).toHaveBeenCalledExactlyOnceWith({
      tabId: 34,
      path: defaults.iconPaths({ name: "webcat-error" }),
    });
    expect(browser.pageAction.show).toHaveBeenCalledExactlyOnceWith(34);
  });

  it("shows a warning in place of the OK icon when warnings exist", async () => {
    await ui.setWarning("my-warning");
    vi.clearAllMocks();
    await ui.showOKIcon(34, state("example.com"));
    expect(browser.pageAction.setTitle).toHaveBeenCalledExactlyOnceWith({
      tabId: 34,
      title: browser.i18n.getMessage("WEBCAT_webcatNotOperational"),
    });
    expect(browser.pageAction.setIcon).toHaveBeenCalledExactlyOnceWith({
      tabId: 34,
      path: defaults.iconPaths({ name: "webcat-error" }),
    });
    expect(browser.pageAction.show).toHaveBeenCalledExactlyOnceWith(34);
  });

  it("shows a warning in place of the partial icon when warnings exist", async () => {
    await ui.setWarning("my-warning");
    vi.clearAllMocks();
    await ui.showPartialIcon(12, state("example.com"));
    expect(browser.pageAction.setTitle).toHaveBeenCalledExactlyOnceWith({
      tabId: 12,
      title: browser.i18n.getMessage("WEBCAT_webcatNotOperational"),
    });
    expect(browser.pageAction.setIcon).toHaveBeenCalledExactlyOnceWith({
      tabId: 12,
      path: defaults.iconPaths({ name: "webcat-error" }),
    });
    expect(browser.pageAction.show).toHaveBeenCalledExactlyOnceWith(12);
  });

  it("shows the error icon when requested", async () => {
    await ui.showErrorIcon(34);
    expect(browser.pageAction.setTitle).toHaveBeenCalledExactlyOnceWith({
      tabId: 34,
      title: browser.i18n.getMessage("WEBCAT_webcatVerificationFailed"),
    });
    expect(browser.pageAction.setIcon).toHaveBeenCalledExactlyOnceWith({
      tabId: 34,
      path: defaults.iconPaths({ name: "webcat-error" }),
    });
    expect(browser.pageAction.show).toHaveBeenCalledExactlyOnceWith(34);
  });

  it("clears a warning when requested", async () => {
    await ui.setWarning("my-warning");
    await ui.setWarning("my-other-warning");
    await expect(store.namespace("warnings").getKeys()).resolves.toStrictEqual([
      "my-warning",
      "my-other-warning",
    ]);
    const tabs = await browser.tabs.query({});
    tabs.forEach((tab) => {
      if (
        tab._pageActionTitle !==
        browser.i18n.getMessage("WEBCAT_webcatVerificationFailed")
      ) {
        tab._pageActionTitle = browser.i18n.getMessage(
          "WEBCAT_webcatNotOperational",
        );
      }
    });
    browser.tabs.query.mockResolvedValue(tabs);
    vi.clearAllMocks();

    await ui.clearWarning("my-warning");
    await expect(store.namespace("warnings").getKeys()).resolves.toStrictEqual([
      "my-other-warning",
    ]);
    expect(browser.pageAction.setTitle).not.toHaveBeenCalled();
    expect(browser.pageAction.setPopup).not.toHaveBeenCalled();
    expect(browser.pageAction.setIcon).not.toHaveBeenCalled();

    await ui.clearWarning("my-other-warning");
    await expect(store.namespace("warnings").getKeys()).resolves.toStrictEqual(
      [],
    );
    expect(browser.pageAction.setTitle).toHaveBeenCalledTimes(3);
    expect(browser.pageAction.setTitle).toHaveBeenCalledWith({
      tabId: 34,
      title: null,
    });
    expect(browser.pageAction.setTitle).toHaveBeenCalledWith({
      tabId: 1,
      title: null,
    });
    expect(browser.pageAction.setTitle).toHaveBeenCalledWith({
      tabId: 12,
      title: null,
    });
    expect(browser.pageAction.setPopup).toHaveBeenCalledTimes(3);
    expect(browser.pageAction.setPopup).toHaveBeenCalledWith({
      tabId: 34,
      popup: null,
    });
    expect(browser.pageAction.setPopup).toHaveBeenCalledWith({
      tabId: 1,
      popup: null,
    });
    expect(browser.pageAction.setPopup).toHaveBeenCalledWith({
      tabId: 12,
      popup: null,
    });
    expect(browser.pageAction.setIcon).toHaveBeenCalledTimes(3);
    expect(browser.pageAction.setIcon).toHaveBeenCalledWith({
      tabId: 34,
    });
    expect(browser.pageAction.setIcon).toHaveBeenCalledWith({
      tabId: 1,
    });
    expect(browser.pageAction.setIcon).toHaveBeenCalledWith({
      tabId: 12,
    });
  });

  it("shows the error page when requested", async () => {
    const { clearBrowserCaches } = await import("../../src/webcat/utils");

    await ui.showErrorPage(
      {
        tabId: 34,
        state: {
          isFrame: true,
          fqdn: "example.com",
        },
      },
      new WebcatError(WebcatErrorCode.CSP.MISMATCH),
    );
    expect(browser.tabs.update).toHaveBeenCalledExactlyOnceWith(34, {
      loadReplace: false,
      url: browser.runtime.getURL(
        `${defaults.pagePaths({ name: "error" })}#code=ERR_WEBCAT_CSP_MISMATCH&host=example.com`,
      ),
    });
    expect(clearBrowserCaches).toHaveBeenCalledExactlyOnceWith(["example.com"]);
  });

  it("shows the error page on all relevant tabs", async () => {
    const { clearBrowserCaches } = await import("../../src/webcat/utils");

    await ui.showErrorPage(
      {
        tabId: -1,
        state: {
          isFrame: false,
          fqdn: "example.com",
        },
      },
      new WebcatError(WebcatErrorCode.File.MISMATCH, ["/script.js"]),
    );
    expect(browser.tabs.update).toHaveBeenCalledTimes(2);
    expect(browser.tabs.update).toHaveBeenCalledWith(34, {
      loadReplace: true,
      url: browser.runtime.getURL(
        `${defaults.pagePaths({ name: "error" })}#code=ERR_WEBCAT_FILE_MISMATCH&host=example.com&file=%2Fscript.js`,
      ),
    });
    expect(browser.tabs.update).toHaveBeenCalledWith(12, {
      loadReplace: true,
      url: browser.runtime.getURL(
        `${defaults.pagePaths({ name: "error" })}#code=ERR_WEBCAT_FILE_MISMATCH&host=example.com&file=%2Fscript.js`,
      ),
    });
    expect(clearBrowserCaches).toHaveBeenCalledExactlyOnceWith(["example.com"]);
  });

  it("sets and clears warnings based on permission changes", async () => {
    const { clearBrowserCaches } = await import("../../src/webcat/utils");
    const { default: permissions } =
      await import("../../src/browser/permissions");
    vi.mocked(permissions.getMissing).mockReturnValue(new Set(["storage"]));

    const { permissionerror, permissionrestored } = getPermissionCallbacks();
    expect(permissionerror).not.toBeNull();
    expect(permissionrestored).not.toBeNull();
    await permissionerror?.();
    expect(browser.pageAction.setIcon).toHaveBeenCalledTimes(3);
    expect(browser.pageAction.setIcon).toHaveBeenCalledWith({
      tabId: 34,
      path: defaults.iconPaths({ name: "webcat-error" }),
    });
    expect(browser.pageAction.setIcon).toHaveBeenCalledWith({
      tabId: 1,
      path: defaults.iconPaths({ name: "webcat-error" }),
    });
    expect(browser.pageAction.setIcon).toHaveBeenCalledWith({
      tabId: 12,
      path: defaults.iconPaths({ name: "webcat-error" }),
    });

    vi.mocked(permissions.getMissing).mockReturnValue(new Set());
    vi.clearAllMocks();

    await permissionrestored?.();
    expect(clearBrowserCaches).toHaveBeenCalledExactlyOnceWith(
      db.listAllFQDNs(),
    );
    expect(browser.pageAction.setIcon).not.toHaveBeenCalled();
  });
});

describe("WebcatUI popup", () => {
  let ui: WebcatUI;
  const db = { originKey: (key: string) => `db:origins:${key}` };
  const fragment = (call = -1) =>
    new URLSearchParams(
      new URL(
        browser.pageAction.setPopup.mock.calls.at(call)![0].popup,
      ).hash.slice(1),
    );
  const commit = (tabId: number, documentId: string, url: string) =>
    browser.webNavigation.onCommitted.addListener.mock.calls.at(-1)![0]({
      frameId: 0,
      tabId,
      documentId,
      url,
      transitionQualifiers: [],
    });
  beforeEach(() => {
    vi.resetAllMocks();
    browser.runtime.getURL.mockImplementation(
      (path: string) => `moz-extension://webcat/${path}`,
    );
    ui = new WebcatUI(
      db as unknown as Database,
      { namespace: () => ({}) } as unknown as NamespacedKVStore,
      { iconPaths: ({ name }) => name, pagePaths: ({ name }) => name },
    );
  });

  it("sets a verified popup with the origin's storage key and delegation", async () => {
    await ui.showOKIcon(1, state("example.com"), "parent.com");
    const params = fragment();
    expect(params.get("state")).toBe("verified");
    expect(JSON.parse(params.get("origin") ?? "")).toEqual({
      fqdn: "example.com",
      key: "db:origins:example.com?cookieStoreId=firefox-default,firstParty=example.com",
    });
    expect(params.get("delegation")).toBe("parent.com");
  });

  it("sets a verifying popup with the default icon", async () => {
    await ui.showIcon(1);
    expect(fragment().get("state")).toBe("verifying");
  });

  it("sets a failed popup with the error page's code and host", async () => {
    commit(
      1,
      "doc",
      "moz-extension://webcat/error#code=ERR_WEBCAT_X&host=example.com",
    );
    await vi.waitFor(() =>
      expect(browser.pageAction.setPopup).toHaveBeenCalledOnce(),
    );
    const params = fragment();
    expect(params.get("state")).toBe("failed");
    expect(params.get("code")).toBe("ERR_WEBCAT_X");
    expect(params.get("host")).toBe("example.com");
  });

  it("lists verified frames on both not-enrolled and verified pages", async () => {
    // A frame on a page that is not enrolled: partial icon, frames-only popup
    await ui.showPartialIcon(1, state("frame.com"));
    expect(browser.pageAction.setIcon).toHaveBeenCalledExactlyOnceWith({
      tabId: 1,
      path: "webcat",
    });
    let params = fragment();
    expect(params.get("state")).toBe("notCovered");
    expect(params.getAll("frame").map((f) => JSON.parse(f).fqdn)).toEqual([
      "frame.com",
    ]);

    // The page turns out verified: its popup keeps the frame
    await ui.showOKIcon(1, state("example.com"));
    params = fragment();
    expect(params.get("state")).toBe("verified");
    expect(params.getAll("frame")).toHaveLength(1);

    // The same frame verifying twice (headers, then body) is listed once
    await ui.showPartialIcon(1, state("frame.com"));
    expect(browser.pageAction.setPopup).toHaveBeenCalledTimes(2);

    // Another frame is appended without touching the icon
    await ui.showPartialIcon(1, state("other.com"));
    expect(browser.pageAction.setIcon).toHaveBeenCalledTimes(2);
    expect(fragment().getAll("frame")).toHaveLength(2);
  });

  it("forgets a tab's popup when it navigates", async () => {
    await ui.showOKIcon(1, state("example.com"));
    commit(1, "doc2", "https://other.example/");
    await ui.showPartialIcon(1, state("frame.com"));
    const params = fragment();
    expect(params.get("state")).toBe("notCovered");
    expect(params.get("origin")).toBeNull();
  });

  it("ignores a late result for a document the tab has left", async () => {
    commit(1, "doc2", "https://other.example/");
    browser.pageAction.setPopup.mockClear();
    await ui.showOKIcon(1, state("example.com"), undefined, {
      documentId: "doc1",
    });
    expect(browser.pageAction.setPopup).not.toHaveBeenCalled();
    await ui.showPartialIcon(1, state("frame.com"), { documentId: "doc1" });
    expect(browser.pageAction.setPopup).not.toHaveBeenCalled();
    await ui.showPartialIcon(1, state("frame.com"), { documentId: "doc2" });
    expect(fragment().get("state")).toBe("notCovered");
  });
});
