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

  it("does not show the partial icon on an enrolled site", async () => {
    await ui.showPartialIcon(34, state("example.com"));
    expect(browser.pageAction.setTitle).not.toHaveBeenCalled();
    expect(browser.pageAction.setIcon).not.toHaveBeenCalled();
    expect(browser.pageAction.show).not.toHaveBeenCalled();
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
  beforeEach(() => {
    vi.resetAllMocks();
    ui = new WebcatUI(
      {} as Database,
      { namespace: () => ({}) } as unknown as NamespacedKVStore,
      { iconPaths: ({ name }) => name, pagePaths: ({ name }) => name },
    );
  });

  it("sets a popup with the origin entry and delegation", async () => {
    await ui.showOKIcon(1, state("example.com"), "parent.com");
    const popup = new URL(browser.pageAction.setPopup.mock.calls[0][0].popup);
    const params = new URLSearchParams(popup.hash.slice(1));
    expect(JSON.parse(params.get("origin") ?? "")).toEqual({
      fqdn: "example.com",
      key: "example.com?cookieStoreId=firefox-default,firstParty=example.com",
    });
    expect(params.get("delegation")).toBe("parent.com");
  });

  it("appends verified frames to an existing OK popup", async () => {
    browser.pageAction.getTitle.mockResolvedValue("WEBCAT_webcatVerifying");
    browser.pageAction.getPopup.mockResolvedValueOnce("");
    await ui.showPartialIcon(1, state("frame.com"));
    expect(browser.pageAction.setPopup).not.toHaveBeenCalled();

    await ui.showOKIcon(1, state("example.com"));
    browser.pageAction.getPopup.mockResolvedValueOnce(
      browser.pageAction.setPopup.mock.calls[0][0].popup,
    );
    await ui.showPartialIcon(1, state("frame.com"));
    const popup = new URL(browser.pageAction.setPopup.mock.calls[1][0].popup);
    const params = new URLSearchParams(popup.hash.slice(1));
    expect(JSON.parse(params.get("origin") ?? "").fqdn).toBe("example.com");
    expect(params.getAll("frame").map((f) => JSON.parse(f).fqdn)).toEqual([
      "frame.com",
    ]);

    // The same frame verifying twice (headers, then body) is listed once
    browser.pageAction.getPopup.mockResolvedValueOnce(popup.href);
    await ui.showPartialIcon(1, state("frame.com"));
    expect(browser.pageAction.setPopup).toHaveBeenCalledTimes(2);
  });

  it("marks a not-enrolled tab partial with a frames-only popup", async () => {
    browser.pageAction.getTitle.mockResolvedValue("WEBCAT_webcatNotEnrolled");
    browser.pageAction.getPopup.mockResolvedValueOnce("");
    await ui.showPartialIcon(1, state("frame.com"));
    const popup = new URL(browser.pageAction.setPopup.mock.calls[0][0].popup);
    const params = new URLSearchParams(popup.hash.slice(1));
    expect(params.get("origin")).toBeNull();
    expect(params.getAll("frame")).toHaveLength(1);
  });
});
