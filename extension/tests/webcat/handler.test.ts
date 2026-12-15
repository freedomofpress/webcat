import { describe, expect, it, vi } from "vitest";

vi.mock("../../src/browser/permissions", () => ({
  default: {
    require: vi.fn().mockReturnValue(vi.fn()),
    addEventListener: vi.fn(),
  },
}));

import { RequestDetailsBase, RequestEvent } from "../../src/browser/requests";
import { defaults } from "../../src/config";
import { CacheKey } from "../../src/webcat/cache";
import { WebcatDatabase } from "../../src/webcat/db";
import { WebcatRequestHandler } from "../../src/webcat/handler";
import { WebcatUI } from "../../src/webcat/ui";

const mockStorageGet = vi.fn().mockResolvedValue({});
const mockStorageSet = vi.fn();
const mockAddOnCommitted = vi.fn();
const mockGetURL = vi.fn();
const mockGetPlatformInfo = vi.fn(async () => ({ os: "linux" }));
const mockAddOnConnect = vi.fn();
const mockAddOnRemoved = vi.fn();
const mockAddOnVisitRemoved = vi.fn();
const mockTabsQuery = vi.fn();
const mockAddOnWindowRemoved = vi.fn();
const mockWindowsGetAll = vi.fn();
// Remaining history: items whose URL contains the searched text
const mockHistorySearch = vi.fn(async ({ text }: { text: string }) =>
  history.filter((url) => url.includes(text)).map((url) => ({ url })),
);
let history: string[] = [];
const mockAddOnBeforeRequest = vi.fn();
const mockRemoveOnBeforeRequest = vi.fn();
const mockAddOnBeforeSendHeaders = vi.fn();
const mockRemoveOnBeforeSendHeaders = vi.fn();
const mockAddOnHeadersReceived = vi.fn();
const mockRemoveOnHeadersReceived = vi.fn();
const mockAddOnErrorOccurred = vi.fn();
const mockRemoveOnErrorOccurred = vi.fn();
const mockAddOnCompleted = vi.fn();
const mockRemoveOnCompleted = vi.fn();
const mockGetRegisteredConentScripts = vi.fn().mockResolvedValue([]);
const mockRegisterContentScripts = vi.fn();
const mockUnregisterContentScripts = vi.fn();
const mockRemoveBrowsingData = vi.fn();
const mockGetAllFrames = vi.fn();

vi.stubGlobal("browser", {
  storage: {
    local: {
      get: mockStorageGet,
      set: mockStorageSet,
      remove: vi.fn(),
    },
    session: {
      get: mockStorageGet,
      set: mockStorageSet,
      remove: vi.fn(),
      clear: vi.fn(),
    },
  },
  webNavigation: {
    onCommitted: {
      addListener: mockAddOnCommitted,
    },
    getAllFrames: mockGetAllFrames,
  },
  runtime: {
    getPlatformInfo: mockGetPlatformInfo,
    getURL: mockGetURL,
    onConnect: {
      addListener: mockAddOnConnect,
    },
  },
  windows: {
    onRemoved: {
      addListener: mockAddOnWindowRemoved,
    },
    getAll: mockWindowsGetAll,
  },
  history: {
    onVisitRemoved: {
      addListener: mockAddOnVisitRemoved,
    },
    search: mockHistorySearch,
  },
  publicSuffix: {
    getDomain: (host: string) => host.split(".").slice(-2).join("."),
  },
  webRequest: {
    onBeforeRequest: {
      addListener: mockAddOnBeforeRequest,
      removeListener: mockRemoveOnBeforeRequest,
    },
    onBeforeSendHeaders: {
      addListener: mockAddOnBeforeSendHeaders,
      removeListener: mockRemoveOnBeforeSendHeaders,
    },
    onHeadersReceived: {
      addListener: mockAddOnHeadersReceived,
      removeListener: mockRemoveOnHeadersReceived,
    },
    onErrorOccurred: {
      addListener: mockAddOnErrorOccurred,
      removeListener: mockRemoveOnErrorOccurred,
    },
    onCompleted: {
      addListener: mockAddOnCompleted,
      removeListener: mockRemoveOnCompleted,
    },
  },
  scripting: {
    getRegisteredContentScripts: mockGetRegisteredConentScripts,
    registerContentScripts: mockRegisterContentScripts,
    unregisterContentScripts: mockUnregisterContentScripts,
  },
  browsingData: {
    remove: mockRemoveBrowsingData,
  },
  tabs: {
    update: vi.fn().mockResolvedValue({}),
    query: mockTabsQuery,
    onRemoved: {
      addListener: mockAddOnRemoved,
    },
  },
});

vi.stubGlobal("window", {
  matchMedia: vi.fn().mockReturnValue({ matches: false }),
});

// The addListener mocks accumulate across tests, so take the callback from the
// handler just constructed, which registered last.
const lastListener = (mock: ReturnType<typeof vi.fn>) => {
  const calls = mock.mock.calls;
  return calls[calls.length - 1][0] as (id: number) => Promise<void>;
};

describe("WebcatRequestHandler", () => {
  it("should bind atomically", async () => {
    // Mock browser.scripting.getRegisteredContentScripts so that the first
    // call gets delayed and only resolves after the second.
    mockGetRegisteredConentScripts
      .mockImplementationOnce(() => {
        return {
          then(f: (x: unknown) => void) {
            queueMicrotask(() => f([]));
          },
        };
      })
      .mockImplementationOnce(() => {
        return {
          then(f: (x: unknown) => void) {
            f([]);
          },
        };
      });

    // Race two bind calls
    const db = new WebcatDatabase(defaults);
    const ui = new WebcatUI(db, db.namespace("ui"), defaults);
    const wrh = new WebcatRequestHandler(db, ui, defaults);
    const bind1 = wrh.bind(["example.com"]);
    const bind2 = wrh.bind(["example.org"]);
    await Promise.all([bind1, bind2]);

    // Check the mock call order
    expect(mockRegisterContentScripts).toHaveBeenCalledTimes(2);
    expect(
      mockRegisterContentScripts.mock.calls[0][0][0].matches,
    ).toStrictEqual(["http://example.com/*", "https://example.com/*"]);
    expect(
      mockRegisterContentScripts.mock.calls[1][0][0].matches,
    ).toStrictEqual(["http://example.org/*", "https://example.org/*"]);
  });

  it("should keep its verdict when an embedder listener allows the request later", async () => {
    const errorLog = vi.spyOn(console, "error").mockImplementation(() => {});
    const db = new WebcatDatabase(defaults);
    const ui = new WebcatUI(db, db.namespace("ui"), defaults);
    const wrh = new WebcatRequestHandler(db, ui, defaults);
    // An embedding extension adds its own policy check on the same event;
    // it is satisfied and allows, finishing after WEBCAT rejected the response
    wrh.addEventListener("headersreceived", async (event) => {
      using blockingResponse = event.createBlockingResponse();
      await new Promise((resolve) => setTimeout(resolve, 20));
      blockingResponse.cancel = false;
    });
    // No responseHeaders: WEBCAT's header validation fails with HEADERS_MISSING
    const details = Object.assign(new RequestDetailsBase(), {
      requestId: "1",
      tabId: 7,
      url: "https://example.com/",
      state: { fqdn: "example.com", isFrame: true, pendingOrigin: {} },
    });
    const event = new RequestEvent("headersreceived", details as never);
    wrh.dispatchEvent(event);

    await expect(event.ready()).resolves.toMatchObject({ cancel: true });
    errorLog.mockRestore();
  });

  it("partitions origin state by container", async () => {
    const db = new WebcatDatabase(defaults);
    const ui = new WebcatUI(db, db.namespace("ui"), defaults);
    const wrh = new WebcatRequestHandler(db, ui, defaults);
    mockGetAllFrames.mockResolvedValue([
      { frameId: 0, url: "https://embedder.example/page" },
    ]);
    const details = Object.assign(new RequestDetailsBase(), {
      requestId: "2",
      tabId: 7,
      frameId: 5,
      type: "script",
      url: "https://enrolled.example/app.js",
      documentUrl: "https://enrolled.example/",
      frameAncestors: [{ url: "https://embedder.example/page", frameId: 0 }],
      cookieStoreId: "firefox-container-2",
    }) as RequestDetailsBase & {
      state?: { cachePartition: { firstParty: string; cookieStoreId: string } };
    };
    wrh.dispatchEvent(new RequestEvent("beforerequest", details as never));

    await vi.waitFor(() => expect(details.state).toBeDefined());
    expect(details.state?.cachePartition).toMatchObject({
      firstParty: "https://embedder.example",
      cookieStoreId: "firefox-container-2",
    });
  });

  it("forgets origin state when its pages leave history", async () => {
    const db = new WebcatDatabase(defaults);
    const ui = new WebcatUI(db, db.namespace("ui"), defaults);
    new WebcatRequestHandler(db, ui, defaults);
    const onVisitRemoved = mockAddOnVisitRemoved.mock.calls[0][0];
    const key = (fqdn: string, firstParty: string) =>
      CacheKey(fqdn, { firstParty, cookieStoreId: "firefox-default" });
    const enrolled = key("enrolled.example", "https://enrolled.example");
    const embedded = key("widget.example", "https://enrolled.example");
    const subdomain = key("cdn.enrolled.example", "https://other.example");
    const other = key("other.example", "https://other.example");
    const opaque = key("other.example", "42");
    for (const k of [enrolled, embedded, subdomain, other, opaque]) {
      await db.origins.set(k, {} as never);
      await db.nonOrigins.add(k);
    }
    const privateKey = CacheKey("cdn.enrolled.example", {
      firstParty: "https://other.example",
      cookieStoreId: "firefox-private",
    });
    vi.spyOn(db.baselines, "getKeys").mockImplementation(async (_, area) =>
      area === "session" ? [privateKey] : [subdomain, other],
    );
    const removeBaseline = vi
      .spyOn(db.baselines, "remove")
      .mockResolvedValue(undefined);
    const clearBaselines = vi
      .spyOn(db.baselines, "clear")
      .mockResolvedValue(undefined);

    // Deleting one page of enrolled.example while another remains: nothing goes
    history = ["https://enrolled.example/other", "https://other.example/page"];
    await onVisitRemoved({
      allHistory: false,
      urls: ["https://enrolled.example/page"],
    });
    expect(await db.origins.keys()).toEqual([
      enrolled,
      embedded,
      subdomain,
      other,
      opaque,
    ]);

    // Forgetting enrolled.example: the site itself, what it embedded, and
    // its subdomain under another site all go
    history = ["https://other.example/page", "https://notenrolled.example/"];
    await onVisitRemoved({
      allHistory: false,
      urls: ["file:///tmp/notes.txt", "https://www.enrolled.example/page"],
    });
    expect(await db.origins.keys()).toEqual([other, opaque]);
    expect(await db.nonOrigins.values()).toEqual([other, opaque]);
    expect(removeBaseline.mock.calls).toEqual([
      [subdomain, "local"],
      [privateKey, "session"],
    ]);

    // A removal the extension never saw: other.example is gone from history
    history = ["https://notother.example/"];
    await onVisitRemoved({ allHistory: false, urls: ["https://x.example/"] });
    expect(await db.origins.keys()).toEqual([opaque]);
    expect(await db.nonOrigins.values()).toEqual([opaque]);

    vi.spyOn(db.origins, "keys").mockRejectedValueOnce(new Error("storage"));
    await onVisitRemoved({ allHistory: false, urls: ["https://x.example/"] });
    expect(await db.origins.keys()).toEqual([]);
    expect(await db.nonOrigins.values()).toEqual([]);

    await onVisitRemoved({ allHistory: true, urls: [] });
    expect(await db.origins.keys()).toEqual([]);
    expect(await db.nonOrigins.values()).toEqual([]);
    expect(clearBaselines).toHaveBeenCalledWith("", "session");
  });

  const seedPrivate = async (db: WebcatDatabase) => {
    const key = (cookieStoreId: string) =>
      CacheKey("a.example", { firstParty: "https://a.example", cookieStoreId });
    const normal = key("firefox-default");
    const priv = key("firefox-private");
    for (const k of [normal, priv]) {
      await db.origins.set(k, {} as never);
      await db.nonOrigins.add(k);
    }
    // As on Fenix, a normal baseline shares the session area
    vi.spyOn(db.baselines, "getKeys").mockImplementation(async (_, area) =>
      area === "session" ? [normal, priv] : [],
    );
    const removeBaseline = vi
      .spyOn(db.baselines, "remove")
      .mockResolvedValue(undefined);
    return { normal, priv, removeBaseline };
  };

  it("forgets private-window state once the last private window closes", async () => {
    const db = new WebcatDatabase(defaults);
    const ui = new WebcatUI(db, db.namespace("ui"), defaults);
    new WebcatRequestHandler(db, ui, defaults);
    const onWindowRemoved = lastListener(mockAddOnWindowRemoved);
    const onTabRemoved = lastListener(mockAddOnRemoved);
    const { normal, priv, removeBaseline } = await seedPrivate(db);

    // Tabs closing do not count while the windows API is there
    const queries = mockTabsQuery.mock.calls.length;
    await onTabRemoved(1);
    expect(mockTabsQuery.mock.calls.length).toBe(queries);

    mockWindowsGetAll.mockResolvedValue([{ incognito: true }]);
    await onWindowRemoved(1);
    expect(await db.origins.keys()).toEqual([normal, priv]);

    mockWindowsGetAll.mockResolvedValue([{ incognito: false }]);
    await onWindowRemoved(2);
    expect(await db.origins.keys()).toEqual([normal]);
    expect(await db.nonOrigins.values()).toEqual([normal]);
    expect(removeBaseline).toHaveBeenCalledExactlyOnceWith(priv, "session");
  });

  it("forgets private-window state once the last private tab closes without the windows API", async () => {
    const { windows } = browser;
    Reflect.deleteProperty(browser, "windows");
    const db = new WebcatDatabase(defaults);
    const ui = new WebcatUI(db, db.namespace("ui"), defaults);
    try {
      new WebcatRequestHandler(db, ui, defaults);
    } finally {
      Object.assign(browser, { windows });
    }
    const onTabRemoved = lastListener(mockAddOnRemoved);
    const { normal, priv, removeBaseline } = await seedPrivate(db);

    // Another private tab remains: nothing goes
    mockTabsQuery.mockResolvedValue([
      { id: 1, incognito: true },
      { id: 2, incognito: true },
      { id: 3, incognito: false },
    ]);
    await onTabRemoved(1);
    expect(await db.origins.keys()).toEqual([normal, priv]);
    expect(removeBaseline).not.toHaveBeenCalled();

    // The window closes: both private tabs are still listed when the second
    // one is reported removed, and it was the last private one
    await onTabRemoved(2);
    expect(await db.origins.keys()).toEqual([normal]);
    expect(await db.nonOrigins.values()).toEqual([normal]);
    expect(removeBaseline).toHaveBeenCalledExactlyOnceWith(priv, "session");
  });

  it("starts without the history API", async () => {
    const { history } = browser;
    const listeners = mockAddOnVisitRemoved.mock.calls.length;
    Reflect.deleteProperty(browser, "history");
    try {
      const db = new WebcatDatabase(defaults);
      const ui = new WebcatUI(db, db.namespace("ui"), defaults);
      new WebcatRequestHandler(db, ui, defaults);
    } finally {
      Object.assign(browser, { history });
    }
    expect(mockAddOnVisitRemoved.mock.calls.length).toBe(listeners);
  });

  it("records a worker script's first party before its body is released", async () => {
    const errorLog = vi.spyOn(console, "error").mockImplementation(() => {});
    const db = new WebcatDatabase(defaults);
    const ui = new WebcatUI(db, db.namespace("ui"), defaults);
    const wrh = new WebcatRequestHandler(db, ui, defaults);
    // Missing responseHeaders: validation fails after the record is written
    const details = Object.assign(new RequestDetailsBase(), {
      requestId: "7",
      tabId: 7,
      url: "https://enrolled.example/workers/worker.js",
      requestHeaders: [{ name: "Sec-Fetch-Dest", value: "worker" }],
      state: {
        fqdn: "enrolled.example",
        isFrame: false,
        pendingOrigin: {},
        cachePartition: {
          firstParty: "https://embedder.example",
          cookieStoreId: "firefox-default",
        },
      },
    });
    const event = new RequestEvent("headersreceived", details as never);
    wrh.dispatchEvent(event);

    await expect(event.ready()).resolves.toMatchObject({ cancel: true });
    const records = mockStorageSet.mock.calls.flatMap(([items]) =>
      Object.entries(items).filter(([key]) => key.endsWith("workers:7")),
    );
    expect(records).toHaveLength(1);
    expect(records[0][1]).toEqual({
      navigation: 0,
      scripts: {
        "https://enrolled.example/workers/worker.js": {
          firstParty: "https://embedder.example",
          navigation: 0,
        },
      },
    });
    errorLog.mockRestore();
  });

  it("cancels a request it cannot attribute to a first party", async () => {
    mockGetAllFrames.mockRejectedValue(new Error("Invalid tab ID: 7"));
    const db = new WebcatDatabase(defaults);
    const ui = new WebcatUI(db, db.namespace("ui"), defaults);
    const wrh = new WebcatRequestHandler(db, ui, defaults);
    const details = Object.assign(new RequestDetailsBase(), {
      requestId: "6",
      tabId: 7,
      frameId: 0,
      type: "script",
      url: "https://enrolled.example/workers/import.js",
      documentUrl: "https://enrolled.example/workers/worker.js",
    });
    const event = new RequestEvent("beforerequest", details as never);
    wrh.dispatchEvent(event);

    await expect(event.ready()).resolves.toMatchObject({ cancel: true });
  });

  it("shows an internal error page when a listener throws", async () => {
    const errorLog = vi.spyOn(console, "error").mockImplementation(() => {});
    const db = new WebcatDatabase(defaults);
    const ui = new WebcatUI(db, db.namespace("ui"), defaults);
    const wrh = new WebcatRequestHandler(db, ui, defaults);
    const showErrorPage = vi
      .spyOn(ui, "showErrorPage")
      .mockResolvedValue(undefined);
    const details = Object.assign(new RequestDetailsBase(), {
      requestId: "8",
      tabId: 7,
      type: "main_frame",
      url: "https://enrolled.example/",
      state: {
        fqdn: "enrolled.example",
        isFrame: true,
        cachePartition: {
          firstParty: "https://enrolled.example",
          cookieStoreId: "firefox-default",
        },
      },
    });
    const event = new RequestEvent("headersreceived", details as never);
    wrh.dispatchEvent(event);

    await expect(event.ready()).resolves.toMatchObject({ cancel: true });
    expect(showErrorPage).toHaveBeenCalledWith(
      details,
      expect.objectContaining({
        code: "ERR_WEBCAT_INTERNAL_UNEXPECTED",
        details: ["Error: missing pendingOrigin in request state"],
      }),
    );
    errorLog.mockRestore();
  });

  it("lets a first-party worker script through to attribution", async () => {
    const db = new WebcatDatabase(defaults);
    db.enrollments.get = vi.fn().mockResolvedValue([1, 2, 3, 4]);
    const ui = new WebcatUI(db, db.namespace("ui"), defaults);
    const wrh = new WebcatRequestHandler(db, ui, defaults);
    const details = Object.assign(new RequestDetailsBase(), {
      requestId: "4",
      tabId: -1,
      frameId: -1,
      type: "script",
      thirdParty: false,
      url: "https://enrolled.example/workers/shared.js",
      documentUrl: "https://enrolled.example/",
    }) as RequestDetailsBase & {
      state?: { cachePartition: { firstParty: string } };
    };
    wrh.dispatchEvent(new RequestEvent("beforerequest", details as never));

    await vi.waitFor(() => expect(details.state).toBeDefined());
    expect(details.state?.cachePartition.firstParty).toBe(
      "https://enrolled.example",
    );
  });

  it("refuses the script of a worker running in a third-party context", async () => {
    const db = new WebcatDatabase(defaults);
    const ui = new WebcatUI(db, db.namespace("ui"), defaults);
    const wrh = new WebcatRequestHandler(db, ui, defaults);
    // A SharedWorker created by enrolled.example while embedded cross-site:
    // tabId -1, flagged third-party, same-origin with its document
    const details = Object.assign(new RequestDetailsBase(), {
      requestId: "3",
      tabId: -1,
      frameId: -1,
      type: "script",
      thirdParty: true,
      url: "https://enrolled.example/workers/shared.js",
      documentUrl: "https://enrolled.example/",
    });
    const event = new RequestEvent("beforerequest", details as never);
    wrh.dispatchEvent(event);

    await expect(event.ready()).resolves.toMatchObject({ cancel: true });
  });

  it("waits for the platform lookup on first bind", async () => {
    const platform = Promise.withResolvers<{ os: string }>();
    mockGetPlatformInfo.mockReturnValueOnce(platform.promise);
    const db = new WebcatDatabase(defaults);
    const ui = new WebcatUI(db, db.namespace("ui"), defaults);
    const wrh = new WebcatRequestHandler(db, ui, defaults);
    const bound = vi.fn();
    const binding = wrh.bind(["example.com"]).then(bound);

    await new Promise<void>((resolve) => setImmediate(resolve));
    expect(bound).not.toHaveBeenCalled();
    platform.resolve({ os: "android" });
    await binding;
    expect(bound).toHaveBeenCalledOnce();
  });
});
