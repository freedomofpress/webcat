import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../src/browser/permissions", () => ({
  default: {
    require: vi.fn().mockReturnValue(vi.fn()),
  },
}));

import {
  BeforeRequestDetails,
  HeadersReceivedDetails,
} from "../../src/browser/requests";
import { WebcatDatabase } from "../../src/webcat/db";
import { HookBuilder } from "../../src/webcat/hookbuilder";
import {
  WebcatError,
  WebcatErrorCode,
} from "../../src/webcat/interfaces/errors";
import { Stateful } from "../../src/webcat/interfaces/requeststate";
import { ResponseValidator } from "../../src/webcat/response";
import { WebcatUI } from "../../src/webcat/ui";

// --- Mocks ---
const mockFilterResponseData = vi.fn();
vi.stubGlobal("browser", {
  webRequest: {
    filterResponseData: mockFilterResponseData,
  },
  browsingData: { remove: vi.fn() },
  tabs: { reload: vi.fn(), update: vi.fn() },
});

describe("ResponseValidator.validateHeaders", () => {
  let ui: WebcatUI;
  let rv: ResponseValidator;
  let details: Stateful<HeadersReceivedDetails>;

  beforeEach(() => {
    ui = {
      showOKIcon: vi.fn(),
      showPartialIcon: vi.fn(),
    } as unknown as WebcatUI;
    rv = new ResponseValidator({} as WebcatDatabase, ui, {} as HookBuilder);
    rv.extractAndValidateHeaders = vi.fn();
    details = {
      url: "https://example.com/",
      type: "main_frame",
      tabId: 123,
      state: {
        pendingOrigin: {
          isRequestSent: vi.fn().mockReturnValue(false),
          isManifestVerified: vi.fn().mockReturnValue(true),
          isFailed: vi.fn().mockReturnValue(false),
          verifyEnrollment: vi.fn(),
          verifyManifest: vi.fn(),
          verifyBaseline: vi.fn(),
          verifyCSP: vi.fn().mockReturnValue(true),
        },
      },
    };
  });

  it("loads an announced new version in the tab instead of reloading it", async () => {
    rv = new ResponseValidator(
      { origins: { delete: vi.fn() } } as unknown as WebcatDatabase,
      ui,
      {} as HookBuilder,
    );
    rv.extractAndValidateHeaders = vi.fn().mockReturnValue(
      new Map([
        ["x-webcat-version", "2.0.0"],
        ["content-security-policy", "default-src 'self'"],
      ]),
    );
    details.state.pendingOrigin.manifest = { version: "1.0.0" };
    details.state.fqdn = "example.com";
    details.state.cachePartition = {
      firstParty: "https://example.com",
      cookieStoreId: "firefox-default",
    };
    await rv.validateHeaders(details);
    expect(browser.tabs.update).toHaveBeenCalledExactlyOnceWith(123, {
      url: "https://example.com/",
    });
    expect(browser.tabs.reload).not.toHaveBeenCalled();
  });

  it("rejects when pendingOrigin is unavailable", async () => {
    delete details.state.pendingOrigin;
    const result = rv.validateHeaders(details);
    await expect(result).rejects.toThrow(
      "missing pendingOrigin in request state",
    );
  });

  it("returns an error when extractAndValidateheaders returns an error", async () => {
    const error = new WebcatError(WebcatErrorCode.Headers.MISSING);
    vi.mocked(rv.extractAndValidateHeaders).mockReturnValueOnce(error);
    const result = await rv.validateHeaders(details);
    expect(result).toBe(error);
  });

  it("shows the OK icon when everything is as expected", async () => {
    vi.mocked(rv.extractAndValidateHeaders).mockReturnValueOnce(
      new Map([["content-security-policy", "policy"]]),
    );
    const result = await rv.validateHeaders(details);
    expect(result).toBeUndefined();
    expect(
      details.state.pendingOrigin.verifyCSP,
    ).toHaveBeenCalledExactlyOnceWith("policy", "/");
  });

  it("shows the partial icon for a sub_frame", async () => {
    vi.mocked(rv.extractAndValidateHeaders).mockReturnValueOnce(
      new Map([["content-security-policy", "policy"]]),
    );
    details.type = "sub_frame";
    const result = await rv.validateHeaders(details);
    expect(result).toBeUndefined();
  });

  it("verifies the enrollment and manifest when in the request_sent state", async () => {
    vi.mocked(rv.extractAndValidateHeaders).mockReturnValueOnce(
      new Map([["content-security-policy", "policy"]]),
    );
    details.state.pendingOrigin.isRequestSent.mockReturnValueOnce(true);
    const result = await rv.validateHeaders(details);
    expect(result).toBeUndefined();
    expect(
      details.state.pendingOrigin.verifyEnrollment,
    ).toHaveBeenCalledExactlyOnceWith(undefined, undefined);
    expect(
      details.state.pendingOrigin.verifyManifest,
    ).toHaveBeenCalledExactlyOnceWith();
    expect(
      details.state.pendingOrigin.verifyCSP,
    ).toHaveBeenCalledExactlyOnceWith("policy", "/");
  });

  it("accepts an enrollment in a header", async () => {
    vi.mocked(rv.extractAndValidateHeaders).mockReturnValueOnce(
      new Map([
        ["content-security-policy", "policy"],
        ["x-webcat-enrollment", "e30="],
      ]),
    );
    details.state.pendingOrigin.isRequestSent.mockReturnValueOnce(true);
    const result = await rv.validateHeaders(details);
    expect(result).toBeUndefined();
    expect(
      details.state.pendingOrigin.verifyEnrollment,
    ).toHaveBeenCalledExactlyOnceWith({}, undefined);
    expect(
      details.state.pendingOrigin.verifyManifest,
    ).toHaveBeenCalledExactlyOnceWith();
    expect(
      details.state.pendingOrigin.verifyCSP,
    ).toHaveBeenCalledExactlyOnceWith("policy", "/");
  });

  it("returns an error on a bad enrollment header", async () => {
    vi.mocked(rv.extractAndValidateHeaders).mockReturnValueOnce(
      new Map([
        ["content-security-policy", "policy"],
        ["x-webcat-enrollment", "bad"],
      ]),
    );
    details.state.pendingOrigin.isRequestSent.mockReturnValueOnce(true);
    const result = await rv.validateHeaders(details);
    expect(result).toStrictEqual(
      new WebcatError(WebcatErrorCode.Headers.ENROLLMENT_MALFORMED),
    );
  });

  it("returns an error when enrollment fails to verify", async () => {
    vi.mocked(rv.extractAndValidateHeaders).mockReturnValueOnce(
      new Map([["content-security-policy", "policy"]]),
    );
    details.state.pendingOrigin.isRequestSent.mockReturnValueOnce(true);
    details.state.pendingOrigin.verifyEnrollment.mockImplementationOnce(() => {
      details.state.pendingOrigin.error = "bad enrollment";
      details.state.pendingOrigin.isFailed.mockReturnValueOnce(true);
    });
    const result = await rv.validateHeaders(details);
    expect(result).toStrictEqual("bad enrollment");
  });

  it("returns an error when manifest fails to verify", async () => {
    vi.mocked(rv.extractAndValidateHeaders).mockReturnValueOnce(
      new Map([["content-security-policy", "policy"]]),
    );
    details.state.pendingOrigin.isRequestSent.mockReturnValueOnce(true);
    details.state.pendingOrigin.verifyManifest.mockImplementationOnce(() => {
      details.state.pendingOrigin.error = "bad manifest";
      details.state.pendingOrigin.isFailed.mockReturnValueOnce(true);
    });
    const result = await rv.validateHeaders(details);
    expect(result).toStrictEqual("bad manifest");
  });
});

describe("ResponseValidator.extractAndValidateHeaders", () => {
  let rv: ResponseValidator;

  beforeEach(() => {
    rv = new ResponseValidator(
      {} as WebcatDatabase,
      {} as WebcatUI,
      {} as HookBuilder,
    );
  });

  it("requires CSP for non-cached responses", () => {
    const details = {
      responseHeaders: [{ name: "x-webcat-version", value: "1.2.3" }],
      fromCache: false,
      state: {},
    } as Stateful<HeadersReceivedDetails>;

    const result = rv.extractAndValidateHeaders(details);

    expect(result).toBeInstanceOf(Error);
    expect((result as { code: string }).code).toBe(
      WebcatErrorCode.Headers.MISSING_CRITICAL,
    );
  });

  it("blocks Origin-Agent-Cluster opt-out", () => {
    const details = {
      responseHeaders: [
        { name: "Origin-Agent-Cluster", value: "?0" },
        { name: "Content-Security-Policy", value: "default-src 'self'" },
      ],
      fromCache: false,
      type: "main_frame",
      state: { isFrame: true },
    } as Stateful<HeadersReceivedDetails>;

    const result = rv.extractAndValidateHeaders(details);

    expect(result).toBeInstanceOf(Error);
    expect((result as { code: string }).code).toBe(
      WebcatErrorCode.Headers.FORBIDDEN,
    );
  });

  it("allows missing CSP for fully cached responses", () => {
    const details = {
      responseHeaders: [{ name: "x-webcat-version", value: "1.2.3" }],
      fromCache: true,
      state: {},
    } as Stateful<HeadersReceivedDetails>;

    const result = rv.extractAndValidateHeaders(details);

    expect(result).toBeInstanceOf(Map);
    expect((result as Map<string, string>).has("content-security-policy")).toBe(
      false,
    );
  });

  it("allows missing CSP for 304 responses", () => {
    const details = {
      responseHeaders: [{ name: "x-webcat-version", value: "1.2.3" }],
      fromCache: false,
      statusCode: 304,
      state: {},
    } as Stateful<HeadersReceivedDetails>;

    const result = rv.extractAndValidateHeaders(details);

    expect(result).toBeInstanceOf(Map);
    expect((result as Map<string, string>).has("content-security-policy")).toBe(
      false,
    );
  });

  it("blocks Location header on sub-resource requests (script)", () => {
    const details = {
      responseHeaders: [
        { name: "Location", value: "/other.js" },
        { name: "Content-Security-Policy", value: "default-src 'self'" },
      ],
      fromCache: false,
      type: "script",
      state: {},
    } as Stateful<HeadersReceivedDetails>;

    const result = rv.extractAndValidateHeaders(details);

    expect(result).toBeInstanceOf(Error);
    expect((result as { code: string }).code).toBe(
      WebcatErrorCode.Headers.LOCATION_SUBRESOURCE,
    );
  });

  it("blocks Location header on sub-resource requests (stylesheet)", () => {
    const details = {
      responseHeaders: [
        { name: "Location", value: "/other.css" },
        { name: "Content-Security-Policy", value: "default-src 'self'" },
      ],
      fromCache: false,
      type: "stylesheet",
      state: {},
    } as Stateful<HeadersReceivedDetails>;

    const result = rv.extractAndValidateHeaders(details);

    expect(result).toBeInstanceOf(Error);
    expect((result as { code: string }).code).toBe(
      WebcatErrorCode.Headers.LOCATION_SUBRESOURCE,
    );
  });

  it("blocks Location header on sub-resource requests (xmlhttprequest)", () => {
    const details = {
      responseHeaders: [
        { name: "Location", value: "/api/other" },
        { name: "Content-Security-Policy", value: "default-src 'self'" },
      ],
      fromCache: false,
      type: "xmlhttprequest",
      state: {},
    } as Stateful<HeadersReceivedDetails>;

    const result = rv.extractAndValidateHeaders(details);

    expect(result).toBeInstanceOf(Error);
    expect((result as { code: string }).code).toBe(
      WebcatErrorCode.Headers.LOCATION_SUBRESOURCE,
    );
  });

  it("allows safe relative Location header on main_frame", () => {
    const details = {
      url: "https://example.com/",
      responseHeaders: [
        { name: "Location", value: "/login" },
        { name: "Content-Security-Policy", value: "default-src 'self'" },
      ],
      fromCache: false,
      type: "main_frame",
      state: { isFrame: true },
    } as Stateful<HeadersReceivedDetails>;

    const result = rv.extractAndValidateHeaders(details);

    expect(result).toBeInstanceOf(Map);
  });

  it("allows safe relative Location header on sub_frame", () => {
    const details = {
      url: "https://example.com/",
      responseHeaders: [
        { name: "Location", value: "/embed" },
        { name: "Content-Security-Policy", value: "default-src 'self'" },
      ],
      fromCache: false,
      type: "sub_frame",
      state: { isFrame: true },
    } as Stateful<HeadersReceivedDetails>;

    const result = rv.extractAndValidateHeaders(details);

    expect(result).toBeInstanceOf(Map);
  });

  it("blocks external Location header even on main_frame", () => {
    const details = {
      url: "https://example.com/",
      responseHeaders: [
        { name: "Location", value: "https://evil.com" },
        { name: "Content-Security-Policy", value: "default-src 'self'" },
      ],
      fromCache: false,
      type: "main_frame",
      state: { isFrame: true },
    } as Stateful<HeadersReceivedDetails>;

    const result = rv.extractAndValidateHeaders(details);

    expect(result).toBeInstanceOf(Error);
    expect((result as { code: string }).code).toBe(
      WebcatErrorCode.Headers.LOCATION_EXTERNAL,
    );
  });
});

describe("ResponseValidator.validateContent", () => {
  let ui: WebcatUI;
  let rv: ResponseValidator;
  let filter: {
    onstart?: () => void;
    ondata?: (event: unknown) => void;
    onstop?: () => Promise<void>;
    close: () => void;
    disconnect: () => void;
    write: () => void;
  };
  let verified: boolean;
  let details: Stateful<BeforeRequestDetails>;

  beforeEach(() => {
    vi.clearAllMocks();
    ui = {
      navigation: {
        getTopLevelDocumentIdForPendingRequest: vi.fn(),
        getTopLevelDocumentIdForTab: vi.fn(),
      },
      showErrorPage: vi.fn(),
      showOKIcon: vi.fn(),
      showPartialIcon: vi.fn(),
    } as unknown as WebcatUI;
    rv = new ResponseValidator(
      { origins: { delete: vi.fn() } } as unknown as WebcatDatabase,
      ui,
      {} as HookBuilder,
    );
    filter = {
      close: vi.fn(),
      disconnect: vi.fn(),
      write: vi.fn(),
    };
    verified = false;
    details = {
      requestId: "request-id",
      url: "https://example.com/path",
      tabId: 1,
      state: {
        fqdn: "example.com",
        pendingOrigin: {
          isManifestVerified() {
            return verified;
          },
          manifest: {
            version: "1.0.0",
            files: {},
          },
        },
      },
      type: "other",
    };
  });

  async function mismatch() {
    mockFilterResponseData.mockReturnValueOnce(filter);
    await rv.validateContent(details);
    verified = true;
    details.state.pendingOrigin.manifest.files["/path"] = "hash";
    details.responseHeaders = [];
    filter.onstart?.();
    filter.ondata?.({ data: new TextEncoder().encode("data").buffer });
    await filter.onstop?.();
    expect(filter.write).toHaveBeenCalledWith(
      new Uint8Array([68, 69, 78, 73, 69, 68]),
    );
    expect(filter.close).toHaveBeenCalled();
    expect(filter.disconnect).not.toHaveBeenCalled();
  }

  it("refreshes the origin on the first mismatching hash", async () => {
    await mismatch();
    expect(browser.tabs.reload).toHaveBeenCalledExactlyOnceWith(1);
    expect(details.state.pendingOrigin.stale).toBe(true);
    expect(ui.showErrorPage).not.toHaveBeenCalled();
  });

  it("rejects when no pendingOrigin is available", async () => {
    delete details.state.pendingOrigin;
    await expect(rv.validateContent(details)).rejects.toThrow(
      "missing pendingOrigin in request state",
    );
  });

  it("throws when manifest is unverified", async () => {
    mockFilterResponseData.mockReturnValueOnce(filter);
    const result = await rv.validateContent(details);
    expect(result).toBeUndefined();
    expect(mockFilterResponseData).toHaveBeenCalledExactlyOnceWith(
      "request-id",
    );

    details.responseHeaders = [];
    expect(filter.onstart).toThrow();
  });

  it("throws when response headers are unavailable", async () => {
    mockFilterResponseData.mockReturnValueOnce(filter);
    const result = await rv.validateContent(details);
    expect(result).toBeUndefined();
    expect(mockFilterResponseData).toHaveBeenCalledExactlyOnceWith(
      "request-id",
    );

    verified = true;
    expect(filter.onstart).toThrow();
  });

  it("allows a pass-through type unfiltered", async () => {
    mockFilterResponseData.mockReturnValueOnce(filter);
    const result = await rv.validateContent(details);
    expect(result).toBeUndefined();
    expect(mockFilterResponseData).toHaveBeenCalledExactlyOnceWith(
      "request-id",
    );

    verified = true;
    details.responseHeaders = [];
    filter.onstart?.();
    expect(filter.close).not.toHaveBeenCalled();
    expect(filter.disconnect).toHaveBeenCalledExactlyOnceWith();
  });

  it("denies a mismatching hash once the same version was refreshed", async () => {
    await mismatch();
    await mismatch();
    expect(browser.tabs.reload).toHaveBeenCalledExactlyOnceWith(1);
    expect(ui.showErrorPage).toHaveBeenCalledExactlyOnceWith(
      details,
      new WebcatError(WebcatErrorCode.File.MISMATCH, [
        "/path",
        "hash",
        "Om6weQ85rIfJTzhWst0sXREOaBFgImGpqSPTuyOtyLc",
      ]),
      true,
    );
  });

  it("allows a response with a matching hash", async () => {
    mockFilterResponseData.mockReturnValueOnce(filter);
    const result = await rv.validateContent(details);
    expect(result).toBeUndefined();
    expect(mockFilterResponseData).toHaveBeenCalledExactlyOnceWith(
      "request-id",
    );

    const data = new TextEncoder().encode("data").buffer;
    verified = true;
    details.state.pendingOrigin.manifest.files["/path"] =
      "Om6weQ85rIfJTzhWst0sXREOaBFgImGpqSPTuyOtyLc";
    details.responseHeaders = [];
    filter.onstart?.();
    filter.ondata?.({ data });
    await filter.onstop?.();
    expect(filter.write).toHaveBeenCalledExactlyOnceWith(data);
    expect(filter.close).toHaveBeenCalledExactlyOnceWith();
    expect(filter.disconnect).not.toHaveBeenCalled();
    expect(ui.showErrorPage).not.toHaveBeenCalled();
    expect(ui.showOKIcon).not.toHaveBeenCalled();
    expect(ui.showPartialIcon).not.toHaveBeenCalled();
  });

  it("passes an upstream extension's prefix through when it delivers the marker inside one chunk", async () => {
    details.type = "sub_frame";
    details.tabId = 123;
    const marker = { onstart: () => {}, write: vi.fn() };
    mockFilterResponseData.mockReturnValueOnce(marker);
    rv.markContent(details);
    marker.onstart();
    mockFilterResponseData.mockReturnValueOnce(filter);
    await rv.validateContent(details);
    verified = true;
    details.state.pendingOrigin.manifest.files["/path"] =
      "Om6weQ85rIfJTzhWst0sXREOaBFgImGpqSPTuyOtyLc";
    details.responseHeaders = [];
    filter.onstart?.();
    // An extension that buffers the response writes its patch, the marker
    // and the content in a single chunk
    const enc = new TextEncoder();
    const markerBytes = new Uint8Array(marker.write.mock.calls[0][0]);
    const chunk = new Uint8Array([
      ...enc.encode("patch;"),
      ...markerBytes,
      ...enc.encode("data"),
    ]);
    filter.ondata?.({ data: chunk.buffer });
    await filter.onstop?.();
    expect(
      filter.write.mock.calls.map((c) => new TextDecoder().decode(c[0])),
    ).toStrictEqual(["patch;", "data"]);
    expect(ui.showErrorPage).not.toHaveBeenCalled();
  });

  it("marks a request once across repeated header events, and again after its filter errors", async () => {
    details.type = "sub_frame";
    const marker = {
      onstart: () => {},
      write: vi.fn(),
      onerror: undefined as undefined | (() => void),
    };
    mockFilterResponseData.mockReturnValueOnce(marker);
    rv.markContent(details);
    rv.markContent(details);
    expect(mockFilterResponseData).toHaveBeenCalledTimes(1);
    marker.onerror?.();
    mockFilterResponseData.mockReturnValueOnce(marker);
    rv.markContent(details);
    expect(mockFilterResponseData).toHaveBeenCalledTimes(2);
  });

  it("recognises the marker split across chunks", async () => {
    details.type = "sub_frame";
    details.tabId = 123;
    const marker = { onstart: () => {}, write: vi.fn() };
    mockFilterResponseData.mockReturnValueOnce(marker);
    rv.markContent(details);
    marker.onstart();
    mockFilterResponseData.mockReturnValueOnce(filter);
    await rv.validateContent(details);
    verified = true;
    details.state.pendingOrigin.manifest.files["/path"] =
      "Om6weQ85rIfJTzhWst0sXREOaBFgImGpqSPTuyOtyLc";
    details.responseHeaders = [];
    filter.onstart?.();
    const markerBytes = new Uint8Array(marker.write.mock.calls[0][0]);
    filter.ondata?.({ data: markerBytes.slice(0, 20).buffer });
    filter.ondata?.({ data: markerBytes.slice(20).buffer });
    filter.ondata?.({ data: new TextEncoder().encode("data").buffer });
    await filter.onstop?.();
    expect(
      filter.write.mock.calls.map((c) => new TextDecoder().decode(c[0])),
    ).toStrictEqual(["data"]);
    expect(ui.showErrorPage).not.toHaveBeenCalled();
  });

  it("shows the partial icon for a verified sub_frame", async () => {
    vi.mocked(
      ui.navigation.getTopLevelDocumentIdForPendingRequest,
    ).mockResolvedValueOnce("document-id");
    vi.mocked(ui.navigation.getTopLevelDocumentIdForTab).mockResolvedValueOnce(
      "document-id",
    );
    details.type = "sub_frame";
    details.tabId = 123;
    // Frames require the end marker; capture it from markContent
    const marker = { onstart: () => {}, write: vi.fn() };
    mockFilterResponseData.mockReturnValueOnce(marker);
    rv.markContent(details);
    marker.onstart();

    mockFilterResponseData.mockReturnValueOnce(filter);
    await rv.validateContent(details);

    const data = new TextEncoder().encode("data").buffer;
    verified = true;
    details.state.pendingOrigin.manifest.files["/path"] =
      "Om6weQ85rIfJTzhWst0sXREOaBFgImGpqSPTuyOtyLc";
    details.responseHeaders = [];
    filter.onstart?.();
    filter.ondata?.({ data: marker.write.mock.calls[0][0].slice().buffer });
    filter.ondata?.({ data });
    await filter.onstop?.();
    expect(filter.write).toHaveBeenCalledExactlyOnceWith(data);
    expect(ui.showOKIcon).not.toHaveBeenCalled();
    expect(ui.showPartialIcon).toHaveBeenCalledExactlyOnceWith(
      123,
      details.state,
      {
        documentId: "document-id",
      },
    );
  });
});
