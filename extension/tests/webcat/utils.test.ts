import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("../../src/browser/permissions", () => ({
  default: {
    require: vi.fn().mockReturnValue(vi.fn()),
  },
}));

import {
  clearBrowserCaches,
  getFQDN,
  isExtensionRequest,
  isSameOriginURL,
  validateProtocolAndPort,
} from "./../../src/webcat/utils";

const mockRemove = vi.fn();
vi.stubGlobal("browser", {
  browsingData: {
    remove: mockRemove,
  },
});

function arrayBufferToHex(buffer: Uint8Array | ArrayBuffer) {
  const array = Array.from(new Uint8Array(buffer));
  return array.map((b) => b.toString(16).padStart(2, "0")).join("");
}

describe("getFQDN", () => {
  it("should extract the hostname from a valid URL", () => {
    expect(getFQDN("https://example.com/path")).toBe("example.com");
    expect(getFQDN("http://sub.domain.example.com:8080/test")).toBe(
      "sub.domain.example.com",
    );
  });

  it("should handle URLs with query parameters and fragments", () => {
    expect(getFQDN("https://example.com?query=123#fragment")).toBe(
      "example.com",
    );
  });

  it("should throw an error for invalid URLs", () => {
    expect(() => getFQDN("not-a-url")).toThrow();
  });
});

describe("validateProtocolAndPort", () => {
  it("allows https with default port", () => {
    const url = new URL("https://example.com");
    expect(validateProtocolAndPort(url)).toBe(true);
  });

  it("allows https with explicit port 443", () => {
    const url = new URL("https://example.com:443");
    expect(validateProtocolAndPort(url)).toBe(true);
  });

  it("allows http with default port", () => {
    const url = new URL("http://example.com");
    expect(validateProtocolAndPort(url)).toBe(true);
  });

  it("allows http with explicit port 80", () => {
    const url = new URL("http://example.com:80");
    expect(validateProtocolAndPort(url)).toBe(true);
  });

  it("rejects https with a non-standard port", () => {
    const url = new URL("https://example.com:8443");
    expect(validateProtocolAndPort(url)).toBe(false);
  });

  it("rejects http with a non-standard port", () => {
    const url = new URL("http://example.com:8080");
    expect(validateProtocolAndPort(url)).toBe(false);
  });

  it("rejects unsupported protocol (ftp)", () => {
    const url = new URL("ftp://example.com");
    expect(validateProtocolAndPort(url)).toBe(false);
  });

  it("rejects unsupported protocol (file)", () => {
    const url = new URL("file:///etc/passwd");
    expect(validateProtocolAndPort(url)).toBe(false);
  });

  it("rejects data: URLs", () => {
    const url = new URL("data:text/plain,hello");
    expect(validateProtocolAndPort(url)).toBe(false);
  });
});

describe("isSameOriginURL", () => {
  it("allows absolute-path relative locations", () => {
    expect(isSameOriginURL("/", "https://example.com/path/?q=1")).toBe(true);
    expect(isSameOriginURL("/login", "https://example.com/path/?q=1")).toBe(
      true,
    );
    expect(isSameOriginURL("/a/b/c", "https://example.com/path/?q=1")).toBe(
      true,
    );
  });

  it("allows parent-relative paths", () => {
    expect(isSameOriginURL("../login", "https://example.com/path/?q=1")).toBe(
      true,
    );
    expect(isSameOriginURL("../a/b", "https://example.com/path/?q=1")).toBe(
      true,
    );
  });

  it("allows same-relative paths", () => {
    expect(isSameOriginURL("./login", "https://example.com/path/?q=1")).toBe(
      true,
    );
  });

  it("allows whitespace", () => {
    expect(isSameOriginURL(" /login ", "https://example.com/path/?q=1")).toBe(
      true,
    );
    expect(isSameOriginURL("  ../login", "https://example.com/path/?q=1")).toBe(
      true,
    );
  });

  it("rejects cross-origin protocol-relative URLs", () => {
    expect(isSameOriginURL("//evil.com", "https://example.com/path/?q=1")).toBe(
      false,
    );
    expect(
      isSameOriginURL("///evil.com", "https://example.com/path/?q=1"),
    ).toBe(false);
  });

  it("allows same-origin protocol-relative URLs", () => {
    expect(
      isSameOriginURL("//example.com", "https://example.com/path/?q=1"),
    ).toBe(true);
    expect(
      isSameOriginURL("///example.com", "https://example.com/path/?q=1"),
    ).toBe(true);
  });

  it("rejects cross-origin URLs with schemes", () => {
    expect(
      isSameOriginURL("https://evil.com", "https://example.com/path/?q=1"),
    ).toBe(false);
    expect(
      isSameOriginURL("http://evil.com", "https://example.com/path/?q=1"),
    ).toBe(false);
    expect(
      isSameOriginURL("ftp://evil.com", "https://example.com/path/?q=1"),
    ).toBe(false);
    expect(
      isSameOriginURL("javascript:alert(1)", "https://example.com/path/?q=1"),
    ).toBe(false);
    expect(isSameOriginURL("blob:abcd", "https://example.com/path/?q=1")).toBe(
      false,
    );
    expect(
      isSameOriginURL("data:text/plain,hi", "https://example.com/path/?q=1"),
    ).toBe(false);
  });

  it("allows same-origin URLs with schemes", () => {
    expect(
      isSameOriginURL("https://example.com", "https://example.com/path/?q=1"),
    ).toBe(true);
    expect(
      isSameOriginURL(
        "https://example.com/index.html",
        "https://example.com/path/?q=1",
      ),
    ).toBe(true);
  });

  it("rejects backslash-based paths", () => {
    expect(
      isSameOriginURL("\\/evil.com", "https://example.com/path/?q=1"),
    ).toBe(false);
    expect(
      isSameOriginURL("/\\evil.com", "https://example.com/path/?q=1"),
    ).toBe(false);
    expect(
      isSameOriginURL("\\\\evil.com", "https://example.com/path/?q=1"),
    ).toBe(false);
  });

  it("allows bare relative paths", () => {
    expect(isSameOriginURL("login", "https://example.com/path/?q=1")).toBe(
      true,
    );
  });

  it("allows encoded slashes (no decoding is performed)", () => {
    expect(
      isSameOriginURL("/%2f%2fevil.com", "https://example.com/path/?q=1"),
    ).toBe(true);
    expect(
      isSameOriginURL("%2f%2fevil.com", "https://example.com/path/?q=1"),
    ).toBe(true);
  });

  it("allows control characters (current behavior)", () => {
    expect(isSameOriginURL("/foo\nbar", "https://example.com/path/?q=1")).toBe(
      true,
    );
    expect(isSameOriginURL("/foo\rbar", "https://example.com/path/?q=1")).toBe(
      true,
    );
    expect(isSameOriginURL("/foo\tbar", "https://example.com/path/?q=1")).toBe(
      true,
    );
  });

  it("rejects invalid URLs", () => {
    expect(isSameOriginURL("https://", "https://example.com/path?q=1")).toBe(
      false,
    );
  });
});

describe("isExtensionRequest", () => {
  it("should return true for valid extension requests", () => {
    const details = {
      originUrl: "moz-extension://abc123/page.html",
      documentUrl: "moz-extension://abc123/frame.html",
      tabId: -1,
    } as browser.webRequest._OnBeforeRequestDetails;

    expect(isExtensionRequest(details)).toBe(true);
  });

  it("should return false if originUrl is not a moz-extension URL", () => {
    const details = {
      originUrl: "https://example.com",
      documentUrl: "moz-extension://abc123/frame.html",
      tabId: -1,
    } as browser.webRequest._OnBeforeRequestDetails;

    expect(isExtensionRequest(details)).toBe(false);
  });

  it("should return false if tabId is not -1", () => {
    const details = {
      originUrl: "moz-extension://abc123/page.html",
      documentUrl: "moz-extension://abc123/frame.html",
      tabId: 1,
    } as browser.webRequest._OnBeforeRequestDetails;

    expect(isExtensionRequest(details)).toBe(false);
  });
});

describe("arrayBufferToHex", () => {
  it("should convert an ArrayBuffer to a hexadecimal string", () => {
    const buffer = new Uint8Array([0, 255, 16, 32]).buffer;
    expect(arrayBufferToHex(buffer)).toBe("00ff1020");
  });
});

describe("clearBrowserCaches", () => {
  afterEach(() => {
    vi.clearAllMocks();
  });

  it("should remove workers and all caches", async () => {
    await clearBrowserCaches(["example.com", "example.org"]);
    expect(mockRemove).toHaveBeenCalledTimes(2);
    expect(mockRemove).toHaveBeenNthCalledWith(
      1,
      { hostnames: ["example.com", "example.org"] },
      { serviceWorkers: true },
    );
    expect(mockRemove).toHaveBeenNthCalledWith(2, {}, { cache: true });
  });

  it("should do nothing when no FQDNs are given", async () => {
    await clearBrowserCaches([]);
    expect(mockRemove).not.toHaveBeenCalled();
  });
});
