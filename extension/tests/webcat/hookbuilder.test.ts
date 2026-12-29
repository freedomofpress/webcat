import { describe, expect, it, vi } from "vitest";

import { HookBuilder } from "../../src/webcat/hookbuilder";
import { WebcatUI } from "../../src/webcat/ui";

vi.mock("../../dist/hooks/content.js?raw", () => ({
  default: `content {{ "__DATA_PLACEHOLDER__" }}`,
}));
vi.mock("../../dist/hooks/page.js?raw", () => ({
  default: `page {{ "__DATA_PLACEHOLDER__" }}`,
}));

vi.mock("../../src/browser/permissions", () => ({
  default: {
    require: vi.fn().mockReturnValue(vi.fn()),
  },
}));

vi.stubGlobal("browser", {
  runtime: {
    onConnect: {
      addListener: vi.fn(),
    },
  },
});

describe("HookBuilder", () => {
  const hb = new HookBuilder({} as WebcatUI, {
    staticHookPath: "hooks.js",
    connectionName: "conn",
  });

  it("should embed inputs into page hooks", async () => {
    expect(hb.getPageHooks(["abc"])).toBe(
      `page {{ {"hashes":["abc"],"connectionName":"conn"} }}`,
    );
  });

  it("reports hook errors under the sender's origin, not its URL", () => {
    const showErrorPage = vi.fn();
    new HookBuilder({ showErrorPage } as unknown as WebcatUI, {
      staticHookPath: "hooks.js",
      connectionName: "conn",
    });
    const [onConnect] = vi.mocked(browser.runtime.onConnect.addListener).mock
      .lastCall as [(port: browser.runtime.Port) => void];
    const onMessage = vi.fn();
    onConnect({
      name: "conn",
      sender: { tab: { id: 7 }, url: "about:blank", origin: "https://a.test" },
      onMessage: { addListener: onMessage },
    } as unknown as browser.runtime.Port);
    const [onPortMessage] = onMessage.mock.lastCall as [
      (message: unknown) => void,
    ];
    onPortMessage({ code: "x" });
    expect(showErrorPage).toHaveBeenCalledWith(
      expect.objectContaining({ tabId: 7, state: { fqdn: "a.test" } }),
      expect.anything(),
      true,
    );
  });

  it("should embed inputs into content script hooks", async () => {
    expect(hb.getContentScriptHooks(["abc"])).toStrictEqual([
      expect.any(Function),
      ['{"hashes":["abc"],"connectionName":"conn"}'],
    ]);
  });
});
