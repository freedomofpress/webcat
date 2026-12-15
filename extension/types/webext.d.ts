declare namespace browser.webRequest {
  interface _OnHeadersReceivedDetails {
    fromCache?: boolean;
    frameAncestors?: { url: string; frameId: number }[];
  }
  interface _OnBeforeRequestDetails {
    frameAncestors?: { url: string; frameId: number }[];
    // Tor Browser !2293, from the channel's origin attributes.
    firstPartyDomain?: string;
  }
}

// Tor Browser !2245. Access is restricted to privileged, allowed extensions.
declare namespace browser.torIsolation {
  function fetchIsolated(
    url: string,
    firstPartyDomain: string,
    userContextId: number,
    init?: RequestInit,
  ): Promise<Response>;
}

// Firefox 153+; absent on older versions. Drop once @types/firefox-webext-browser covers it.
declare namespace browser.publicSuffix {
  function getDomain(
    hostname: string,
    options?: {
      allowIPAddress?: boolean;
      allowPlainSuffix?: boolean;
      allowUnknownSuffix?: boolean;
    },
  ): string | null;
}
