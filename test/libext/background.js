// Minimal consumer of the webcat npm package: all bundled assets live under
// webcat/ instead of the extension's default root-level paths
import webcat from "@freedomofpress/webcat";

Object.assign(globalThis, {
  webcat: webcat.start({
    endpoint: globalThis.browser.runtime.getURL("updates/"),
    localDataPath: "webcat/data",
    staticHookPath: "webcat/hooks/content.js",
    iconPaths: (p) => `webcat/icons/${p.name}.SVG`,
    pagePaths: (p) => `webcat/pages/${p.name}.html`,
  }),
});
