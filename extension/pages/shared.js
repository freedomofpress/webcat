/* eslint-disable @typescript-eslint/no-unused-vars -- globals for popup.js and record.js */
// Shared by the popup and the record page: reading a verified origin from
// session storage and describing what its records prove
const i18n = (key, ...subs) => browser.i18n.getMessage("WEBCAT_" + key, subs);

function el(tag, text, attrs = {}) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  return e;
}

// Renders an http(s) URL as a link and anything else as plain text
function link(href, text = href) {
  if (!/^https?:$/.test(URL.parse(href)?.protocol)) {
    return el("span", text);
  }
  return el("a", text, {
    href,
    target: "_blank",
    rel: "noreferrer",
    class: "external",
  });
}

const EXPLORER = "https://explore.webcat.tech/";

// Origins are stored under "<namespace>:origins:<key>"; the suffix finds the
// entry without knowing the namespace.
async function loadStored(entry) {
  const all = await browser.storage.session.get(null);
  const suffix = ":origins:" + entry.key;
  return Object.entries(all).find(([k]) => k.endsWith(suffix))?.[1];
}

// Sigsum enrollments key logs by public key; proofs name them by key hash
async function sigsumLogsByKeyHash(logs) {
  const byHash = {};
  for (const [pubkey, url] of Object.entries(logs)) {
    const raw = Uint8Array.fromBase64(pubkey, { alphabet: "base64url" });
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", raw));
    byHash[hash.toHex()] = url;
  }
  return byHash;
}

const proofLine = (proof, key) =>
  proof.match(new RegExp(`^${key}=(\\S+)`, "m"))?.[1];

// Fulcio certificate extensions (OID prefix 1.3.6.1.4.1.57264.1.)
const FULCIO = "1.3.6.1.4.1.57264.1.";
const SAN = "2.5.29.17";

// Issuer hosts Fulcio accepts, by brand. Unknown issuers show their host.
const PLATFORMS = [
  ["token.actions.githubusercontent.com", "GitHub Actions"],
  ["gitlab", "GitLab CI"],
  ["agent.buildkite.com", "Buildkite"],
  ["oidc.circleci.com", "CircleCI"],
  ["oidc.codefresh.io", "Codefresh"],
  ["buddyusercontent.com", "Buddy"],
  ["accounts.google.com", "Google"],
  ["login.microsoftonline.com", "Microsoft"],
  ["github.com", "GitHub"],
  ["oauth2.sigstore.dev", "Sigstore"],
  ["sigstore.verify.ibm.com", "IBM"],
  ["auth.eclipse.org", "Eclipse Foundation"],
  ["issuer.hello.coop", "Hellō"],
  ["kaggle.com", "Kaggle"],
];
// SHA-256 of the public Sigstore Fulcio root certificates (2021 and 2022
// roots, from sigstore/root-signing trusted_root.json). Issuer and claims are
// shown as facts only when every CA the enrollment pins is one of these.
const PUBLIC_SIGSTORE_ROOTS = [
  "03a38ffb1f450100c2596d1d10b900ac4d504058006dda58199576bbeb9c73d0",
  "3ba7b6cc4e95469d4d334b49cb257ad8537076fa84b0ca87ff4ecfe6a54680c1",
];

// Log ids (SHA-256 of the key) of the public Rekor logs, from the same file
const PUBLIC_REKOR_LOG_IDS = [
  "wNI9atQGlz+VWfO6LRygH4QUfY/8W4RFwiT5i5WRgB0=",
  "zxGZFVvd0FEmjR8WrFwMdcAJ9vtaY/QXf44Y1wUeP6A=",
];

async function isPublicSigstore(trustedRoot) {
  const cas = trustedRoot?.certificateAuthorities ?? [];
  for (const ca of cas) {
    const root = ca.certChain?.certificates?.at(-1)?.rawBytes;
    if (!root) return false;
    const hash = new Uint8Array(
      await crypto.subtle.digest("SHA-256", Uint8Array.fromBase64(root)),
    );
    if (!PUBLIC_SIGSTORE_ROOTS.includes(hash.toHex())) return false;
  }
  return cas.length > 0;
}

const platformName = (host) =>
  PLATFORMS.find(([needle]) => host?.includes(needle))?.[1] ?? host;

// Derives organization/repository, ref and workflow from the Sigstore claims
// of a CI job on a forge (Fulcio's ci-provider issuers: GitHub, GitLab,
// Codefresh, Buildkite, CircleCI, Buddy). Other identities (email, username,
// SPIFFE, Kubernetes, URI) and the value after a "^" prefix pin are shown as is.
function builtFrom(claims) {
  const get = (oid) => claims[oid]?.replace(/^\^/, "");
  const [san = "", sanRef] = (get(SAN) ?? "").split("@");
  const url = URL.parse(san);
  // Kubernetes service account URIs live under kubernetes.io and are identities
  const forge =
    url && /^https?:$/.test(url.protocol) && url.hostname !== "kubernetes.io"
      ? url
      : null;
  const path = forge?.pathname.slice(1) ?? "";
  // GitLab separates project and config path with "//"; the others put the
  // organization and repository in the first two segments
  const [sanRepo, sanConfig] = path.includes("//")
    ? path.split("//")
    : [
        path.split("/").slice(0, 2).join("/"),
        path.split("/").slice(2).join("/"),
      ];
  const repo =
    get(FULCIO + "12") ??
    (forge && sanRepo ? `${forge.origin}/${sanRepo}` : undefined);
  const ref = get(FULCIO + "14") ?? sanRef;
  const config = get(FULCIO + "18")?.split("@")[0] ?? sanConfig;
  const issuer = get(FULCIO + "8") ?? get(FULCIO + "1");
  return {
    repo,
    ref: ref?.replace(/^refs\//, ""),
    workflow: config?.replace(`${repo}/`, "") || undefined,
    identity: get(SAN),
    platform: platformName(URL.parse(issuer ?? "")?.hostname ?? issuer),
  };
}

// What the popup shows for one verified origin: the fact rows and notes of
// the main view, and the technical rows and link groups of the details view
async function describe(entry, stored) {
  const rows = [];
  const notes = [];
  const logEntries = [];
  const source = [];
  if (!stored?.enrollment) {
    return { rows, notes: [i18n("detailsUnavailable")], tech: [], links: [] };
  }
  const { enrollment, signatures, provenance } = stored;
  let signedWith = "Sigsum";
  if (enrollment.type === "sigstore") {
    // The log entry is the verified bundle's, recorded at verification time.
    // Its log must be a public Rekor as well, since a private log can carry
    // any logging time.
    const entry = provenance?.logIndex
      ? { logIndex: provenance.logIndex, logId: { keyId: provenance.logId } }
      : undefined;
    const logId = entry?.logId.keyId;
    const publicLog = PUBLIC_REKOR_LOG_IDS.includes(logId);
    const log = enrollment.trusted_root?.tlogs?.find(
      (t) => t.logId?.keyId === logId,
    );
    if (entry && (publicLog || log)) {
      const href = publicLog
        ? `https://search.sigstore.dev/?logIndex=${entry.logIndex}`
        : `${log.baseUrl}/api/v1/log/entries?logIndex=${entry.logIndex}`;
      logEntries.push(link(href, `#${entry.logIndex}`));
    }
    if (publicLog && (await isPublicSigstore(enrollment.trusted_root))) {
      signedWith = i18n("publicSigstore");
      rows.push([i18n("signedWith"), "Sigstore"]);
      // Certificate values beat the pinned claims: they are what was signed
      const facts = { ...enrollment.claims, ...provenance };
      const { repo, ref, workflow, identity, platform } = builtFrom(facts);
      if (repo) {
        const repoUrl = URL.parse(repo);
        // The row is text; the repository link goes under the details
        rows.push([
          i18n("builtFrom"),
          repoUrl ? repoUrl.pathname.slice(1) : repo,
        ]);
        source.push(link(repo, i18n("repository")));
      } else if (identity) {
        rows.push([i18n("signedBy"), identity]);
      }
      if (platform) rows.push([i18n("platform"), platform]);
      if (repo && ref) rows.push([i18n("ref"), ref]);
      if (repo && workflow) rows.push([i18n("workflow"), workflow]);
      const commit = provenance?.[FULCIO + "13"];
      if (commit) {
        source.push(
          repo
            ? link(`${repo}/commit/${commit}`, i18n("commit"))
            : el("span", `${i18n("commit")} ${commit.slice(0, 12)}`),
        );
      }
      const run = provenance?.[FULCIO + "21"];
      if (run) source.push(link(run, i18n("ciRun")));
    } else {
      // A private instance is shown like Sigsum: the CA pinned by this site's
      // enrollment is the bound fact, and its claims are not shown
      signedWith = i18n("privateSigstore");
      const ca = enrollment.trusted_root?.certificateAuthorities?.[0]?.uri;
      rows.push([i18n("signedWith"), signedWith]);
      rows.push([
        i18n("signedBy"),
        i18n("pinnedCA", URL.parse(ca ?? "")?.hostname ?? "CA"),
      ]);
      notes.push(i18n("notePrivate"));
    }
  } else if (enrollment.type === "sigsum") {
    rows.push([i18n("signedWith"), signedWith]);
    const registered = String(enrollment.signers.length);
    const required = String(enrollment.threshold);
    rows.push([
      i18n("signedBy"),
      provenance?.signed
        ? i18n("signersCount", provenance.signed, registered, required)
        : i18n("signersThreshold", required, registered),
    ]);
    const logs = await sigsumLogsByKeyHash(enrollment.logs);
    for (const proof of Object.values(signatures ?? {})) {
      const url = logs[proofLine(proof, "log")];
      const index = proofLine(proof, "leaf_index");
      if (url && index) {
        logEntries.push(
          link(
            `${url}/get-leaves/${index}/${Number(index) + 1}`,
            `${new URL(url).hostname} #${index}`,
          ),
        );
      }
    }
  }
  // Both systems set the expiry to the signing time plus max_age: the
  // certificate's issue time for Sigstore, the median witness time for Sigsum
  rows.push(
    [i18n("signedOn"), when(stored.validUntil - enrollment.max_age)],
    [i18n("validUntil"), when(stored.validUntil)],
  );

  // The record page explains what was verified, one section per part
  const records = ["manifest", "enrollment"].map((part) => {
    const hash = new URLSearchParams({ ...entry, part });
    const a = el("a", i18n(part), {
      href: browser.runtime.getURL(`pages/record.html#${hash}`),
    });
    a.addEventListener("click", (e) => {
      e.preventDefault();
      browser.tabs.create({ url: a.href }).then(() => window.close());
    });
    return a;
  });
  const explorer = new URLSearchParams({ q: entry.fqdn, host: entry.fqdn });
  records.push(link(`${EXPLORER}?${explorer}`, i18n("explorer")));
  const links = [[i18n("records"), records]];
  if (logEntries.length) links.unshift([i18n("logEntry"), logEntries]);
  if (source.length) links.push([i18n("source"), source]);
  const tech = [
    [i18n("version"), version(stored)],
    [i18n("signedWith"), signedWith],
  ];
  return { rows, notes, tech, links };
}

// A label/value grid; a value is text, a node, or a list of nodes
function keyValueList(rows, cls) {
  const dl = el("dl", undefined, cls ? { class: cls } : {});
  for (const [label, value] of rows) {
    const dd = el("dd");
    dd.append(...[].concat(value));
    if (typeof value === "string") dd.title = value;
    dl.append(el("dt", label), dd);
  }
  return dl;
}

const note = (text, strong = false) =>
  el("p", text, { class: strong ? "note strong" : "note" });

const when = (seconds) =>
  new Date(seconds * 1000).toLocaleDateString(undefined, {
    dateStyle: "medium",
  });

const version = (stored) => stored.manifest.version.replace(/^\D+(?=\d)/, "");
