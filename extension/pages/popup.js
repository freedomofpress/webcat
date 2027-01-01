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

// The background put the origin's storage key in the popup URL
async function loadStored(entry) {
  return (await browser.storage.session.get(entry.key))[entry.key];
}

// Sigsum enrollments key logs by public key; proofs name them by key hash
async function sigsumLogsByKeyHash(logs) {
  const byHash = {};
  for (const [pubkey, url] of Object.entries(logs)) {
    let raw;
    try {
      raw = Uint8Array.fromBase64(pubkey, { alphabet: "base64url" });
    } catch {
      continue; // not a key, so it names no log
    }
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", raw));
    byHash[hash.toHex()] = url;
  }
  return byHash;
}

// The value of a "key=value" line of a Sigsum proof
const proofLine = (proof, key) =>
  proof
    .split("\n")
    .find((line) => line.startsWith(`${key}=`))
    ?.slice(key.length + 1)
    .trim();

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

async function isPublicSigstore(trustedRoot) {
  try {
    const cas = trustedRoot.certificateAuthorities;
    if (!cas.length) return false;
    for (const ca of cas) {
      const root = ca.certChain.certificates.at(-1).rawBytes;
      const hash = new Uint8Array(
        await crypto.subtle.digest("SHA-256", Uint8Array.fromBase64(root)),
      );
      if (!PUBLIC_SIGSTORE_ROOTS.includes(hash.toHex())) return false;
    }
    return true;
  } catch {
    return false; // a root that cannot be read is not the public one
  }
}

const platformName = (host) =>
  PLATFORMS.find(([needle]) => host?.includes(needle))?.[1] ?? host;

// The repository, ref and workflow a CI job's certificate carries; other
// identities (email, SPIFFE, Kubernetes, URI) only have the SAN
function builtFrom(provenance = {}) {
  const repo = provenance[FULCIO + "12"];
  const config = provenance[FULCIO + "18"]?.split("@")[0];
  // v1 certificates, before 2023, only carry the issuer and the identity
  const issuer = provenance[FULCIO + "8"] ?? provenance[FULCIO + "1"];
  const strip = (s, prefix) =>
    s?.startsWith(prefix) ? s.slice(prefix.length) : s;
  return {
    repo,
    ref: strip(provenance[FULCIO + "14"], "refs/"),
    workflow: strip(config, `${repo}/`),
    identity: provenance[SAN],
    platform: platformName(URL.parse(issuer ?? "")?.hostname ?? issuer),
  };
}

// What the popup shows for one verified origin: the fact rows and notes of
// the main view, and the technical rows and link groups of the details view
const unavailable = () => ({
  rows: [],
  notes: [i18n("detailsUnavailable")],
  tech: [],
  links: [],
});

// A record the page cannot read is shown as unavailable, never as an error
async function describe(entry, stored) {
  if (!stored?.enrollment) return unavailable();
  try {
    return await describeRecord(entry, stored);
  } catch (e) {
    console.error(`Cannot describe ${entry.fqdn}`, e);
    return unavailable();
  }
}

async function describeRecord(entry, stored) {
  const { enrollment } = stored;
  const facts =
    enrollment.type === "sigstore"
      ? await describeSigstore(stored)
      : await describeSigsum(stored);
  const { rows, notes, logEntries, source, signedWith } = facts;
  // Both systems set the expiry to the signing time plus max_age: the
  // certificate's issue time for Sigstore, the median witness time for Sigsum
  rows.push(
    [i18n("signedOn"), when(stored.validUntil - enrollment.max_age)],
    [i18n("validUntil"), when(stored.validUntil)],
  );

  const explorer = new URLSearchParams({ q: entry.fqdn, host: entry.fqdn });
  const records = [link(`${EXPLORER}?${explorer}`, i18n("explorer"))];
  const links = [[i18n("records"), records]];
  if (logEntries.length) links.unshift([i18n("logEntry"), logEntries]);
  if (source.length) links.push([i18n("source"), source]);
  const tech = [
    [i18n("version"), version(stored)],
    [i18n("signedWith"), signedWith],
  ];
  return { rows, notes, tech, links };
}

// The public instance shows who signed; a private one shows the pinned CA
async function describeSigstore(stored) {
  const rows = [];
  const notes = [];
  const logEntries = [];
  const source = [];
  const { enrollment, provenance } = stored;
  let signedWith;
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
  // Only the v1 public log has a page per entry. Rekor v2 serves tiles, so
  // entries on it and on private logs are named by log host and index.
  if (entry && logId === PUBLIC_REKOR_V1) {
    const href = `https://search.sigstore.dev/?logIndex=${entry.logIndex}`;
    logEntries.push(link(href, `#${entry.logIndex}`));
  } else if (entry && (publicLog || log)) {
    const host = URL.parse(log?.baseUrl ?? "")?.hostname;
    logEntries.push(el("span", `${host ?? ""} #${entry.logIndex}`.trim()));
  }
  if (publicLog && (await isPublicSigstore(enrollment.trusted_root))) {
    signedWith = i18n("publicSigstore");
    rows.push([i18n("signedWith"), "Sigstore"]);
    const { repo, ref, workflow, identity, platform } = builtFrom(provenance);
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
  return { rows, notes, logEntries, source, signedWith };
}

async function describeSigsum(stored) {
  const rows = [];
  const logEntries = [];
  const { enrollment, signatures, provenance } = stored;
  const signedWith = "Sigsum";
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
  // Only the enrolled signers' proofs were verified; other keys are ignored
  for (const signer of enrollment.signers) {
    const proof = signatures?.[signer];
    if (typeof proof !== "string") continue;
    const url = logs[proofLine(proof, "log")];
    const index = Number(proofLine(proof, "leaf_index"));
    if (url && Number.isInteger(index)) {
      logEntries.push(
        link(
          `${url}/get-leaves/${index}/${index + 1}`,
          `${URL.parse(url)?.hostname ?? url} #${index}`,
        ),
      );
    }
  }
  return { rows, notes: [], logEntries, source: [], signedWith };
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

const renderers = {
  permissions: {
    message(missing) {
      return i18n("missingPermissions", Array.from(missing).join("\n"));
    },
    button(missing) {
      const b = document.createElement("button");
      b.textContent = i18n("fix");
      b.addEventListener("click", () => {
        const [permissions, origins] = [[], []];
        for (const permission of missing) {
          if (permission.includes("://") || permission === "<all_urls>") {
            origins.push(permission);
          } else {
            permissions.push(permission);
          }
        }
        try {
          browser.permissions.request({ permissions, origins });
          window.close();
        } catch {
          // TODO: browser.permissions.request may throw. Fall back to opening
          // a documentation page with guidance on resolving the issue manually
        }
      });
      return b;
    },
  },
};

// Technical details of one origin: the technical rows, then the link groups
function detailsBlock({ tech, links }) {
  return [keyValueList(tech), el("hr"), keyValueList(links)];
}

// Slides between the main view and the details view, like panelmultiview
function show(id) {
  const views = document.getElementById("views");
  const view = document.getElementById(id);
  views.style.height = `${view.offsetHeight}px`;
  views.classList.toggle("sub", id === "sub");
}

// Per state: cat icon, glyph class and mark, heading and sentence
const STATES = {
  verified: ["webcat-ok", "ok", "\u2713", "statusVerified", "summaryVerified"],
  failed: ["webcat-error", "failed", "\u2715", "statusFailed", "summaryFailed"],
  verifying: ["webcat", "verifying", "", "statusVerifying", "summaryVerifying"],
  notCovered: ["webcat", "", "", "statusNotCovered", "summaryNotCovered"],
  warning: ["webcat-error", "failed", "!", "webcatNotOperational", ""],
};

document.addEventListener("DOMContentLoaded", async () => {
  const params = new URLSearchParams(location.hash.slice(1));
  const warnings = JSON.parse(params.get("warnings") ?? "{}");
  for (const id in warnings) {
    const warning = document.createElement("div");
    warning.id = `warning-${id}`;
    warning.classList.add("warning");
    warning.textContent = renderers[id].message(...warnings[id]);
    if (renderers[id].button) {
      const button = renderers[id].button(...warnings[id]);
      warning.prepend(button);
    }
    document.getElementById("main-body").prepend(warning);
  }

  for (const e of document.querySelectorAll("[data-i18n]")) {
    e.textContent = i18n(e.dataset.i18n);
  }
  // The background sets the state; a popup without one is the manifest
  // default, shown on pages WEBCAT never touched
  const state = params.get("state") ?? "notCovered";
  const [icon, glyph, mark, status, summary] =
    STATES[state] ?? STATES.notCovered;
  const origin = params.get("origin");
  const delegation = params.get("delegation");
  const frames = params.getAll("frame").map((f) => JSON.parse(f));
  document.getElementById("status-icon").src = `../icons/${icon}.SVG`;
  document.getElementById("status-glyph").className = glyph;
  document.getElementById("status-glyph").textContent = mark;
  document.getElementById("status").textContent = i18n(status);
  document.getElementById("summary").textContent = !summary
    ? ""
    : state === "verified" && delegation
      ? i18n("summaryDelegated", delegation)
      : i18n(summary);

  const mainBody = document.getElementById("main-body");
  const subBody = document.getElementById("sub-body");
  const button = document.getElementById("details");
  if (state === "failed") {
    mainBody.append(
      note(i18n("failedAdvice")),
      el("hr"),
      note(i18n("errorCode", params.get("code") ?? "")),
    );
  } else if (state === "verified" && origin) {
    const entry = JSON.parse(origin);
    const described = await describe(entry, await loadStored(entry));
    const rows = delegation
      ? [
          [i18n("youreOn"), entry.fqdn],
          [i18n("codeFrom"), delegation],
          ...described.rows,
        ]
      : described.rows;
    mainBody.append(el("hr"), keyValueList(rows));
    mainBody.append(...described.notes.map((n) => note(n)));
    if (delegation) {
      mainBody.append(note(i18n("noteDelegated", delegation), true));
    }
    mainBody.append(note(i18n("noteVerified")));
    subBody.append(...detailsBlock(described));
    if (described.tech.length) button.textContent = i18n("technicalDetails");
  } else if (state === "notCovered" && frames.length) {
    button.textContent =
      frames.length === 1
        ? i18n("embeddedPartOne")
        : i18n("embeddedParts", String(frames.length));
  }
  for (const frame of frames) {
    const described = await describe(frame, await loadStored(frame));
    subBody.append(
      el("h2", frame.fqdn),
      keyValueList([...described.tech.slice(0, 1), ...described.rows]),
      el("hr"),
      keyValueList(described.links),
    );
  }

  button.hidden = !button.textContent;
  button.addEventListener("click", () => show("sub"));
  document.getElementById("back").addEventListener("click", () => show("main"));
  show("main");
});
