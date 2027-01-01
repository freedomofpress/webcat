// Human names of the certificate claims a Sigstore enrollment can pin
const CLAIM_NAMES = {
  [SAN]: "identity",
  [FULCIO + "1"]: "platform",
  [FULCIO + "8"]: "platform",
  [FULCIO + "12"]: "repository",
  [FULCIO + "13"]: "commit",
  [FULCIO + "14"]: "ref",
  [FULCIO + "18"]: "workflow",
  [FULCIO + "21"]: "ciRun",
};

const days = (seconds) => i18n("recDays", String(Math.round(seconds / 86400)));

const mono = (text) => el("span", text, { class: "mono" });

const list = (items) =>
  items.map((item) => {
    const row = el("div");
    row.append(item);
    return row;
  });

function enrollmentRows(enrollment) {
  const rows = [];
  if (enrollment.type === "sigsum") {
    rows.push(
      [i18n("recSigningSystem"), "Sigsum"],
      [i18n("recSignerKeys"), list(enrollment.signers.map(mono))],
      [
        i18n("recThreshold"),
        i18n(
          "recThresholdValue",
          String(enrollment.threshold),
          String(enrollment.signers.length),
        ),
      ],
      [
        i18n("recLogs"),
        list(Object.values(enrollment.logs).map((u) => link(u))),
      ],
      [i18n("recWitnessPolicy"), el("pre", enrollment.policy)],
    );
  } else if (enrollment.type === "sigstore") {
    const root = enrollment.trusted_root ?? {};
    rows.push(
      [i18n("recSigningSystem"), "Sigstore"],
      [
        i18n("recCAs"),
        list((root.certificateAuthorities ?? []).map((ca) => link(ca.uri))),
      ],
      [i18n("recLogs"), list((root.tlogs ?? []).map((t) => link(t.baseUrl)))],
    );
    const claims = Object.entries(enrollment.claims ?? {}).map(([oid, v]) => {
      const name = i18n(CLAIM_NAMES[oid] ?? "recClaim", oid);
      return el("div", `${name}: ${v.replace(/^\^/, "")}`);
    });
    if (claims.length) {
      claims.push(note(i18n("recClaimsExplain")));
      rows.push([i18n("recClaims"), claims]);
    }
  }
  rows.push([i18n("recMaxAge"), days(enrollment.max_age)]);
  return rows;
}

function manifestRows(manifest) {
  const rows = [[i18n("version"), manifest.version]];
  if (manifest.timestamp) {
    rows.push([i18n("recTimestamp"), manifest.timestamp]);
  }
  const files = Object.entries(manifest.files ?? {});
  rows.push([i18n("recFiles"), i18n("recFilesCount", String(files.length))]);
  if (manifest.fallback_hashes?.length) {
    rows.push([
      i18n("recFallback"),
      [
        ...list(manifest.fallback_hashes.map(mono)),
        note(i18n("recFallbackExplain")),
      ],
    ]);
  }
  if (Array.isArray(manifest.wasm) && manifest.wasm.length) {
    rows.push([i18n("recWasm"), list(manifest.wasm.map(mono))]);
  }
  rows.push([i18n("recCsp"), mono(manifest.default_csp)]);
  for (const [prefix, csp] of Object.entries(manifest.extra_csp ?? {})) {
    rows.push([i18n("recCspFor", prefix), mono(csp)]);
  }
  return rows;
}

function filesTable(files) {
  const table = el("table");
  const head = el("tr");
  head.append(el("th", i18n("recPath")), el("th", i18n("recHash")));
  table.append(head);
  for (const [path, hash] of Object.entries(files)) {
    const tr = el("tr");
    tr.append(el("td", path), el("td", undefined));
    tr.lastChild.append(mono(hash));
    table.append(tr);
  }
  return table;
}

document.addEventListener("DOMContentLoaded", async () => {
  for (const e of document.querySelectorAll("[data-i18n]")) {
    e.textContent = i18n(e.dataset.i18n);
  }
  const params = new URLSearchParams(location.hash.slice(1));
  const entry = { fqdn: params.get("fqdn") ?? "", key: params.get("key") };
  document.title = `WEBCAT: ${entry.fqdn}`;
  document.getElementById("title").textContent = i18n("recTitle", entry.fqdn);
  const stored = await loadStored(entry);
  const unavailable = () => {
    document.getElementById("intro").textContent = i18n("detailsUnavailable");
    document.body
      .querySelectorAll("section, details")
      .forEach((s) => s.remove());
  };
  if (!stored?.enrollment) return unavailable();
  try {
    await render(entry, stored, params.get("part"));
  } catch (e) {
    console.error(`Cannot lay out ${entry.fqdn}`, e);
    unavailable();
  }
});

async function render(entry, stored, part) {
  document.getElementById("intro").textContent = i18n("recIntro");
  const { enrollment, manifest, signatures } = stored;
  document
    .getElementById("enrollment")
    .append(keyValueList(enrollmentRows(enrollment)));
  document
    .getElementById("manifest")
    .append(
      keyValueList(manifestRows(manifest)),
      filesTable(manifest.files ?? {}),
    );
  const { rows, notes, links } = await describe(entry, stored);
  // The records group links back here
  const external = links.filter(([label]) => label !== i18n("records"));
  document
    .getElementById("signatures")
    .append(
      keyValueList(rows),
      ...notes.map((n) => note(n)),
      keyValueList(external),
    );
  document.getElementById("raw").textContent = JSON.stringify(
    { enrollment, manifest, signatures },
    null,
    2,
  );
  document.getElementById(part ?? "")?.scrollIntoView();
}
