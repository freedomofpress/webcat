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
