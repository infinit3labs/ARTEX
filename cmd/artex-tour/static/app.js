"use strict";

const STORAGE_DONE = "artex.tour.done.v1";
const STORAGE_THEME = "artex.tour.theme.v1";

const MODE_CAPTIONS = {
  offline: "Runs purely in memory with zero network, disk writes, or external targets.",
  tempdir: "Uses a disposable temporary directory created for this call and removed immediately.",
  loopback: "Starts an ephemeral 127.0.0.1 HTTP fixture inside this process and closes it on return.",
};

const state = {
  stages: [],
  featureMap: [],
  currentIndex: 0,
  results: {},
  done: new Set(),
  view: "tour",
};

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k === "hidden") node.hidden = Boolean(v);
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, String(v));
  }
  for (const child of children) {
    if (child == null) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function loadDone() {
  try {
    const raw = localStorage.getItem(STORAGE_DONE);
    if (!raw) return;
    const arr = JSON.parse(raw);
    if (Array.isArray(arr)) state.done = new Set(arr.filter((x) => typeof x === "string"));
  } catch {
    // ignore storage errors
  }
}

function saveDone() {
  try {
    localStorage.setItem(STORAGE_DONE, JSON.stringify([...state.done]));
  } catch {
    // ignore storage errors
  }
}

function initTheme() {
  try {
    const saved = localStorage.getItem(STORAGE_THEME);
    if (saved === "light" || saved === "dark") {
      document.documentElement.setAttribute("data-theme", saved);
    }
  } catch {
    // ignore
  }
}

function toggleTheme() {
  const cur = document.documentElement.getAttribute("data-theme");
  const next = cur === "dark" ? "light" : cur === "light" ? "" : "dark";
  if (next) {
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem(STORAGE_THEME, next); } catch {}
  } else {
    document.documentElement.removeAttribute("data-theme");
    try { localStorage.removeItem(STORAGE_THEME); } catch {}
  }
}

function setView(view) {
  state.view = view;
  const isTour = view === "tour";
  document.getElementById("tour-view").hidden = !isTour;
  document.getElementById("map-view").hidden = isTour;
  document.getElementById("tab-tour").classList.toggle("active", isTour);
  document.getElementById("tab-tour").setAttribute("aria-selected", String(isTour));
  document.getElementById("tab-map").classList.toggle("active", !isTour);
  document.getElementById("tab-map").setAttribute("aria-selected", String(!isTour));
  if (!isTour) renderFeatureMap();
}

function updateProgress() {
  const total = state.stages.length;
  const doneCount = state.stages.filter((s) => state.done.has(s.id)).length;
  const pct = total ? Math.round((doneCount / total) * 100) : 0;
  document.getElementById("progress-label").textContent = `${doneCount} / ${total}`;
  document.getElementById("progress-fill").style.inlineSize = `${pct}%`;
  document.getElementById("progress-bar-wrap").setAttribute("aria-valuenow", String(pct));
}

function renderSidebar() {
  const nav = document.getElementById("stage-nav");
  nav.textContent = "";
  let lastTier = 0;
  let group = null;
  state.stages.forEach((s, idx) => {
    if (s.tier !== lastTier) {
      lastTier = s.tier;
      group = el("div", { class: "tier-group" }, [
        el("div", { class: "tier-label", text: `Tier ${s.tier} · ${s.tier_title.split(" · ")[0]}` }),
      ]);
      nav.appendChild(group);
    }
    const isActive = idx === state.currentIndex && state.view === "tour";
    const isDone = state.done.has(s.id);
    const btn = el("button", {
      class: `nav-item${isActive ? " active" : ""}${isDone ? " done" : ""}`,
      type: "button",
      onclick: () => {
        state.currentIndex = idx;
        setView("tour");
        renderStage();
      },
    }, [
      el("span", { class: "nav-num", text: isDone ? "✓" : String(s.order) }),
      el("span", { class: "nav-title", text: s.title }),
    ]);
    group.appendChild(btn);
  });
  updateProgress();
}

function renderStage() {
  const s = state.stages[state.currentIndex];
  if (!s) return;

  renderSidebar();

  const badges = document.getElementById("stage-badges");
  badges.textContent = "";
  badges.appendChild(el("span", { class: "chip chip-tier", text: `Tier ${s.tier} · ${s.tier_title}` }));
  badges.appendChild(el("span", { class: "chip chip-mode", text: s.mode }));
  for (const pkg of s.packages) {
    badges.appendChild(el("span", { class: "chip chip-code", text: pkg }));
  }

  document.getElementById("stage-title").textContent = `${s.order}. ${s.title}`;
  document.getElementById("stage-subtitle").textContent = s.subtitle;
  document.getElementById("stage-summary").textContent = s.summary;

  const points = document.getElementById("stage-points");
  points.textContent = "";
  for (const p of s.what_it_shows) {
    points.appendChild(el("li", { text: p }));
  }

  document.getElementById("mode-caption").textContent = MODE_CAPTIONS[s.mode] || "";

  const inputWrap = document.getElementById("input-wrap");
  const inputField = document.getElementById("custom-input");
  if (s.input) {
    inputWrap.hidden = false;
    document.getElementById("input-label").textContent = s.input.label;
    document.getElementById("input-help").textContent = s.input.help;
    inputField.placeholder = s.input.placeholder;
    inputField.value = s.input.default || "";
  } else {
    inputWrap.hidden = true;
    inputField.value = "";
  }

  document.getElementById("safe-lab").textContent = s.safe_use.lab_mode;
  document.getElementById("safe-auth").textContent = s.safe_use.authorization;

  const controls = document.getElementById("safe-controls");
  controls.textContent = "";
  for (const c of s.safe_use.controls) controls.appendChild(el("li", { text: c }));

  const bounds = document.getElementById("safe-boundaries");
  bounds.textContent = "";
  for (const b of s.safe_use.boundaries) bounds.appendChild(el("li", { text: b }));

  const srcChips = document.getElementById("source-chips");
  srcChips.textContent = "";
  for (const f of s.source_files) srcChips.appendChild(el("span", { class: "chip chip-code", text: f }));

  const docChips = document.getElementById("doc-chips");
  docChips.textContent = "";
  for (const d of s.docs) docChips.appendChild(el("span", { class: "chip chip-code", text: d }));

  document.getElementById("example-cmd").textContent = s.example_cmd;
  document.getElementById("done-checkbox").checked = state.done.has(s.id);
  document.getElementById("next-hint").textContent = s.next_stage_hint || "";
  document.getElementById("prev-btn").disabled = state.currentIndex === 0;
  document.getElementById("next-btn").disabled = state.currentIndex >= state.stages.length - 1;

  renderDemoResult(state.results[s.id]);
}

function statusChipClass(status) {
  switch (status) {
    case "ok": return "chip-ok";
    case "warn": return "chip-warn";
    case "blocked": return "chip-blocked";
    default: return "chip-info";
  }
}

function renderDemoResult(res) {
  const wrap = document.getElementById("demo-result");
  if (!res) {
    wrap.hidden = true;
    return;
  }
  wrap.hidden = false;
  document.getElementById("result-summary").textContent = res.summary;
  document.getElementById("result-timing").textContent = `${res.mode} · ${res.duration_ms} ms`;

  const checksEl = document.getElementById("result-checks");
  checksEl.textContent = "";
  for (const c of res.checks || []) {
    checksEl.appendChild(el("div", { class: "check-row" }, [
      el("span", { class: `check-status ${statusChipClass(c.status)}`, text: c.status }),
      el("div", {}, [
        el("div", { class: "check-label", text: c.label }),
        el("div", { class: "check-detail", text: c.detail }),
      ]),
    ]));
  }

  document.getElementById("result-safety").textContent = `Safety note: ${res.safety_note}`;
  document.getElementById("result-json").textContent = JSON.stringify(res.output, null, 2);
}

async function runStage(idx, useInput) {
  const s = state.stages[idx];
  if (!s) return;
  const body = {};
  if (useInput && s.input) {
    body.input = document.getElementById("custom-input").value;
  }
  const resp = await fetch(`/api/stages/${encodeURIComponent(s.id)}/run`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await resp.json();
  if (!resp.ok) {
    throw new Error(data.error || `HTTP ${resp.status}`);
  }
  state.results[s.id] = data;
  state.done.add(s.id);
  saveDone();
  if (idx === state.currentIndex) {
    renderDemoResult(data);
    document.getElementById("done-checkbox").checked = true;
  }
  renderSidebar();
}

function showError(msg) {
  const banner = document.getElementById("load-error");
  banner.textContent = msg;
  banner.hidden = !msg;
}

function renderFeatureMap() {
  const q = document.getElementById("map-filter").value.trim().toLowerCase();
  const container = document.getElementById("map-grid");
  container.textContent = "";

  const filtered = state.featureMap.filter((item) => {
    if (!q) return true;
    const hay = [item.category, item.name, item.description, item.needs, item.safety_note, ...item.paths].join(" ").toLowerCase();
    return hay.includes(q);
  });

  document.getElementById("map-count").textContent = `${filtered.length} of ${state.featureMap.length} subsystem groups`;

  const byCat = new Map();
  for (const item of filtered) {
    if (!byCat.has(item.category)) byCat.set(item.category, []);
    byCat.get(item.category).push(item);
  }

  for (const [cat, items] of byCat) {
    const grid = el("div", { class: "map-grid" });
    for (const item of items) {
      const chips = el("div", { class: "chip-wrap" }, item.paths.map((p) => el("span", { class: "chip chip-code", text: p })));
      const card = el("article", { class: "map-card" }, [
        el("h3", { text: item.name }),
        chips,
        el("p", { text: item.description }),
        el("div", { class: "map-meta" }, [
          el("span", {}, [el("strong", { text: "Needs: " }), item.needs]),
          el("span", {}, [el("strong", { text: "Safe use: " }), item.safety_note]),
        ]),
      ]);
      if (item.tour_stage_id) {
        const targetIdx = state.stages.findIndex((s) => s.id === item.tour_stage_id);
        if (targetIdx >= 0) {
          card.appendChild(el("div", {}, [
            el("button", {
              class: "secondary-btn",
              type: "button",
              text: `Open stage ${targetIdx + 1} →`,
              onclick: () => {
                state.currentIndex = targetIdx;
                setView("tour");
                renderStage();
              },
            }),
          ]));
        }
      }
      grid.appendChild(card);
    }
    container.appendChild(el("section", {}, [el("h2", { class: "map-cat-title", text: cat }), grid]));
  }
}

async function copyText(text, btn) {
  const original = btn.textContent;
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = "Copied";
  } catch {
    btn.textContent = "Copy failed";
  }
  setTimeout(() => { btn.textContent = original; }, 1200);
}

async function bootstrap() {
  initTheme();
  loadDone();

  document.getElementById("tab-tour").addEventListener("click", () => {
    setView("tour");
    renderSidebar();
  });
  document.getElementById("tab-map").addEventListener("click", () => {
    setView("map");
    renderSidebar();
  });
  document.getElementById("theme-btn").addEventListener("click", toggleTheme);
  document.getElementById("map-filter").addEventListener("input", renderFeatureMap);

  document.getElementById("prev-btn").addEventListener("click", () => {
    if (state.currentIndex > 0) {
      state.currentIndex--;
      renderStage();
    }
  });
  document.getElementById("next-btn").addEventListener("click", () => {
    if (state.currentIndex < state.stages.length - 1) {
      state.currentIndex++;
      renderStage();
    }
  });
  document.getElementById("done-checkbox").addEventListener("change", (ev) => {
    const s = state.stages[state.currentIndex];
    if (!s) return;
    if (ev.target.checked) state.done.add(s.id);
    else state.done.delete(s.id);
    saveDone();
    renderSidebar();
  });
  document.getElementById("reset-input-btn").addEventListener("click", () => {
    const s = state.stages[state.currentIndex];
    if (s && s.input) document.getElementById("custom-input").value = s.input.default || "";
  });
  document.getElementById("copy-cmd-btn").addEventListener("click", (ev) => {
    copyText(document.getElementById("example-cmd").textContent, ev.currentTarget);
  });
  document.getElementById("copy-json-btn").addEventListener("click", (ev) => {
    copyText(document.getElementById("result-json").textContent, ev.currentTarget);
  });

  document.getElementById("run-btn").addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    btn.disabled = true;
    showError("");
    try {
      await runStage(state.currentIndex, true);
    } catch (err) {
      showError(`Demo failed: ${err.message}`);
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("run-all-btn").addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    const runBtn = document.getElementById("run-btn");
    btn.disabled = true;
    runBtn.disabled = true;
    showError("");
    try {
      for (let i = 0; i < state.stages.length; i++) {
        await runStage(i, false);
      }
    } catch (err) {
      showError(`Batch run stopped: ${err.message}`);
    } finally {
      btn.disabled = false;
      runBtn.disabled = false;
    }
  });

  document.addEventListener("keydown", (ev) => {
    if (ev.target && ["INPUT", "TEXTAREA", "SELECT"].includes(ev.target.tagName)) return;
    if (state.view !== "tour") return;
    if (ev.key === "ArrowRight" && state.currentIndex < state.stages.length - 1) {
      state.currentIndex++;
      renderStage();
    } else if (ev.key === "ArrowLeft" && state.currentIndex > 0) {
      state.currentIndex--;
      renderStage();
    } else if ((ev.key === "r" || ev.key === "R") && !ev.metaKey && !ev.ctrlKey) {
      document.getElementById("run-btn").click();
    }
  });

  try {
    const resp = await fetch("/api/tour");
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    state.stages = data.stages || [];
    state.featureMap = data.feature_map || [];
    renderStage();
  } catch (err) {
    showError(`Failed to load tour metadata: ${err.message}`);
  }
}

bootstrap();
