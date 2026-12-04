// Renders the CI-generated vmi-monitor reports. No dependencies.
"use strict";

const SEVERITIES = ["high", "medium", "low", "info"];

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else node.setAttribute(k, v);
  }
  for (const c of children) {
    if (c == null) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

async function getJSON(path) {
  const res = await fetch(path, { cache: "no-cache" });
  if (!res.ok) throw new Error(`${path}: HTTP ${res.status}`);
  return res.json();
}

function renderProvenance(meta) {
  const p = document.getElementById("provenance");
  const parts = [" Generated " + meta.generated_at];
  p.append(...parts);
  if (meta.commit_url) {
    p.append(" from commit ", el("a", { href: meta.commit_url }, meta.commit.slice(0, 7)));
  }
  if (meta.run_url) {
    p.append(" (", el("a", { href: meta.run_url }, "CI run"), ")");
  }
  p.append(".");
}

function summaryChips(rep) {
  const box = el("div", { class: "chips" });
  for (const s of SEVERITIES) {
    const n = rep.summary[s] || 0;
    box.append(el("span", { class: `chip sev-${s}${n ? "" : " zero"}` }, `${n} ${s}`));
  }
  return box;
}

function findingsList(rep) {
  if (!rep.findings.length) {
    return el("p", { class: "clean" }, "No findings. The task list and process tree agree, and every syscall handler is intact.");
  }
  const tpl = document.getElementById("tpl-finding");
  const ul = el("ul", { class: "findings" });
  const sorted = [...rep.findings].sort(
    (a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  for (const f of sorted) {
    const li = tpl.content.firstElementChild.cloneNode(true);
    const sev = li.querySelector(".sev");
    sev.textContent = f.severity;
    sev.classList.add(`sev-${f.severity}`);
    li.querySelector(".ftitle").textContent = f.title;
    li.querySelector(".fdetail").textContent = f.detail;
    const meta = [`check: ${f.check}`];
    if (f.pid !== undefined) meta.push(`pid ${f.pid}`);
    if (f.address) meta.push(f.address);
    li.querySelector(".fmeta").textContent = meta.join("  ·  ");
    ul.append(li);
  }
  return ul;
}

function processTable(rep) {
  const flagged = new Set(rep.findings.filter((f) => f.pid !== undefined).map((f) => f.pid));
  const table = el("table", { class: "procs" });
  table.append(el("thead", {}, el("tr", {},
    el("th", { scope: "col" }, "PID"),
    el("th", { scope: "col" }, "Name (comm)"),
    el("th", { scope: "col" }, "Executable"),
    el("th", { scope: "col", title: "Found walking init_task.tasks (what ps sees)" }, "Task list"),
    el("th", { scope: "col", title: "Found walking parents' children lists" }, "Process tree"))));
  const body = el("tbody");
  for (const p of rep.processes) {
    const row = el("tr", { class: flagged.has(p.pid) ? "flagged" : "" },
      el("td", { class: "num" }, p.pid),
      el("td", {}, el("code", {}, p.comm)),
      el("td", {}, p.kernel_thread ? el("span", { class: "muted" }, "kernel thread") : el("code", {}, p.exe || "?")),
      el("td", { class: p.in_task_list ? "yes" : "no" }, p.in_task_list ? "yes" : "missing"),
      el("td", { class: p.in_proc_tree ? "yes" : "no" }, p.in_proc_tree ? "yes" : "missing"));
    body.append(row);
  }
  table.append(body);
  return el("div", { class: "table-wrap" }, table);
}

async function showScenario(meta, name) {
  const sc = meta.scenarios.find((s) => s.name === name) || meta.scenarios[0];
  for (const b of document.querySelectorAll("#scenario-list button")) {
    b.setAttribute("aria-current", b.dataset.name === sc.name ? "true" : "false");
  }
  const root = document.getElementById("report");
  root.replaceChildren(el("p", { class: "loading" }, "Loading…"));
  try {
    const [rep, text] = await Promise.all([
      getJSON(`reports/${sc.name}.json`),
      fetch(`reports/${sc.name}.txt`).then((r) => r.text()),
    ]);
    root.replaceChildren(
      el("h2", {}, sc.name),
      el("p", { class: "desc" }, sc.description),
      el("div", { class: "cmd" },
        el("code", {}, "$ " + sc.command),
        el("span", { class: "exit" }, `exit ${sc.exit_code}`)),
      summaryChips(rep),
      el("h3", {}, "Findings"),
      findingsList(rep),
      el("h3", {}, `Processes (${rep.processes.length})`),
      el("p", { class: "hint" }, "Each process is looked for in two independent kernel lists. A process missing from the task list but present in the process tree is hidden from ps."),
      processTable(rep),
      el("details", {},
        el("summary", {}, "Raw output"),
        el("h4", {}, "Text (--verbose)"),
        el("pre", {}, text),
        el("h4", {}, "JSON (--json)"),
        el("pre", {}, JSON.stringify(rep, null, 2))),
      el("p", { class: "downloads" }, "Reproduce locally: ",
        el("a", { href: `reports/${sc.name}.snap`, download: "" }, `${sc.name}.snap`), " and ",
        el("a", { href: `reports/${sc.name}.profile`, download: "" }, `${sc.name}.profile`)));
    if (location.hash.slice(1) !== sc.name) history.replaceState(null, "", "#" + sc.name);
  } catch (err) {
    root.replaceChildren(el("p", { class: "error" }, `Could not load the report: ${err.message}`));
  }
}

async function main() {
  let meta;
  try {
    meta = await getJSON("reports/index.json");
  } catch (err) {
    document.getElementById("report").replaceChildren(
      el("p", { class: "error" }, `Reports are not available: ${err.message}. Build them with tools/build_site.py.`));
    return;
  }
  renderProvenance(meta);
  const list = document.getElementById("scenario-list");
  for (const s of meta.scenarios) {
    const btn = el("button", { type: "button", "data-name": s.name },
      el("span", { class: "sname" }, s.name),
      el("span", { class: `dot ${s.exit_code ? "bad" : "good"}`, "aria-label": s.exit_code ? "findings" : "clean" }));
    btn.addEventListener("click", () => showScenario(meta, s.name));
    list.append(el("li", {}, btn));
  }
  const initial = decodeURIComponent(location.hash.slice(1)) || "rootkit";
  showScenario(meta, initial);
  window.addEventListener("hashchange", () => showScenario(meta, decodeURIComponent(location.hash.slice(1))));
}

main();
