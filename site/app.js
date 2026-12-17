const results = document.getElementById("results");
const search = document.getElementById("search");
const category = document.getElementById("category");
let rules = [];

const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
}[c]));

const GROUP_TITLES = {
  mcp: "MCP server configuration",
  agent: "Agent settings",
  graph: "Capability graph and blast radius",
  trust: "MCP trust and supply chain",
  assert: "Policy assertions",
  egress: "Egress analysis",
  policy: "Organization policy",
  fix: "Conservative fixes",
};

const GROUP_ORDER = ["mcp", "agent", "graph", "trust", "assert", "egress", "policy", "fix"];

function familyOf(rule) {
  return String(rule.id || "").split("/")[0];
}

function populateCategories() {
  if (!category) return;
  const families = Array.from(new Set(rules.map(familyOf))).sort((a, b) => {
    const ia = GROUP_ORDER.indexOf(a);
    const ib = GROUP_ORDER.indexOf(b);
    return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a.localeCompare(b);
  });
  const current = category.value;
  category.innerHTML = ['<option value="">All categories</option>']
    .concat(families.map((f) => `<option value="${esc(f)}">${esc(GROUP_TITLES[f] || f)}</option>`))
    .join("");
  category.value = families.includes(current) ? current : "";
}

function render() {
  const q = search.value.trim().toLowerCase();
  const cat = category ? category.value : "";
  const groups = {};
  for (const rule of rules) {
    const family = familyOf(rule);
    if (cat && family !== cat) continue;
    if (q && !`${rule.id} ${rule.title} ${rule.description} ${rule.reference}`.toLowerCase().includes(q)) continue;
    (groups[family] ||= []).push(rule);
  }
  const blocks = [];
  let total = 0;
  const order = GROUP_ORDER.filter((f) => groups[f])
    .concat(Object.keys(groups).filter((f) => !GROUP_ORDER.includes(f)).sort());
  for (const family of order) {
    const list = groups[family];
    if (!list || !list.length) continue;
    total += list.length;
    const title = GROUP_TITLES[family] || family;
    blocks.push(`
      <section class="category-block">
        <div class="category-head"><h3>${esc(title)}</h3><span>${list.length} rule(s)</span></div>
        <div class="rule-grid">${list.map((rule) => `
          <article class="rule">
            <div class="rule-top"><span class="sev ${esc(rule.default_severity)}">${esc(rule.default_severity)}</span><span class="rule-id">${esc(rule.id)}</span></div>
            <h4>${esc(rule.title)}</h4>
            <p>${esc(rule.description)}</p>
            <div class="ref">${esc(rule.reference || "")}</div>
          </article>`).join("")}</div>
      </section>`);
  }
  results.innerHTML = total ? blocks.join("") : `<p class="empty">No rules match this search.</p>`;
}

async function boot() {
  try {
    const res = await fetch("rules.json", { cache: "no-cache" });
    rules = await res.json();
    const checks = rules.filter((r) => ["mcp", "agent"].includes(familyOf(r))).length;
    const checkStat = document.getElementById("stat-rules");
    if (checkStat && checks) checkStat.textContent = checks;
    const featureStat = document.getElementById("stat-feature-rules");
    if (featureStat) featureStat.textContent = rules.length - checks;
    populateCategories();
    if (search) search.addEventListener("input", render);
    if (category) category.addEventListener("change", render);
    render();
  } catch (err) {
    results.innerHTML = `<p class="empty">Could not load the rule catalog. See <a href="https://github.com/Amirhosseing/agent-preflight/blob/main/docs/rules.md">docs/rules.md</a>.</p>`;
  }
}

boot();
