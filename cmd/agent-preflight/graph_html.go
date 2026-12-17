package main

import (
	"fmt"
	"html"
	"strings"

	"github.com/Amirhosseing/agent-preflight/internal/agentpreflight"
)

func renderGraphHTML(g agentpreflight.CapabilityGraph) string {
	esc := html.EscapeString
	var b strings.Builder
	b.WriteString(`<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Agent capability graph</title>
<style>
:root{color-scheme:dark}
body{margin:0;background:#07111f;color:#dbe7f5;font:15px/1.55 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:1100px;margin:0 auto;padding:32px 20px 60px}
h1{color:#f8fbff;font-size:28px;margin:0 0 4px}
.sub{color:#8fa7c4;margin:0 0 24px}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:24px}
.card{background:#0d1c30;border:1px solid #1d3350;border-radius:12px;padding:14px 16px}
.card strong{display:block;color:#7dd3fc;font-size:24px}
.card span{color:#8fa7c4;font-size:12px}
h2{color:#f8fbff;font-size:19px;margin:28px 0 12px}
table{width:100%;border-collapse:collapse;background:#0d1c30;border:1px solid #1d3350;border-radius:12px;overflow:hidden}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid #16263d;vertical-align:top}
th{color:#9fb6d1;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
tr:last-child td{border-bottom:0}
.badge{display:inline-block;font-family:ui-monospace,Consolas,monospace;font-size:11px;padding:2px 7px;border-radius:999px;border:1px solid #2a4668;margin:2px 3px 2px 0;color:#bfe3ff}
.badge.path{background:#12253c}
.badge.net{background:#0f2b26;border-color:#1c5a4a;color:#a7f3d0}
.badge.secret{background:#2c1620;border-color:#6b2438;color:#fecdd3}
.badge.write{background:#2b2110;border-color:#6b5220;color:#fde68a}
.risk-error{color:#fca5a5}
.risk-warning{color:#fcd34d}
.risk-note{color:#93c5fd}
.server{margin-bottom:14px}
.server h3{margin:0 0 6px;color:#e8f2ff;font-size:16px}
.meta{color:#8fa7c4;font-size:12px;margin-bottom:8px}
.empty{color:#8fa7c4;font-style:italic}
code{font-family:ui-monospace,Consolas,monospace;color:#bfe3ff}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:0 0 18px}
.toolbar input,.toolbar select{background:#0d1c30;border:1px solid #1d3350;color:#dbe7f5;border-radius:8px;padding:8px 10px;font:inherit}
.toolbar input{flex:1;min-width:220px}
.toolbar button{background:#12253c;border:1px solid #2a4668;color:#bfe3ff;border-radius:8px;padding:8px 12px;font:inherit;cursor:pointer}
.toolbar button[aria-pressed="true"]{background:#1c3a5e;border-color:#4b7cad;color:#f0f9ff}
.hidden{display:none !important}
</style></head><body><div class="wrap">`)
	fmt.Fprintf(&b, "<h1>Agent capability graph</h1><p class=\"sub\">%s</p>", esc(g.Target))
	hosts := 0
	sensitive := 0
	for _, s := range g.Servers {
		hosts += len(s.Endpoints)
		sensitive += len(s.SensitivePaths)
	}
	fmt.Fprintf(&b, `<div class="grid">
<div class="card"><strong>%d</strong><span>servers</span></div>
<div class="card"><strong>%d</strong><span>network endpoints</span></div>
<div class="card"><strong>%d</strong><span>sensitive paths</span></div>
<div class="card"><strong>%d</strong><span>derived risks</span></div>
</div>`, len(g.Servers), hosts, sensitive, len(g.Risks))
	b.WriteString(`<div class="toolbar">
<input id="q" type="search" placeholder="Filter servers, paths, hosts, rules" aria-label="Filter">
<select id="sev" aria-label="Minimum severity">
<option value="0">All severities</option>
<option value="1">Note and above</option>
<option value="2">Warning and above</option>
<option value="3">Errors only</option>
</select>
<button type="button" data-flag="write" aria-pressed="false">Writable paths</button>
<button type="button" data-flag="net" aria-pressed="false">Network access</button>
<button type="button" data-flag="secret" aria-pressed="false">Credentials</button>
<button type="button" id="reset">Reset</button>
<span class="meta" id="count"></span>
</div>`)
	if len(g.Risks) > 0 {
		b.WriteString(`<h2>Blast-radius risks</h2><table><thead><tr><th>Severity</th><th>Risk</th><th>Server</th><th>Detail</th></tr></thead><tbody>`)
		for _, risk := range g.Risks {
			fmt.Fprintf(&b, `<tr data-sev="%d" data-search="%s"><td class="risk-%s">%s</td><td><code>%s</code></td><td>%s</td><td>%s</td></tr>`+"\n",
				rankSeverity(risk.Severity), esc(strings.ToLower(risk.Rule+" "+risk.Server+" "+risk.Message)),
				esc(string(risk.Severity)), esc(string(risk.Severity)), esc(risk.Rule), esc(risk.Server), esc(risk.Message))
		}
		b.WriteString("</tbody></table>")
	}
	b.WriteString("<h2>Capabilities</h2>")
	if len(g.Servers) == 0 {
		b.WriteString(`<p class="empty">No MCP servers found.</p>`)
	}
	for _, s := range g.Servers {
		var flags []string
		var search strings.Builder
		search.WriteString(strings.ToLower(s.Name + " " + s.File + " " + s.Transport + " " + s.Spec))
		for _, p := range s.Paths {
			search.WriteString(" " + strings.ToLower(p.Path))
			if p.Writable {
				flags = append(flags, "write")
			}
		}
		for _, ep := range s.Endpoints {
			search.WriteString(" " + strings.ToLower(ep.Host))
		}
		if len(s.Endpoints) > 0 {
			flags = append(flags, "net")
		}
		for _, key := range s.SecretKeys {
			search.WriteString(" " + strings.ToLower(key))
		}
		if len(s.SecretKeys) > 0 {
			flags = append(flags, "secret")
		}
		sev := 0
		for _, risk := range g.Risks {
			if risk.Server == s.Name && rankSeverity(risk.Severity) > sev {
				sev = rankSeverity(risk.Severity)
			}
		}
		fmt.Fprintf(&b, `<div class="server" data-sev="%d" data-flags="%s" data-search="%s"><h3>%s</h3>`+"\n",
			sev, strings.Join(flags, ","), esc(search.String()), esc(s.Name))
		fmt.Fprintf(&b, `<div class="meta">%s · %s · pinned=%t</div>`, esc(s.File), esc(s.Transport), s.Pinned)
		if s.Spec != "" {
			fmt.Fprintf(&b, `<div class="meta">launch: <code>%s</code></div>`, esc(s.Spec))
		}
		if s.AutoApprove != "" {
			fmt.Fprintf(&b, `<div class="meta">auto-approve: <code>%s</code></div>`, esc(s.AutoApprove))
		}
		b.WriteString("<div>")
		for _, p := range s.Paths {
			class := "badge path"
			label := "read"
			if p.Writable {
				class += " write"
				label = "write"
			}
			fmt.Fprintf(&b, `<span class="%s">%s: %s</span>`, class, label, esc(p.Path))
		}
		for _, ep := range s.Endpoints {
			fmt.Fprintf(&b, `<span class="badge net">egress: %s:%d</span>`, esc(ep.Host), ep.Port)
		}
		for _, key := range s.SecretKeys {
			fmt.Fprintf(&b, `<span class="badge secret">secret: %s</span>`, esc(key))
		}
		for _, tool := range s.Tools {
			fmt.Fprintf(&b, `<span class="badge">tool: %s</span>`, esc(tool.Name))
		}
		if len(s.Paths) == 0 && len(s.Endpoints) == 0 && len(s.SecretKeys) == 0 && len(s.Tools) == 0 {
			b.WriteString(`<span class="empty">No static capabilities inferred.</span>`)
		}
		b.WriteString("</div></div>")
	}
	if len(g.Hooks) > 0 {
		b.WriteString(`<h2>Hooks</h2><table><thead><tr><th>Event</th><th>Command</th><th>File</th></tr></thead><tbody>`)
		for _, h := range g.Hooks {
			fmt.Fprintf(&b, `<tr><td><code>%s</code></td><td><code>%s</code></td><td>%s</td></tr>`+"\n", esc(h.Event), esc(h.Command), esc(h.File))
		}
		b.WriteString("</tbody></table>")
	}
	b.WriteString(`<p class="empty" style="margin-top:28px">Generated by agent-preflight. Static analysis only: no hook was executed and no network request was made.</p>`)
	b.WriteString(`<script>
(function(){
  var q=document.getElementById('q'),sev=document.getElementById('sev'),count=document.getElementById('count');
  var rows=Array.prototype.slice.call(document.querySelectorAll('[data-sev]'));
  var buttons=Array.prototype.slice.call(document.querySelectorAll('button[data-flag]'));
  function apply(){
    var term=(q.value||'').toLowerCase().trim();
    var min=Number(sev.value||0);
    var flags=buttons.filter(function(b){return b.getAttribute('aria-pressed')==='true';}).map(function(b){return b.dataset.flag;});
    var shown=0;
    rows.forEach(function(el){
      var ok=!(el.dataset.search&&term&&el.dataset.search.indexOf(term)<0);
      if(Number(el.dataset.sev||0)<min) ok=false;
      flags.forEach(function(f){ if((el.dataset.flags||'').split(',').indexOf(f)<0) ok=false; });
      el.classList.toggle('hidden',!ok);
      if(ok) shown++;
    });
    if(count) count.textContent=shown+' of '+rows.length+' shown';
  }
  q.addEventListener('input',apply); sev.addEventListener('change',apply);
  buttons.forEach(function(b){ b.addEventListener('click',function(){
    b.setAttribute('aria-pressed', b.getAttribute('aria-pressed')==='true'?'false':'true'); apply();
  });});
  document.getElementById('reset').addEventListener('click',function(){
    q.value=''; sev.value='0'; buttons.forEach(function(b){b.setAttribute('aria-pressed','false');}); apply();
  });
  apply();
})();
</script>`)
	b.WriteString("</div></body></html>\n")
	return b.String()
}

// renderGraphDiffHTML renders a self-contained diff report for PR artifacts.
func renderGraphDiffHTML(d agentpreflight.GraphDiff) string {
	esc := html.EscapeString
	var b strings.Builder
	b.WriteString(`<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Capability graph changes</title>
<style>
:root{color-scheme:dark}
body{margin:0;background:#07111f;color:#dbe7f5;font:15px/1.55 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:980px;margin:0 auto;padding:32px 20px 60px}
h1{color:#f8fbff;font-size:26px;margin:0 0 6px}
.sub{color:#8fa7c4;margin:0 0 24px}
h2{font-size:18px;margin:26px 0 10px;color:#f8fbff}
table{width:100%;border-collapse:collapse;background:#0d1c30;border:1px solid #1d3350;border-radius:12px;overflow:hidden}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid #16263d}
th{color:#9fb6d1;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
tr:last-child td{border-bottom:0}
code{font-family:ui-monospace,Consolas,monospace;color:#bfe3ff}
ul{margin:6px 0 0;padding-left:20px}
.ok{color:#86efac}
</style></head><body><div class="wrap">`)
	fmt.Fprintf(&b, "<h1>Capability graph changes</h1><p class=\"sub\">%s</p>\n", esc(d.Target))
	fmt.Fprintf(&b, "<p>%s</p>\n", esc(d.Sentence()))
	if d.Empty() {
		b.WriteString(`<p class="ok">No capability-graph changes.</p></div></body></html>`)
		return b.String()
	}
	if len(d.AddedServers)+len(d.RemovedServers) > 0 {
		b.WriteString("<h2>Servers</h2><ul>")
		for _, s := range d.AddedServers {
			fmt.Fprintf(&b, "<li>+ %s</li>", esc(s))
		}
		for _, s := range d.RemovedServers {
			fmt.Fprintf(&b, "<li>- %s</li>", esc(s))
		}
		b.WriteString("</ul>")
	}
	if len(d.AddedPaths)+len(d.RemovedPaths) > 0 {
		b.WriteString("<h2>Path capabilities</h2><table><thead><tr><th>Change</th><th>Server</th><th>Path</th><th>Access</th></tr></thead><tbody>")
		for _, p := range d.AddedPaths {
			access := "read"
			if p.Writable {
				access = "write"
			}
			fmt.Fprintf(&b, "<tr><td>added</td><td>%s</td><td><code>%s</code></td><td>%s</td></tr>\n", esc(p.Server), esc(p.Path), access)
		}
		for _, p := range d.RemovedPaths {
			access := "read"
			if p.Writable {
				access = "write"
			}
			fmt.Fprintf(&b, "<tr><td>removed</td><td>%s</td><td><code>%s</code></td><td>%s</td></tr>\n", esc(p.Server), esc(p.Path), access)
		}
		b.WriteString("</tbody></table>")
	}
	if len(d.AddedEndpoints)+len(d.RemovedEndpoints) > 0 {
		b.WriteString("<h2>Egress</h2><table><thead><tr><th>Change</th><th>Server</th><th>Host</th><th>Port</th></tr></thead><tbody>")
		for _, ep := range d.AddedEndpoints {
			fmt.Fprintf(&b, "<tr><td>added</td><td>%s</td><td><code>%s</code></td><td>%d</td></tr>\n", esc(ep.Server), esc(ep.Host), ep.Port)
		}
		for _, ep := range d.RemovedEndpoints {
			fmt.Fprintf(&b, "<tr><td>removed</td><td>%s</td><td><code>%s</code></td><td>%d</td></tr>\n", esc(ep.Server), esc(ep.Host), ep.Port)
		}
		b.WriteString("</tbody></table>")
	}
	if len(d.AddedRisks) > 0 {
		b.WriteString("<h2>New derived risks</h2><ul>")
		for _, r := range d.AddedRisks {
			fmt.Fprintf(&b, "<li>[%s] <code>%s</code> %s</li>", esc(string(r.Severity)), esc(r.Rule), esc(r.Message))
		}
		b.WriteString("</ul>")
	}
	b.WriteString(`</div></body></html>`)
	return b.String()
}
