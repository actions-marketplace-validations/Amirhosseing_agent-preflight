package agentpreflight

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

// PathChange identifies a filesystem capability added or removed for a server.
type PathChange struct {
	Server   string `json:"server"`
	Path     string `json:"path"`
	Writable bool   `json:"writable"`
}

// EndpointChange identifies a network destination added or removed for a server.
type EndpointChange struct {
	Server string `json:"server"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Scheme string `json:"scheme,omitempty"`
}

// GraphDiff reports changes between two capability graphs.
type GraphDiff struct {
	Target           string           `json:"target"`
	AddedServers     []string         `json:"added_servers,omitempty"`
	RemovedServers   []string         `json:"removed_servers,omitempty"`
	AddedPaths       []PathChange     `json:"added_paths,omitempty"`
	RemovedPaths     []PathChange     `json:"removed_paths,omitempty"`
	AddedEndpoints   []EndpointChange `json:"added_endpoints,omitempty"`
	RemovedEndpoints []EndpointChange `json:"removed_endpoints,omitempty"`
	AddedRisks       []GraphRisk      `json:"added_risks,omitempty"`
	RemovedRisks     []GraphRisk      `json:"removed_risks,omitempty"`
}

func graphServerKey(s ServerCapabilities) string { return s.File + "::" + s.Name }

// DiffGraph compares a baseline graph (previous) with the current graph.
func DiffGraph(prev, cur CapabilityGraph) GraphDiff {
	d := GraphDiff{Target: cur.Target}
	prevServers := map[string]ServerCapabilities{}
	for _, s := range prev.Servers {
		prevServers[graphServerKey(s)] = s
	}
	curServers := map[string]ServerCapabilities{}
	for _, s := range cur.Servers {
		curServers[graphServerKey(s)] = s
		if _, ok := prevServers[graphServerKey(s)]; !ok {
			d.AddedServers = append(d.AddedServers, s.Name)
		}
	}
	for key, s := range prevServers {
		if _, ok := curServers[key]; !ok {
			d.RemovedServers = append(d.RemovedServers, s.Name)
		}
	}
	prevPaths := map[string]PathChange{}
	curPaths := map[string]PathChange{}
	prevEps := map[string]EndpointChange{}
	curEps := map[string]EndpointChange{}
	for key, s := range prevServers {
		for _, p := range s.Paths {
			prevPaths[key+"|"+p.Path] = PathChange{Server: s.Name, Path: p.Path, Writable: p.Writable}
		}
		for _, ep := range s.Endpoints {
			prevEps[fmt.Sprintf("%s|%s|%d", key, ep.Host, ep.Port)] = EndpointChange{Server: s.Name, Host: ep.Host, Port: ep.Port, Scheme: ep.Scheme}
		}
	}
	for key, s := range curServers {
		for _, p := range s.Paths {
			curPaths[key+"|"+p.Path] = PathChange{Server: s.Name, Path: p.Path, Writable: p.Writable}
		}
		for _, ep := range s.Endpoints {
			curEps[fmt.Sprintf("%s|%s|%d", key, ep.Host, ep.Port)] = EndpointChange{Server: s.Name, Host: ep.Host, Port: ep.Port, Scheme: ep.Scheme}
		}
	}
	for k, change := range curPaths {
		if p, ok := prevPaths[k]; !ok {
			d.AddedPaths = append(d.AddedPaths, change)
		} else if !p.Writable && change.Writable {
			// A path that became writable is a new write capability.
			d.AddedPaths = append(d.AddedPaths, change)
		}
	}
	for k, change := range prevPaths {
		if _, ok := curPaths[k]; !ok {
			d.RemovedPaths = append(d.RemovedPaths, change)
		}
	}
	for k, change := range curEps {
		if _, ok := prevEps[k]; !ok {
			d.AddedEndpoints = append(d.AddedEndpoints, change)
		}
	}
	for k, change := range prevEps {
		if _, ok := curEps[k]; !ok {
			d.RemovedEndpoints = append(d.RemovedEndpoints, change)
		}
	}
	d.AddedRisks = diffRisks(prev.Risks, cur.Risks)
	d.RemovedRisks = diffRisks(cur.Risks, prev.Risks)
	sort.Strings(d.AddedServers)
	sort.Strings(d.RemovedServers)
	sort.SliceStable(d.AddedPaths, func(i, j int) bool {
		return d.AddedPaths[i].Server+d.AddedPaths[i].Path < d.AddedPaths[j].Server+d.AddedPaths[j].Path
	})
	sort.SliceStable(d.RemovedPaths, func(i, j int) bool {
		return d.RemovedPaths[i].Server+d.RemovedPaths[i].Path < d.RemovedPaths[j].Server+d.RemovedPaths[j].Path
	})
	sort.SliceStable(d.AddedEndpoints, func(i, j int) bool {
		return d.AddedEndpoints[i].Server < d.AddedEndpoints[j].Server ||
			(d.AddedEndpoints[i].Server == d.AddedEndpoints[j].Server && d.AddedEndpoints[i].Host < d.AddedEndpoints[j].Host)
	})
	sort.SliceStable(d.RemovedEndpoints, func(i, j int) bool {
		return d.RemovedEndpoints[i].Server < d.RemovedEndpoints[j].Server ||
			(d.RemovedEndpoints[i].Server == d.RemovedEndpoints[j].Server && d.RemovedEndpoints[i].Host < d.RemovedEndpoints[j].Host)
	})
	return d
}

func riskKey(r GraphRisk) string { return r.Rule + "\x00" + r.Server + "\x00" + r.Message }

func diffRisks(a, b []GraphRisk) []GraphRisk {
	have := map[string]bool{}
	for _, r := range a {
		have[riskKey(r)] = true
	}
	var out []GraphRisk
	for _, r := range b {
		if !have[riskKey(r)] {
			out = append(out, r)
		}
	}
	return out
}

// Empty reports whether the diff contains no changes.
func (d GraphDiff) Empty() bool {
	return len(d.AddedServers)+len(d.RemovedServers)+len(d.AddedPaths)+len(d.RemovedPaths)+
		len(d.AddedEndpoints)+len(d.RemovedEndpoints)+len(d.AddedRisks)+len(d.RemovedRisks) == 0
}

// Sentence summarizes the diff in one line suitable for a PR comment.
func (d GraphDiff) Sentence() string {
	if d.Empty() {
		return "No capability-graph changes."
	}
	var parts []string
	if n := len(d.AddedServers); n > 0 {
		parts = append(parts, fmt.Sprintf("adds %d server(s) (%s)", n, strings.Join(d.AddedServers, ", ")))
	}
	if n := len(d.RemovedServers); n > 0 {
		parts = append(parts, fmt.Sprintf("removes %d server(s)", n))
	}
	if n := len(d.AddedPaths); n > 0 {
		parts = append(parts, fmt.Sprintf("grants %d new path capability(ies)", n))
	}
	if n := len(d.RemovedPaths); n > 0 {
		parts = append(parts, fmt.Sprintf("drops %d path capability(ies)", n))
	}
	if n := len(d.AddedEndpoints); n > 0 {
		var hosts []string
		seen := map[string]bool{}
		for _, ep := range d.AddedEndpoints {
			if !seen[ep.Host] {
				seen[ep.Host] = true
				hosts = append(hosts, ep.Host)
			}
		}
		sort.Strings(hosts)
		if len(hosts) > 4 {
			hosts = append(hosts[:4], "…")
		}
		parts = append(parts, fmt.Sprintf("adds outbound host(s) %s", strings.Join(hosts, ", ")))
	}
	if n := len(d.RemovedEndpoints); n > 0 {
		parts = append(parts, fmt.Sprintf("removes %d outbound endpoint(s)", n))
	}
	if n := len(d.AddedRisks); n > 0 {
		parts = append(parts, fmt.Sprintf("introduces %d derived risk(s)", n))
	}
	if n := len(d.RemovedRisks); n > 0 {
		parts = append(parts, fmt.Sprintf("resolves %d derived risk(s)", n))
	}
	return "This change " + strings.Join(parts, "; ") + "."
}

// Markdown renders the graph diff for a pull request comment.
func (d GraphDiff) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "### Capability graph changes: `%s`\n\n%s\n", d.Target, d.Sentence())
	if d.Empty() {
		return b.String()
	}
	if len(d.AddedServers)+len(d.RemovedServers) > 0 {
		if len(d.AddedServers) > 0 {
			b.WriteString("\n**New servers:** " + strings.Join(d.AddedServers, ", ") + "\n")
		}
		if len(d.RemovedServers) > 0 {
			b.WriteString("\n**Removed servers:** " + strings.Join(d.RemovedServers, ", ") + "\n")
		}
	}
	if len(d.AddedPaths) > 0 || len(d.RemovedPaths) > 0 {
		b.WriteString("\n| Change | Server | Path | Access |\n| --- | --- | --- | --- |\n")
		for _, p := range d.AddedPaths {
			access := "read"
			if p.Writable {
				access = "write"
			}
			fmt.Fprintf(&b, "| added | %s | `%s` | %s |\n", diffMDCell(p.Server), p.Path, access)
		}
		for _, p := range d.RemovedPaths {
			access := "read"
			if p.Writable {
				access = "write"
			}
			fmt.Fprintf(&b, "| removed | %s | `%s` | %s |\n", diffMDCell(p.Server), p.Path, access)
		}
	}
	if len(d.AddedEndpoints) > 0 || len(d.RemovedEndpoints) > 0 {
		b.WriteString("\n| Change | Server | Host | Port |\n| --- | --- | --- | --- |\n")
		for _, ep := range d.AddedEndpoints {
			fmt.Fprintf(&b, "| added | %s | `%s` | %d |\n", diffMDCell(ep.Server), ep.Host, ep.Port)
		}
		for _, ep := range d.RemovedEndpoints {
			fmt.Fprintf(&b, "| removed | %s | `%s` | %d |\n", diffMDCell(ep.Server), ep.Host, ep.Port)
		}
	}
	if len(d.AddedRisks) > 0 {
		b.WriteString("\n**New risks:**\n")
		for _, r := range d.AddedRisks {
			fmt.Fprintf(&b, "- [%s] `%s` %s\n", r.Severity, r.Rule, r.Message)
		}
	}
	return b.String()
}

// Text renders the graph diff as plain text.
func (d GraphDiff) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "target: %s\n%s\n", d.Target, d.Sentence())
	for _, s := range d.AddedServers {
		fmt.Fprintf(&b, "+ server %s\n", s)
	}
	for _, s := range d.RemovedServers {
		fmt.Fprintf(&b, "- server %s\n", s)
	}
	for _, p := range d.AddedPaths {
		fmt.Fprintf(&b, "+ path %s: %s\n", p.Server, p.Path)
	}
	for _, p := range d.RemovedPaths {
		fmt.Fprintf(&b, "- path %s: %s\n", p.Server, p.Path)
	}
	for _, ep := range d.AddedEndpoints {
		fmt.Fprintf(&b, "+ egress %s: %s:%d\n", ep.Server, ep.Host, ep.Port)
	}
	for _, ep := range d.RemovedEndpoints {
		fmt.Fprintf(&b, "- egress %s: %s:%d\n", ep.Server, ep.Host, ep.Port)
	}
	for _, r := range d.AddedRisks {
		fmt.Fprintf(&b, "+ risk [%s] %s: %s\n", r.Severity, r.Rule, r.Message)
	}
	for _, r := range d.RemovedRisks {
		fmt.Fprintf(&b, "- risk [%s] %s: %s\n", r.Severity, r.Rule, r.Message)
	}
	return b.String()
}

// LoadGraph reads a capability graph JSON baseline saved from `graph -format json`.
func LoadGraph(path string) (CapabilityGraph, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return CapabilityGraph{}, fmt.Errorf("read graph baseline %s: %w", path, err)
	}
	var g CapabilityGraph
	if err := json.Unmarshal(raw, &g); err != nil {
		return CapabilityGraph{}, fmt.Errorf("parse graph baseline %s: %w", path, err)
	}
	return g, nil
}

// InventoryDiff reports changes between two inventories.
type InventoryDiff struct {
	Target         string       `json:"target"`
	AddedServers   []ServerInfo `json:"added_servers,omitempty"`
	RemovedServers []ServerInfo `json:"removed_servers,omitempty"`
	AddedModels    []string     `json:"added_models,omitempty"`
	RemovedModels  []string     `json:"removed_models,omitempty"`
	AddedClients   []string     `json:"added_clients,omitempty"`
	RemovedClients []string     `json:"removed_clients,omitempty"`
}

func inventoryServerKey(s ServerInfo) string { return filepathToSlash(s.File) + "::" + s.Name }

func filepathToSlash(p string) string { return strings.ReplaceAll(p, "\\", "/") }

func diffMDCell(value string) string {
	if value == "" {
		return "—"
	}
	return strings.ReplaceAll(value, "|", "\\|")
}

// DiffInventory compares a baseline inventory (previous) with the current one.
func DiffInventory(prev, cur Inventory) InventoryDiff {
	d := InventoryDiff{Target: cur.Target}
	prevServers := map[string]ServerInfo{}
	for _, s := range prev.Servers {
		prevServers[inventoryServerKey(s)] = s
	}
	curServers := map[string]ServerInfo{}
	for _, s := range cur.Servers {
		curServers[inventoryServerKey(s)] = s
		if _, ok := prevServers[inventoryServerKey(s)]; !ok {
			d.AddedServers = append(d.AddedServers, s)
		}
	}
	for key, s := range prevServers {
		if _, ok := curServers[key]; !ok {
			d.RemovedServers = append(d.RemovedServers, s)
		}
	}
	d.AddedModels, d.RemovedModels = diffStringSets(prev.Models, cur.Models)
	d.AddedClients, d.RemovedClients = diffStringSets(prev.Clients, cur.Clients)
	sort.SliceStable(d.AddedServers, func(i, j int) bool {
		return inventoryServerKey(d.AddedServers[i]) < inventoryServerKey(d.AddedServers[j])
	})
	sort.SliceStable(d.RemovedServers, func(i, j int) bool {
		return inventoryServerKey(d.RemovedServers[i]) < inventoryServerKey(d.RemovedServers[j])
	})
	return d
}

func diffStringSets(prev, cur []string) (added, removed []string) {
	prevSet := map[string]bool{}
	for _, v := range prev {
		prevSet[v] = true
	}
	curSet := map[string]bool{}
	for _, v := range cur {
		curSet[v] = true
		if !prevSet[v] {
			added = append(added, v)
		}
	}
	for _, v := range prev {
		if !curSet[v] {
			removed = append(removed, v)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

// Empty reports whether the inventory diff contains no changes.
func (d InventoryDiff) Empty() bool {
	return len(d.AddedServers)+len(d.RemovedServers)+len(d.AddedModels)+len(d.RemovedModels)+len(d.AddedClients)+len(d.RemovedClients) == 0
}

// Sentence summarizes the inventory diff in one line.
func (d InventoryDiff) Sentence() string {
	if d.Empty() {
		return "No inventory changes."
	}
	var parts []string
	if n := len(d.AddedServers); n > 0 {
		names := make([]string, 0, n)
		for _, s := range d.AddedServers {
			names = append(names, s.Name)
		}
		parts = append(parts, fmt.Sprintf("adds %d MCP server(s) (%s)", n, strings.Join(names, ", ")))
	}
	if n := len(d.RemovedServers); n > 0 {
		parts = append(parts, fmt.Sprintf("removes %d MCP server(s)", n))
	}
	if n := len(d.AddedModels); n > 0 {
		parts = append(parts, fmt.Sprintf("adds %d model(s) (%s)", n, strings.Join(d.AddedModels, ", ")))
	}
	if n := len(d.RemovedModels); n > 0 {
		parts = append(parts, fmt.Sprintf("removes %d model(s)", n))
	}
	if n := len(d.AddedClients); n > 0 {
		parts = append(parts, fmt.Sprintf("adds client(s) %s", strings.Join(d.AddedClients, ", ")))
	}
	if n := len(d.RemovedClients); n > 0 {
		parts = append(parts, fmt.Sprintf("removes client(s) %s", strings.Join(d.RemovedClients, ", ")))
	}
	return "This change " + strings.Join(parts, "; ") + "."
}

// Markdown renders the inventory diff for a pull request comment.
func (d InventoryDiff) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "### AI inventory changes: `%s`\n\n%s\n", d.Target, d.Sentence())
	if len(d.AddedServers) > 0 {
		b.WriteString("\n| New server | Transport | Launch | File |\n| --- | --- | --- | --- |\n")
		for _, s := range d.AddedServers {
			launch := s.Spec
			if launch == "" {
				launch = s.URL
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", diffMDCell(s.Name), s.Transport, diffMDCell(launch), diffMDCell(filepathToSlash(s.File)))
		}
	}
	if len(d.RemovedServers) > 0 {
		var names []string
		for _, s := range d.RemovedServers {
			names = append(names, s.Name)
		}
		b.WriteString("\n**Removed servers:** " + strings.Join(names, ", ") + "\n")
	}
	if len(d.AddedModels) > 0 {
		b.WriteString("\n**New models:** " + strings.Join(d.AddedModels, ", ") + "\n")
	}
	return b.String()
}

// Text renders the inventory diff as plain text.
func (d InventoryDiff) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "target: %s\n%s\n", d.Target, d.Sentence())
	for _, s := range d.AddedServers {
		fmt.Fprintf(&b, "+ server %s\n", s.Name)
	}
	for _, s := range d.RemovedServers {
		fmt.Fprintf(&b, "- server %s\n", s.Name)
	}
	for _, m := range d.AddedModels {
		fmt.Fprintf(&b, "+ model %s\n", m)
	}
	for _, m := range d.RemovedModels {
		fmt.Fprintf(&b, "- model %s\n", m)
	}
	for _, c := range d.AddedClients {
		fmt.Fprintf(&b, "+ client %s\n", c)
	}
	for _, c := range d.RemovedClients {
		fmt.Fprintf(&b, "- client %s\n", c)
	}
	return b.String()
}

// LoadInventoryBaseline reads either an inventory JSON document or a
// CycloneDX AI-BOM produced by `inventory -format cyclonedx`.
func LoadInventoryBaseline(path string) (Inventory, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Inventory{}, fmt.Errorf("read inventory baseline %s: %w", path, err)
	}
	var inv Inventory
	if err := json.Unmarshal(raw, &inv); err == nil && (inv.Servers != nil || inv.Models != nil || inv.Clients != nil || inv.Target != "") {
		return inv, nil
	}
	type bomProp struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	var bom struct {
		BOMFormat  string `json:"bomFormat"`
		Components []struct {
			Type       string    `json:"type"`
			Name       string    `json:"name"`
			PURL       string    `json:"purl"`
			Version    string    `json:"version"`
			Properties []bomProp `json:"properties"`
		} `json:"components"`
		Metadata struct {
			Component struct {
				Properties []bomProp `json:"properties"`
			} `json:"component"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &bom); err != nil {
		return Inventory{}, fmt.Errorf("parse inventory baseline %s: %w", path, err)
	}
	props := func(items []bomProp) map[string]string {
		out := map[string]string{}
		for _, p := range items {
			out[p.Name] = p.Value
		}
		return out
	}
	inv = Inventory{}
	meta := props(bom.Metadata.Component.Properties)
	inv.Target = meta["preflight:target"]
	for _, c := range bom.Components {
		p := props(c.Properties)
		switch p["preflight:asset"] {
		case "mcp-server":
			server := ServerInfo{Name: c.Name, File: p["preflight:file"], Transport: p["preflight:transport"], URL: p["preflight:url"], Spec: c.PURL}
			if server.Spec == "" && c.Version != "" {
				server.Spec = c.Name + "@" + c.Version
			}
			server.Pinned = p["preflight:pinned"] == "true"
			inv.Servers = append(inv.Servers, server)
		case "model":
			inv.Models = append(inv.Models, c.Name)
		}
	}
	if clients := meta["preflight:clients"]; clients != "" {
		inv.Clients = strings.Split(clients, ",")
	}
	sort.SliceStable(inv.Servers, func(i, j int) bool { return inventoryServerKey(inv.Servers[i]) < inventoryServerKey(inv.Servers[j]) })
	sort.Strings(inv.Models)
	sort.Strings(inv.Clients)
	return inv, nil
}

// TrustDiff summarizes schema drift findings relative to a baseline.
type TrustDiff struct {
	Target         string         `json:"target"`
	AddedServers   []string       `json:"added_servers,omitempty"`
	DriftedServers []string       `json:"drifted_servers,omitempty"`
	RemovedServers []string       `json:"removed_servers,omitempty"`
	Findings       []TrustFinding `json:"findings,omitempty"`
}

// DiffTrust extracts drift entries from a trust report.
func DiffTrust(report TrustReport) TrustDiff {
	d := TrustDiff{Target: report.Target}
	for _, f := range report.Findings {
		switch f.Rule {
		case "trust/schema-new":
			d.AddedServers = append(d.AddedServers, f.Server)
			d.Findings = append(d.Findings, f)
		case "trust/schema-drift":
			d.DriftedServers = append(d.DriftedServers, f.Server)
			d.Findings = append(d.Findings, f)
		case "trust/schema-removed":
			d.RemovedServers = append(d.RemovedServers, f.Message)
			d.Findings = append(d.Findings, f)
		}
	}
	return d
}

// Empty reports whether no drift was detected.
func (d TrustDiff) Empty() bool {
	return len(d.AddedServers)+len(d.DriftedServers)+len(d.RemovedServers) == 0
}

// Sentence summarizes trust drift in one line.
func (d TrustDiff) Sentence() string {
	if d.Empty() {
		return "No MCP trust drift since the baseline."
	}
	var parts []string
	if n := len(d.AddedServers); n > 0 {
		parts = append(parts, fmt.Sprintf("adds %d server(s) (%s)", n, strings.Join(d.AddedServers, ", ")))
	}
	if n := len(d.DriftedServers); n > 0 {
		parts = append(parts, fmt.Sprintf("changes %d server definition(s) (%s)", n, strings.Join(d.DriftedServers, ", ")))
	}
	if n := len(d.RemovedServers); n > 0 {
		parts = append(parts, fmt.Sprintf("removes %d baseline server(s)", n))
	}
	return "Trust drift: " + strings.Join(parts, "; ") + "."
}
