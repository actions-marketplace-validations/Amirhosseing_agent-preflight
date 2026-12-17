package agentpreflight

import (
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Endpoint is one network destination reachable from an agent capability.
type Endpoint struct {
	Host   string `json:"host"`
	Port   int    `json:"port,omitempty"`
	Scheme string `json:"scheme,omitempty"`
}

// PathCapability is a filesystem path granted to a server.
type PathCapability struct {
	Path     string `json:"path"`
	Writable bool   `json:"writable"`
}

// ServerCapabilities is the effective capability set of one MCP server.
type ServerCapabilities struct {
	Name           string           `json:"name"`
	File           string           `json:"file"`
	Transport      string           `json:"transport"`
	Command        string           `json:"command,omitempty"`
	Spec           string           `json:"spec,omitempty"`
	Pinned         bool             `json:"pinned"`
	AutoApprove    string           `json:"auto_approve,omitempty"`
	Paths          []PathCapability `json:"paths,omitempty"`
	Endpoints      []Endpoint       `json:"endpoints,omitempty"`
	SecretKeys     []string         `json:"secret_keys,omitempty"`
	BroadRoots     []string         `json:"broad_roots,omitempty"`
	SensitivePaths []string         `json:"sensitive_paths,omitempty"`
	ResolvedEnv    []string         `json:"resolved_env,omitempty"`
	Tools          []ToolDefinition `json:"tools,omitempty"`
	Exec           bool             `json:"exec"`
}

// HookCapability is an agent hook command found in a config.
type HookCapability struct {
	File    string `json:"file"`
	Event   string `json:"event"`
	Matcher string `json:"matcher,omitempty"`
	Command string `json:"command"`
}

// GraphRisk is a derived blast-radius or exfiltration risk.
type GraphRisk struct {
	Severity Severity `json:"severity"`
	Rule     string   `json:"rule"`
	Server   string   `json:"server,omitempty"`
	Message  string   `json:"message"`
}

// CapabilityGraph maps configs to effective agent capabilities and risks.
type CapabilityGraph struct {
	Target  string               `json:"target"`
	Files   []string             `json:"files"`
	Servers []ServerCapabilities `json:"servers"`
	Hooks   []HookCapability     `json:"hooks,omitempty"`
	Risks   []GraphRisk          `json:"risks"`
}

// BuildGraph computes capabilities and blast-radius risks from parsed configs.
func BuildGraph(target string, cfgs []ParsedConfig, files []string) CapabilityGraph {
	g := CapabilityGraph{Target: target, Files: files}
	for _, info := range Servers(cfgs) {
		caps := ServerCapabilities{
			Name:        info.Name,
			File:        info.File,
			Transport:   info.Transport,
			Command:     info.Command,
			Spec:        info.Spec,
			Pinned:      info.Pinned,
			AutoApprove: autoApproveLabel(info.AutoApprove),
			Tools:       info.Tools,
			Exec:        info.Command != "",
		}
		resolved, envNames, placeholders := resolveEnvRefs(serverMap(info.Raw, "env"))
		caps.ResolvedEnv = envNames
		caps.Paths, caps.BroadRoots, caps.SensitivePaths = capabilityPaths(info, resolved, placeholders)
		caps.Endpoints = capabilityEndpoints(info, resolved)
		caps.SecretKeys = capabilitySecretKeys(info)
		g.Servers = append(g.Servers, caps)
	}
	g.Hooks = capabilityHooks(cfgs)
	g.Risks = graphRisks(g.Servers)
	g.Risks = append(g.Risks, hookRisks(g.Hooks)...)
	sortGraphRisks(g.Risks)
	if g.Servers == nil {
		g.Servers = []ServerCapabilities{}
	}
	if g.Files == nil {
		g.Files = []string{}
	}
	if g.Risks == nil {
		g.Risks = []GraphRisk{}
	}
	return g
}

func capabilityPaths(info ServerInfo, resolved, placeholders map[string]string) (paths []PathCapability, broad, sensitive []string) {
	seen := map[string]bool{}
	add := func(raw string, writable bool) {
		p := cleanCapabilityPath(raw)
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		display := envPlaceholder(p, placeholders)
		paths = append(paths, PathCapability{Path: display, Writable: writable})
		if broadFilesystemRoot(p) {
			broad = append(broad, display)
		}
		if mark := sensitiveHostPath(p); mark != "" {
			sensitive = append(sensitive, display)
		}
	}
	for i := 0; i < len(info.Args); i++ {
		arg := strings.TrimSpace(info.Args[i])
		if arg == "" {
			continue
		}
		lower := strings.ToLower(arg)
		switch lower {
		case "-v", "--volume", "--mount", "--device":
			if i+1 < len(info.Args) {
				value := info.Args[i+1]
				if lower == "--mount" {
					for _, part := range strings.Split(value, ",") {
						if strings.HasPrefix(part, "source=") || strings.HasPrefix(part, "src=") {
							add(strings.TrimPrefix(strings.TrimPrefix(part, "source="), "src="), true)
						}
					}
				} else {
					host := strings.SplitN(value, ":", 2)[0]
					add(host, true)
				}
				i++
			}
			continue
		case "--allow-write", "--allow-all", "--write":
			add("/", true)
			continue
		}
		flag, value, hasValue := strings.Cut(arg, "=")
		flagLower := strings.ToLower(flag)
		if pathFlag(flagLower) {
			if !hasValue && i+1 < len(info.Args) && !strings.HasPrefix(info.Args[i+1], "-") {
				value = info.Args[i+1]
				i++
			}
			if value = strings.Trim(value, `"'`); value != "" {
				add(value, writablePathFlag(flagLower))
			}
			continue
		}
		if looksLikePath(arg) {
			add(arg, false)
		}
	}
	env := serverMap(info.Raw, "env")
	for _, value := range env {
		if looksLikePath(value) {
			add(value, false)
		}
	}
	for _, value := range resolved {
		if looksLikePath(value) {
			add(value, false)
		}
	}
	sort.SliceStable(paths, func(i, j int) bool { return paths[i].Path < paths[j].Path })
	return paths, broad, sensitive
}

func pathFlag(flag string) bool {
	switch strings.TrimLeft(flag, "-") {
	case "root", "path", "dir", "directory", "workspace", "workdir", "files", "file", "config",
		"data", "data-dir", "cache", "cache-dir", "allow-dir", "allowed-dir", "allow-path", "add-dir",
		"mount", "volume", "output", "out":
		return true
	}
	return false
}

func writablePathFlag(flag string) bool {
	return strings.Contains(flag, "write") || strings.Contains(flag, "output") || flag == "--out" || flag == "--allow-all"
}

func cleanCapabilityPath(raw string) string {
	raw = strings.TrimSpace(strings.Trim(raw, `"'`))
	if raw == "" || strings.HasPrefix(raw, "-") {
		return ""
	}
	if i := strings.Index(raw, "="); i >= 0 {
		raw = raw[i+1:]
	}
	raw = strings.TrimPrefix(raw, "file://")
	if !looksLikePath(raw) {
		return ""
	}
	return filepath.ToSlash(raw)
}

func looksLikePath(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || strings.Contains(value, "\n") {
		return false
	}
	if strings.HasPrefix(value, "/") || strings.HasPrefix(value, "~/") || strings.HasPrefix(value, "./") || strings.HasPrefix(value, "../") ||
		strings.HasPrefix(value, "$HOME") || strings.HasPrefix(value, "${HOME}") || strings.HasPrefix(value, "%USERPROFILE%") {
		return true
	}
	if len(value) >= 3 && value[1] == ':' && (value[2] == '\\' || value[2] == '/') {
		return true
	}
	return false
}

func capabilityEndpoints(info ServerInfo, resolved map[string]string) []Endpoint {
	seen := map[string]bool{}
	var out []Endpoint
	add := func(raw string) {
		raw = strings.TrimSpace(strings.Trim(raw, `"'`))
		if raw == "" {
			return
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return
		}
		ep := Endpoint{Host: strings.ToLower(u.Hostname()), Scheme: u.Scheme}
		if u.Port() != "" {
			fmt.Sscanf(u.Port(), "%d", &ep.Port)
		}
		if ep.Port == 0 {
			if ep.Scheme == "https" {
				ep.Port = 443
			} else {
				ep.Port = 80
			}
		}
		key := fmt.Sprintf("%s|%d|%s", ep.Host, ep.Port, ep.Scheme)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, ep)
	}
	add(info.URL)
	urlRE := regexp.MustCompile(`https?://[^\s"'<>]+`)
	for _, arg := range info.Args {
		for _, match := range urlRE.FindAllString(arg, -1) {
			add(match)
		}
	}
	for _, value := range serverMap(info.Raw, "env") {
		for _, match := range urlRE.FindAllString(value, -1) {
			add(match)
		}
	}
	for _, value := range resolved {
		for _, match := range urlRE.FindAllString(value, -1) {
			add(match)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].Port < out[j].Port
	})
	return out
}

func capabilitySecretKeys(info ServerInfo) []string {
	seen := map[string]bool{}
	var out []string
	for key, value := range serverMap(info.Raw, "env") {
		if looksLikeSecret(key, value) && !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	for key, value := range serverMap(info.Raw, "headers", "http_headers") {
		if looksLikeHeaderSecret(key, value) && !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	sort.Strings(out)
	return out
}

func autoApproveLabel(v any) string {
	switch t := v.(type) {
	case bool:
		if t {
			return "true"
		}
	case string:
		return strings.TrimSpace(t)
	case []any:
		var parts []string
		for _, item := range t {
			if s, ok := item.(string); ok {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ", ")
	case map[string]any:
		return fmt.Sprintf("%d entries", len(t))
	}
	return ""
}

func graphRisks(servers []ServerCapabilities) []GraphRisk {
	var risks []GraphRisk
	seen := map[string]bool{}
	add := func(sev Severity, rule, server, message string) {
		key := rule + "\x00" + server + "\x00" + message
		if seen[key] {
			return
		}
		seen[key] = true
		risks = append(risks, GraphRisk{Severity: sev, Rule: rule, Server: server, Message: message})
	}
	for _, s := range servers {
		network := len(s.Endpoints) > 0
		if len(s.SensitivePaths) > 0 && network {
			add(SeverityError, "graph/credential-exfiltration", s.Name,
				fmt.Sprintf("%s can read sensitive paths (%s) and reach %s", s.Name, strings.Join(s.SensitivePaths, ", "), joinHosts(s.Endpoints)))
		}
		if len(s.BroadRoots) > 0 && network {
			add(SeverityWarning, "graph/broad-root-with-egress", s.Name,
				fmt.Sprintf("%s gets a broad filesystem root and network egress", s.Name))
		}
		if len(s.SecretKeys) > 0 && !s.Pinned && (s.Spec != "" || network) {
			add(SeverityWarning, "graph/unpinned-with-credentials", s.Name,
				fmt.Sprintf("%s is unpinned and receives credentials via %s", s.Name, strings.Join(s.SecretKeys, ", ")))
		}
		if network && autoApproveWildcard(s.AutoApprove) {
			add(SeverityError, "graph/auto-approved-egress", s.Name,
				fmt.Sprintf("%s auto-approves its tools and can reach the network", s.Name))
		}
		for _, ep := range s.Endpoints {
			if ep.Scheme == "http" && !isLoopbackHost(ep.Host) {
				add(SeverityWarning, "graph/plaintext-egress", s.Name,
					fmt.Sprintf("%s sends traffic to %s over plain http", s.Name, ep.Host))
			}
		}
		if s.Exec && network && len(s.SecretKeys) > 0 {
			add(SeverityWarning, "graph/exec-with-secrets", s.Name,
				fmt.Sprintf("%s can execute locally while holding credentials and network access", s.Name))
		}
	}
	sort.SliceStable(risks, func(i, j int) bool {
		if risks[i].Severity != risks[j].Severity {
			return severityRank(risks[i].Severity) > severityRank(risks[j].Severity)
		}
		return risks[i].Rule < risks[j].Rule
	})
	return risks
}

func sortGraphRisks(risks []GraphRisk) {
	sort.SliceStable(risks, func(i, j int) bool {
		if risks[i].Severity != risks[j].Severity {
			return severityRank(risks[i].Severity) > severityRank(risks[j].Severity)
		}
		if risks[i].Rule != risks[j].Rule {
			return risks[i].Rule < risks[j].Rule
		}
		return risks[i].Server < risks[j].Server
	})
}

func autoApproveWildcard(label string) bool {
	label = strings.TrimSpace(label)
	return label == "true" || label == "*" || strings.Contains(label, "*")
}

func joinHosts(eps []Endpoint) string {
	var hosts []string
	seen := map[string]bool{}
	for _, ep := range eps {
		if ep.Host == "" || seen[ep.Host] {
			continue
		}
		seen[ep.Host] = true
		hosts = append(hosts, ep.Host)
	}
	sort.Strings(hosts)
	if len(hosts) > 4 {
		hosts = append(hosts[:4], "…")
	}
	return strings.Join(hosts, ", ")
}

func severityRank(s Severity) int {
	switch s {
	case SeverityError:
		return 3
	case SeverityWarning:
		return 2
	case SeverityNote:
		return 1
	}
	return 0
}
