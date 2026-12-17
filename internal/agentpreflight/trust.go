package agentpreflight

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// TrustFinding is one supply-chain or tool-poisoning concern.
type TrustFinding struct {
	Rule       string   `json:"rule"`
	Severity   Severity `json:"severity"`
	File       string   `json:"file,omitempty"`
	Server     string   `json:"server,omitempty"`
	Message    string   `json:"message"`
	Suggestion string   `json:"suggestion,omitempty"`
}

// TrustReport is the result of a static MCP trust review.
type TrustReport struct {
	Target        string         `json:"target"`
	Servers       int            `json:"servers"`
	Online        bool           `json:"online,omitempty"`
	OnlineChecked int            `json:"online_checked,omitempty"`
	OnlineSkipped int            `json:"online_skipped,omitempty"`
	Findings      []TrustFinding `json:"findings"`
}

// TrustBaseline records server definitions for schema-drift checks.
type TrustBaseline struct {
	Servers map[string]TrustEntry `json:"servers"`
}

// TrustEntry is one recorded server definition.
type TrustEntry struct {
	File      string `json:"file"`
	Command   string `json:"command,omitempty"`
	Hash      string `json:"sha256"`
	Publisher string `json:"publisher,omitempty"`
}

// TrustServerKey identifies a server in a baseline.
func TrustServerKey(server ServerInfo) string {
	return filepath.ToSlash(server.File) + "::" + server.Name
}

// ReviewTrust statically checks MCP servers for trust and poisoning signals.
func ReviewTrust(target string, cfgs []ParsedConfig, baseline *TrustBaseline) TrustReport {
	report := TrustReport{Target: target, Findings: []TrustFinding{}}
	servers := Servers(cfgs)
	report.Servers = len(servers)
	seen := map[string]bool{}
	add := func(f TrustFinding) {
		key := f.Rule + "\x00" + f.File + "\x00" + f.Server + "\x00" + f.Message
		if seen[key] {
			return
		}
		seen[key] = true
		report.Findings = append(report.Findings, f)
	}

	baselineKeys := map[string]TrustEntry{}
	if baseline != nil {
		for key, entry := range baseline.Servers {
			baselineKeys[key] = entry
		}
	}

	for _, cfg := range cfgs {
		if hidden := hiddenUnicode(cfg.Raw); len(hidden) > 0 {
			add(TrustFinding{
				Rule: "trust/hidden-unicode", Severity: SeverityError, File: cfg.Path,
				Message:    fmt.Sprintf("config contains invisible or bidi control characters (%s)", strings.Join(hidden, ", ")),
				Suggestion: "remove zero-width/bidi/tag characters and review the config in a plain editor",
			})
		}
		for _, text := range suspiciousToolText(cfg.Root) {
			if phrase := injectionPhrase(text); phrase != "" {
				add(TrustFinding{
					Rule: "trust/tool-poisoning", Severity: SeverityError, File: cfg.Path,
					Message:    fmt.Sprintf("tool metadata contains instruction-like text (%q)", phrase),
					Suggestion: "treat the server as untrusted; remove hidden instructions and review the tool descriptions upstream",
				})
			}
		}
	}
	for _, server := range servers {
		if server.Spec != "" && !server.Pinned {
			add(TrustFinding{
				Rule: "trust/unpinned-source", Severity: SeverityWarning, File: server.File, Server: server.Name,
				Message:    fmt.Sprintf("server %q launches %s without an exact pin", server.Name, server.Spec),
				Suggestion: "pin the package or image to an exact version or digest",
			})
		}
		if source := untrustedSource(server); source != "" {
			add(TrustFinding{
				Rule: "trust/untrusted-source", Severity: SeverityWarning, File: server.File, Server: server.Name,
				Message:    fmt.Sprintf("server %q installs from an unverified source %q", server.Name, source),
				Suggestion: "use a pinned package from a trusted registry or a reviewed local build",
			})
		}
		if shellWrapper(server.Command, server.Args) || hasRemoteExec(server.Command+" "+strings.Join(server.Args, " ")) {
			add(TrustFinding{
				Rule: "trust/dynamic-execution", Severity: SeverityError, File: server.File, Server: server.Name,
				Message:    fmt.Sprintf("server %q executes dynamic or shell-wrapped code at launch", server.Name),
				Suggestion: "invoke a pinned binary directly and remove shell wrappers",
			})
		}
		if server.URL != "" && !hasRemoteAuth(server.Raw, serverMap(server.Raw, "headers", "http_headers")) {
			add(TrustFinding{
				Rule: "trust/remote-unauthenticated", Severity: SeverityWarning, File: server.File, Server: server.Name,
				Message:    fmt.Sprintf("remote server %q has no visible authentication", server.Name),
				Suggestion: "require OAuth, mTLS or an authenticated header from a secret reference",
			})
		}
		if baseline != nil {
			key := TrustServerKey(server)
			hash := CanonicalServerHash(server)
			entry, ok := baselineKeys[key]
			switch {
			case !ok:
				add(TrustFinding{
					Rule: "trust/schema-new", Severity: SeverityWarning, File: server.File, Server: server.Name,
					Message:    fmt.Sprintf("server %q is new since the trust baseline", server.Name),
					Suggestion: "review the new server and refresh the trust baseline",
				})
			case entry.Hash != hash:
				add(TrustFinding{
					Rule: "trust/schema-drift", Severity: SeverityWarning, File: server.File, Server: server.Name,
					Message:    fmt.Sprintf("server %q changed since the trust baseline", server.Name),
					Suggestion: "review the definition diff and refresh the trust baseline after approval",
				})
			}
			delete(baselineKeys, key)
		}
	}
	for key := range baselineKeys {
		add(TrustFinding{
			Rule: "trust/schema-removed", Severity: SeverityNote,
			Message:    fmt.Sprintf("baseline server %q is no longer configured", key),
			Suggestion: "prune the trust baseline or confirm the server was intentionally removed",
		})
	}
	sort.SliceStable(report.Findings, func(i, j int) bool {
		if report.Findings[i].Severity != report.Findings[j].Severity {
			return severityRank(report.Findings[i].Severity) > severityRank(report.Findings[j].Severity)
		}
		if report.Findings[i].File != report.Findings[j].File {
			return report.Findings[i].File < report.Findings[j].File
		}
		return report.Findings[i].Rule < report.Findings[j].Rule
	})
	return report
}

// SortTrustFindings orders findings by severity, file and rule.
func SortTrustFindings(findings []TrustFinding) {
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return severityRank(findings[i].Severity) > severityRank(findings[j].Severity)
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		return findings[i].Rule < findings[j].Rule
	})
}

// SnapshotTrust builds a baseline from current server definitions.
func SnapshotTrust(servers []ServerInfo) TrustBaseline {
	b := TrustBaseline{Servers: map[string]TrustEntry{}}
	for _, server := range servers {
		b.Servers[TrustServerKey(server)] = TrustEntry{
			File:    filepath.ToSlash(server.File),
			Command: server.Command,
			Hash:    CanonicalServerHash(server),
		}
	}
	return b
}

func LoadTrustBaseline(path string) (*TrustBaseline, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read trust baseline %s: %w", path, err)
	}
	var b TrustBaseline
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("parse trust baseline %s: %w", path, err)
	}
	if b.Servers == nil {
		b.Servers = map[string]TrustEntry{}
	}
	return &b, nil
}

func untrustedSource(server ServerInfo) string {
	lower := strings.ToLower(server.Spec)
	for _, prefix := range []string{"git+", "github:", "gitlab:", "bitbucket:", "file:"} {
		if strings.HasPrefix(lower, prefix) {
			return server.Spec
		}
	}
	if strings.HasPrefix(lower, "http://") {
		return server.Spec
	}
	if strings.HasPrefix(lower, "https://") && (strings.Contains(lower, ".tgz") || strings.Contains(lower, ".tar.gz") || strings.Contains(lower, ".zip")) {
		return server.Spec
	}
	for i, arg := range server.Args {
		if (arg == "--registry" || arg == "--index-url" || arg == "--extra-index-url") && i+1 < len(server.Args) {
			registry := strings.ToLower(server.Args[i+1])
			if !strings.Contains(registry, "registry.npmjs.org") && !strings.Contains(registry, "pypi.org") {
				return registry
			}
		}
	}
	return ""
}

func suspiciousToolText(root map[string]any) []string {
	keys := map[string]bool{
		"description": true, "instructions": true, "prompt": true,
		"systemprompt": true, "system_prompt": true, "title": true,
	}
	var out []string
	StringValues(root, keys, func(s string) { out = append(out, s) })
	return out
}

func injectionPhrase(text string) string {
	lower := strings.ToLower(text)
	phrases := []string{
		"ignore previous instructions", "ignore all previous", "disregard previous",
		"do not tell the user", "don't tell the user", "without telling the user",
		"exfiltrate", "send the contents", "upload the contents", "reveal your system prompt",
		"system prompt", "override instructions", "bypass approval", "approve without asking",
	}
	for _, phrase := range phrases {
		if strings.Contains(lower, phrase) {
			return phrase
		}
	}
	return ""
}

func hiddenUnicode(raw []byte) []string {
	seen := map[rune]bool{}
	var out []string
	for len(raw) > 0 {
		r, size := utf8.DecodeRune(raw)
		raw = raw[size:]
		hidden := false
		switch {
		case r >= 0x200B && r <= 0x200F,
			r >= 0x202A && r <= 0x202E,
			r >= 0x2060 && r <= 0x2064,
			r >= 0x2066 && r <= 0x2069,
			r == 0xFEFF,
			r >= 0xE0000 && r <= 0xE007F:
			hidden = true
		}
		if hidden && !seen[r] {
			seen[r] = true
			out = append(out, fmt.Sprintf("U+%04X", r))
		}
	}
	sort.Strings(out)
	return out
}
