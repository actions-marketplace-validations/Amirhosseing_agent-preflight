package agentpreflight

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
)

// Analyze discovers and parses every config file without running checks.
func Analyze(path string, opts Options) ([]ParsedConfig, []string, error) {
	files, err := DiscoverOptions(path, opts)
	if err != nil {
		return nil, nil, err
	}
	cfgs := make([]ParsedConfig, 0, len(files))
	for _, file := range files {
		cfg, err := Load(file)
		if err != nil {
			return nil, nil, err
		}
		cfgs = append(cfgs, cfg)
	}
	return cfgs, files, nil
}

// ToolDefinition is a tool declared in an MCP server manifest or config.
type ToolDefinition struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// ServerInfo is a normalized view of one MCP server definition.
type ServerInfo struct {
	Name        string           `json:"name"`
	File        string           `json:"file"`
	Transport   string           `json:"transport"`
	Command     string           `json:"command,omitempty"`
	Spec        string           `json:"spec,omitempty"`
	SpecKind    string           `json:"spec_kind,omitempty"`
	URL         string           `json:"url,omitempty"`
	Pinned      bool             `json:"pinned"`
	Args        []string         `json:"args,omitempty"`
	EnvKeys     []string         `json:"env_keys,omitempty"`
	HeaderKeys  []string         `json:"header_keys,omitempty"`
	AutoApprove any              `json:"auto_approve,omitempty"`
	Tools       []ToolDefinition `json:"tools,omitempty"`
	Raw         map[string]any
	Config      ParsedConfig
}

// extractTools reads tool definitions from common manifest shapes: a list of
// objects with name/description, a map of name to description/object, or plain
// tool name strings.
func extractTools(v any) []ToolDefinition {
	var out []ToolDefinition
	seen := map[string]bool{}
	add := func(t ToolDefinition) {
		t.Name = strings.TrimSpace(t.Name)
		t.Description = strings.TrimSpace(t.Description)
		if t.Name == "" || seen[t.Name] {
			return
		}
		seen[t.Name] = true
		out = append(out, t)
	}
	switch t := v.(type) {
	case []any:
		for _, item := range t {
			switch it := item.(type) {
			case string:
				add(ToolDefinition{Name: it})
			case map[string]any:
				name := serverString(it, "name", "title", "id")
				desc := serverString(it, "description", "summary")
				if name == "" {
					name = desc
					desc = ""
				}
				add(ToolDefinition{Name: name, Description: desc})
			}
		}
	case map[string]any:
		names := make([]string, 0, len(t))
		for name := range t {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			switch it := t[name].(type) {
			case string:
				add(ToolDefinition{Name: name, Description: it})
			case map[string]any:
				add(ToolDefinition{Name: name, Description: serverString(it, "description", "summary")})
			default:
				add(ToolDefinition{Name: name})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// unwrapLaunch removes common wrapper layers (env KEY=value, sh -c "...",
// cmd /c "...", bash -lc "...") so the effective launch command is analyzed.
func unwrapLaunch(command string, args []string) (string, []string) {
	command = strings.TrimSpace(command)
	for depth := 0; depth < 6 && command != ""; depth++ {
		base := strings.ToLower(filepath.Base(strings.ReplaceAll(command, "\\", "/")))
		switch {
		case base == "env":
			i := 0
			for i < len(args) {
				a := args[i]
				if a == "--" {
					i++
					break
				}
				if strings.HasPrefix(a, "-") && a != "-" {
					if a == "-u" || a == "-C" || a == "-S" {
						i += 2
						continue
					}
					i++
					continue
				}
				if strings.Contains(a, "=") && !strings.HasPrefix(a, "=") {
					i++
					continue
				}
				break
			}
			if i >= len(args) {
				return command, args
			}
			command, args = args[i], append([]string(nil), args[i+1:]...)
			continue
		case base == "sh" || base == "bash" || base == "zsh" || base == "dash" || base == "ksh":
			script := ""
			for i, a := range args {
				if strings.HasPrefix(a, "-") && strings.Contains(a, "c") && i+1 < len(args) {
					script = args[i+1]
					break
				}
				if a == "-c" && i+1 < len(args) {
					script = args[i+1]
					break
				}
			}
			if script == "" {
				return command, args
			}
			parts := splitShellWords(script)
			if len(parts) == 0 {
				return command, args
			}
			command, args = parts[0], parts[1:]
			continue
		case base == "cmd" || base == "cmd.exe":
			for i, a := range args {
				if strings.EqualFold(a, "/c") || strings.EqualFold(a, "/k") {
					if i+1 >= len(args) {
						return command, args
					}
					parts := splitShellWords(strings.Join(args[i+1:], " "))
					if len(parts) == 0 {
						return command, args
					}
					command, args = parts[0], parts[1:]
					goto next
				}
			}
			return command, args
		default:
			return command, args
		}
	next:
	}
	return command, args
}

func splitShellWords(raw string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	escaped := false
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, r := range raw {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			continue
		}
		switch r {
		case '\'', '"':
			quote = r
		case ' ', '\t', '\n', '\r':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return out
}

// Servers flattens the MCP servers found in parsed configs.
func Servers(cfgs []ParsedConfig) []ServerInfo {
	var out []ServerInfo
	for _, cfg := range cfgs {
		for _, server := range cfg.Servers {
			raw := server.Raw
			if raw == nil {
				continue
			}
			command, args := unwrapLaunch(serverString(raw, "command"), serverStrings(raw, "args"))
			info := ServerInfo{
				Name:    server.Name,
				File:    server.File,
				Command: command,
				URL:     serverString(raw, "url", "serverUrl", "endpoint", "httpUrl"),
				Args:    args,
				Tools:   extractTools(raw["tools"]),
				AutoApprove: func() any {
					if v, ok := raw["autoApprove"]; ok {
						return v
					}
					return raw["auto_approve"]
				}(),
				Raw:    raw,
				Config: cfg,
			}
			if info.URL != "" {
				info.Transport = "remote"
			} else {
				info.Transport = "stdio"
			}
			if kind, spec := launchSpec(info.Command, info.Args); kind != "" {
				info.SpecKind = kind
				info.Spec = spec
				info.Pinned = specPinned(kind, spec)
			}
			for key := range serverMap(raw, "env") {
				info.EnvKeys = append(info.EnvKeys, key)
			}
			for key := range serverMap(raw, "headers", "http_headers") {
				info.HeaderKeys = append(info.HeaderKeys, key)
			}
			sort.Strings(info.EnvKeys)
			sort.Strings(info.HeaderKeys)
			out = append(out, info)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Host extracts the hostname from a server URL.
func (s ServerInfo) Host() string {
	if s.URL == "" {
		return ""
	}
	u, err := url.Parse(s.URL)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// FileHash returns the SHA-256 of a config file.
func FileHash(cfg ParsedConfig) string {
	sum := sha256.Sum256(cfg.Raw)
	return hex.EncodeToString(sum[:])
}

// ClientName maps a config path to a friendly client label.
func ClientName(path string) string {
	slash := strings.ToLower(filepath.ToSlash(path))
	switch {
	case strings.Contains(slash, "/.claude") || strings.HasSuffix(slash, ".mcp.json"):
		return "Claude Code"
	case strings.Contains(slash, "claude_desktop_config.json"):
		return "Claude Desktop"
	case strings.Contains(slash, "/.cursor"):
		return "Cursor"
	case strings.Contains(slash, "/.codex"):
		return "Codex CLI"
	case strings.Contains(slash, "/.gemini"):
		return "Gemini CLI"
	case strings.Contains(slash, "/.codeium/windsurf"):
		return "Windsurf"
	case strings.Contains(slash, "saoudrizwan.claude-dev"):
		return "Cline"
	case strings.Contains(slash, "rooveterinaryinc.roo-cline"):
		return "Roo Code"
	case strings.Contains(slash, "/.continue"):
		return "Continue"
	case strings.Contains(slash, "/.kiro"):
		return "Kiro"
	case strings.Contains(slash, "/.aws/amazonq"):
		return "Amazon Q"
	case strings.Contains(slash, "opencode.json"):
		return "OpenCode"
	case strings.Contains(slash, "/.zed"):
		return "Zed"
	case strings.Contains(slash, "/code/user/settings.json"):
		return "VS Code"
	}
	return "MCP client"
}

// PackagePURL derives a package URL from a launch spec, when possible.
func PackagePURL(kind, spec string) string {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return ""
	}
	switch {
	case strings.HasPrefix(kind, "npx") || strings.HasPrefix(kind, "pnpm"):
		name, version := splitPackageVersion(spec)
		if name == "" {
			return ""
		}
		purl := "pkg:npm/" + strings.ReplaceAll(name, "@", "%40")
		if version != "" {
			purl += "@" + version
		}
		return purl
	case strings.HasPrefix(kind, "uvx") || strings.HasPrefix(kind, "pipx"):
		name, version := splitPackageVersion(spec)
		if name == "" {
			return ""
		}
		purl := "pkg:pypi/" + name
		if version != "" {
			purl += "@" + version
		}
		return purl
	case strings.HasPrefix(kind, "docker") || strings.HasPrefix(kind, "podman"):
		image := spec
		if i := strings.LastIndex(image, "@"); i > 0 {
			return "pkg:docker/" + image[:i] + "@" + image[i+1:]
		}
		return "pkg:docker/" + image
	}
	return ""
}

func splitPackageVersion(spec string) (string, string) {
	if i := strings.LastIndex(spec, "@"); i > 0 {
		return spec[:i], spec[i+1:]
	}
	return spec, ""
}

// StringValues walks a parsed document and calls fn for every string value
// under one of the given keys.
func StringValues(v any, keys map[string]bool, fn func(string)) {
	switch t := v.(type) {
	case map[string]any:
		for key, value := range t {
			if s, ok := value.(string); ok && keys[strings.ToLower(key)] {
				fn(s)
				continue
			}
			StringValues(value, keys, fn)
		}
	case []any:
		for _, item := range t {
			StringValues(item, keys, fn)
		}
	}
}

// Strings walks all string values in a document.
func Strings(v any, fn func(string)) {
	switch t := v.(type) {
	case map[string]any:
		for _, value := range t {
			Strings(value, fn)
		}
	case []any:
		for _, item := range t {
			Strings(item, fn)
		}
	case string:
		fn(t)
	}
}

// CanonicalServerHash hashes the normalized server definition for drift checks.
func CanonicalServerHash(server ServerInfo) string {
	payload := map[string]any{
		"file": filepath.ToSlash(server.File),
		"name": server.Name,
		"raw":  server.Raw,
	}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
