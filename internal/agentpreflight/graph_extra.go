package agentpreflight

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

var envRefRE = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

// resolveEnvRefs expands environment references in env values for capability
// inference. It returns the expanded values keyed by env key, the sorted list
// of environment variable names that were resolved, and a map from each
// expanded value to the variable references that produced it. Reports record
// only the variable references, never the expanded values.
func resolveEnvRefs(env map[string]string) (map[string]string, []string, map[string]string) {
	if len(env) == 0 {
		return nil, nil, nil
	}
	expanded := map[string]string{}
	placeholders := map[string]string{}
	nameSet := map[string]bool{}
	for key, value := range env {
		if !strings.ContainsAny(value, "$%") {
			continue
		}
		out := value
		changed := false
		var used []string
		for _, match := range envRefRE.FindAllStringSubmatch(value, -1) {
			name := match[1]
			if name == "" {
				name = match[3]
			}
			if name == "" {
				continue
			}
			nameSet[name] = true
			if resolved, ok := os.LookupEnv(name); ok && resolved != "" {
				out = strings.ReplaceAll(out, match[0], resolved)
				changed = true
				if !containsString(used, "${"+name+"}") {
					used = append(used, "${"+name+"}")
				}
			} else if match[2] != "" {
				out = strings.ReplaceAll(out, match[0], match[2])
				changed = true
			}
		}
		// Windows %VAR% references.
		pctRE := regexp.MustCompile(`%([A-Za-z_][A-Za-z0-9_]*)%`)
		for _, match := range pctRE.FindAllStringSubmatch(out, -1) {
			if resolved, ok := os.LookupEnv(match[1]); ok && resolved != "" {
				nameSet[match[1]] = true
				out = strings.ReplaceAll(out, match[0], resolved)
				changed = true
				if !containsString(used, "${"+match[1]+"}") {
					used = append(used, "${"+match[1]+"}")
				}
			}
		}
		if changed && out != value {
			expanded[key] = out
			if len(used) > 0 {
				placeholders[out] = strings.Join(used, "")
			}
		}
	}
	if len(expanded) == 0 {
		return nil, nil, nil
	}
	names := make([]string, 0, len(nameSet))
	for name := range nameSet {
		names = append(names, name)
	}
	sort.Strings(names)
	return expanded, names, placeholders
}

func containsString(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// envPlaceholder returns the variable-reference form of a resolved value so
// reports do not echo machine-specific paths.
func envPlaceholder(value string, placeholders map[string]string) string {
	if placeholder, ok := placeholders[value]; ok {
		return placeholder
	}
	return value
}

// capabilityHooks extracts agent hook commands from discovered configs.
func capabilityHooks(cfgs []ParsedConfig) []HookCapability {
	var out []HookCapability
	seen := map[string]bool{}
	add := func(file, event, matcher, command string) {
		command = strings.TrimSpace(command)
		if command == "" {
			return
		}
		key := file + "|" + event + "|" + matcher + "|" + command
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, HookCapability{File: file, Event: event, Matcher: matcher, Command: command})
	}
	var walkEntries func(file, event, matcher string, v any)
	walkEntries = func(file, event, matcher string, v any) {
		switch t := v.(type) {
		case []any:
			for _, item := range t {
				walkEntries(file, event, matcher, item)
			}
		case map[string]any:
			if m := serverString(t, "matcher"); m != "" {
				matcher = m
			}
			if cmd := serverString(t, "command", "cmd"); cmd != "" {
				add(file, event, matcher, cmd)
			}
			for _, key := range []string{"hooks", "actions", "commands"} {
				if child, ok := t[key]; ok {
					walkEntries(file, event, matcher, child)
				}
			}
		}
	}
	for _, cfg := range cfgs {
		hooks, ok := cfg.Root["hooks"].(map[string]any)
		if !ok {
			if list, ok := cfg.Root["hooks"].([]any); ok {
				walkEntries(cfg.Path, "hook", "", list)
			}
			continue
		}
		events := make([]string, 0, len(hooks))
		for event := range hooks {
			events = append(events, event)
		}
		sort.Strings(events)
		for _, event := range events {
			walkEntries(cfg.Path, event, "", hooks[event])
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Event != out[j].Event {
			return out[i].Event < out[j].Event
		}
		return out[i].Command < out[j].Command
	})
	return out
}

var (
	hookNetworkRE   = regexp.MustCompile(`(?i)(?:^|[\s;&|(])(?:curl|wget|nc|ncat|netcat|ssh|scp|rsync|http|https?)://|(?i)(?:^|[\s;&|(])(?:curl|wget|nc|ncat|netcat|ssh|scp|rsync)\b`)
	hookSensitiveRE = regexp.MustCompile(`(?i)(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)?[/\\]?\.(?:ssh|aws|gnupg|kube|docker|azure|config/gcloud)\b|\bid_(?:rsa|ed25519|ecdsa)\b|\.env\b`)
	hookShellRE     = regexp.MustCompile(`[;&|` + "`" + `$()]|\b(?:sh|bash|zsh|pwsh|powershell|cmd|python|python3|node|ruby|perl)\b|-c\b`)
)

func hookRisks(hooks []HookCapability) []GraphRisk {
	var out []GraphRisk
	seen := map[string]bool{}
	add := func(sev Severity, rule string, h HookCapability, message string) {
		key := rule + "|" + h.File + "|" + h.Event + "|" + h.Command
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, GraphRisk{Severity: sev, Rule: rule, Server: h.Event, Message: message})
	}
	for _, h := range hooks {
		display := h.Command
		if len(display) > 140 {
			display = display[:137] + "…"
		}
		if hookNetworkRE.MatchString(h.Command) {
			add(SeverityError, "graph/hook-network", h,
				fmt.Sprintf("hook %q in %s runs a network-capable command: %s", h.Event, h.File, display))
		}
		if hookSensitiveRE.MatchString(h.Command) {
			add(SeverityError, "graph/hook-sensitive-path", h,
				fmt.Sprintf("hook %q in %s references credential paths: %s", h.Event, h.File, display))
		}
		if hookShellRE.MatchString(h.Command) {
			add(SeverityWarning, "graph/hook-shell-command", h,
				fmt.Sprintf("hook %q in %s runs a shell or interpreter command: %s", h.Event, h.File, display))
		}
	}
	return out
}
