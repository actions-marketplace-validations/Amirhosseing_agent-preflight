package agentpreflight

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// AssertionViolation is one policy assertion failure.
type AssertionViolation struct {
	Rule    string `json:"rule"`
	Server  string `json:"server,omitempty"`
	Host    string `json:"host,omitempty"`
	File    string `json:"file,omitempty"`
	Message string `json:"message"`
}

// AssertionResult is the outcome of one policy assertion.
type AssertionResult struct {
	Assertion  string               `json:"assertion"`
	Passed     bool                 `json:"passed"`
	Violations []AssertionViolation `json:"violations,omitempty"`
}

// KnownAssertions lists supported -assert names.
func KnownAssertions() []string {
	return []string{
		"no-agent-reads-ssh",
		"only-approved-registries",
		"no-broad-roots",
		"no-plain-http",
		"no-unpinned",
		"no-auto-approve",
	}
}

// ParseAssertions splits a comma-separated -assert value and validates names.
func ParseAssertions(raw string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, _, _ := strings.Cut(part, "=")
		name = strings.TrimSpace(strings.ToLower(name))
		switch name {
		case "no-agent-reads-ssh", "only-approved-registries", "no-broad-roots", "no-plain-http", "no-unpinned", "no-auto-approve":
		default:
			return nil, fmt.Errorf("unknown assertion %q: use %s", name, strings.Join(KnownAssertions(), ", "))
		}
		if !seen[part] {
			seen[part] = true
			out = append(out, part)
		}
	}
	return out, nil
}

var defaultApprovedRegistries = map[string]bool{
	"registry.npmjs.org": true, "npmjs.org": true,
	"pypi.org": true, "files.pythonhosted.org": true,
	"docker.io": true, "registry-1.docker.io": true, "index.docker.io": true,
	"ghcr.io": true, "quay.io": true, "gcr.io": true, "public.ecr.aws": true,
	"registry.npmjs.org:443": true,
}

func registryHostForServer(server ServerCapabilities) string {
	if host := packageRegistryHost(server.Spec); host != "" {
		return host
	}
	if server.Transport == "remote" {
		return ""
	}
	return ""
}

func packageRegistryHost(spec string) string {
	spec = strings.TrimSpace(strings.ToLower(spec))
	if spec == "" {
		return ""
	}
	if strings.HasPrefix(spec, "git+") || strings.HasPrefix(spec, "github:") || strings.HasPrefix(spec, "gitlab:") {
		spec = strings.TrimPrefix(spec, "git+")
		if i := strings.Index(spec, "://"); i >= 0 {
			spec = spec[i+3:]
		}
		return strings.SplitN(spec, "/", 2)[0]
	}
	if strings.HasPrefix(spec, "http://") || strings.HasPrefix(spec, "https://") {
		if u, err := url.Parse(spec); err == nil {
			return strings.ToLower(u.Hostname())
		}
		return ""
	}
	if strings.HasPrefix(spec, "file:") {
		return "file"
	}
	// Docker images with an explicit registry host.
	if i := strings.Index(spec, "/"); i > 0 {
		first := spec[:i]
		if strings.Contains(first, ".") || strings.Contains(first, ":") || first == "localhost" {
			return first
		}
	}
	return ""
}

// EvaluateAssertions runs policy assertions against a capability graph.
func EvaluateAssertions(graph CapabilityGraph, assertions []string) []AssertionResult {
	results := make([]AssertionResult, 0, len(assertions))
	for _, raw := range assertions {
		name, arg, _ := strings.Cut(raw, "=")
		name = strings.TrimSpace(strings.ToLower(name))
		arg = strings.TrimSpace(arg)
		result := AssertionResult{Assertion: raw}
		add := func(v AssertionViolation) { result.Violations = append(result.Violations, v) }
		switch name {
		case "no-agent-reads-ssh":
			for _, s := range graph.Servers {
				for _, p := range s.Paths {
					if sensitiveHostPath(p.Path) != "" || hookSensitiveRE.MatchString(p.Path) {
						add(AssertionViolation{Rule: "assert/no-agent-reads-ssh", Server: s.Name, File: s.File,
							Message: fmt.Sprintf("server %q can access credential path %s", s.Name, p.Path)})
					}
				}
				for _, p := range s.SensitivePaths {
					_ = p
				}
			}
		case "only-approved-registries":
			approved := defaultApprovedRegistries
			explicit := arg != ""
			if explicit {
				approved = map[string]bool{}
				for _, part := range strings.Split(arg, ";") {
					for _, host := range strings.Split(part, ",") {
						host = strings.ToLower(strings.TrimSpace(host))
						if host != "" {
							approved[host] = true
						}
					}
				}
			}
			for _, s := range graph.Servers {
				host := registryHostForServer(s)
				if host == "" && explicit && s.Transport == "remote" {
					for _, ep := range s.Endpoints {
						if !approved[strings.ToLower(ep.Host)] {
							add(AssertionViolation{Rule: "assert/only-approved-registries", Server: s.Name, Host: ep.Host, File: s.File,
								Message: fmt.Sprintf("server %q reaches host %s outside the approved list", s.Name, ep.Host)})
						}
					}
				}
				if host != "" && !approved[host] {
					add(AssertionViolation{Rule: "assert/only-approved-registries", Server: s.Name, Host: host, File: s.File,
						Message: fmt.Sprintf("server %q uses source %s (%s), which is outside the approved registries", s.Name, s.Spec, host)})
				}
			}
		case "no-broad-roots":
			for _, s := range graph.Servers {
				for _, p := range s.BroadRoots {
					add(AssertionViolation{Rule: "assert/no-broad-roots", Server: s.Name, File: s.File,
						Message: fmt.Sprintf("server %q is granted broad filesystem root %s", s.Name, p)})
				}
			}
		case "no-plain-http":
			for _, s := range graph.Servers {
				for _, ep := range s.Endpoints {
					if ep.Scheme == "http" && !isLoopbackHost(ep.Host) {
						add(AssertionViolation{Rule: "assert/no-plain-http", Server: s.Name, Host: ep.Host, File: s.File,
							Message: fmt.Sprintf("server %q sends traffic to %s over plain http", s.Name, ep.Host)})
					}
				}
			}
		case "no-unpinned":
			for _, s := range graph.Servers {
				if s.Spec != "" && !s.Pinned {
					add(AssertionViolation{Rule: "assert/no-unpinned", Server: s.Name, File: s.File,
						Message: fmt.Sprintf("server %q launches %s without an exact pin", s.Name, s.Spec)})
				}
			}
		case "no-auto-approve":
			for _, s := range graph.Servers {
				if autoApproveWildcard(s.AutoApprove) {
					add(AssertionViolation{Rule: "assert/no-auto-approve", Server: s.Name, File: s.File,
						Message: fmt.Sprintf("server %q auto-approves its tools (%s)", s.Name, s.AutoApprove)})
				}
			}
		case "":
			continue
		}
		sort.SliceStable(result.Violations, func(i, j int) bool {
			a, b := result.Violations[i], result.Violations[j]
			return a.Rule+a.Server+a.Message < b.Rule+b.Server+b.Message
		})
		result.Passed = len(result.Violations) == 0
		results = append(results, result)
	}
	return results
}

// AllAssertionsPassed reports whether every assertion passed.
func AllAssertionsPassed(results []AssertionResult) bool {
	for _, r := range results {
		if !r.Passed {
			return false
		}
	}
	return true
}
