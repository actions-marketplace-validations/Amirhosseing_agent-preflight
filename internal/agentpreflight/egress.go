package agentpreflight

import (
	"fmt"
	"sort"
	"strings"
)

// EgressHost is one network destination reachable from an agent config.
type EgressHost struct {
	Host      string   `json:"host"`
	Ports     []int    `json:"ports"`
	Schemes   []string `json:"schemes"`
	Servers   []string `json:"servers"`
	Sensitive bool     `json:"sensitive"`
}

// EgressReport is the derived egress allowlist and data-exposure summary.
type EgressReport struct {
	Target string       `json:"target"`
	Hosts  []EgressHost `json:"hosts"`
	Risks  []string     `json:"risks,omitempty"`
}

// BuildEgress derives network destinations and sensitive egress paths.
func BuildEgress(graph CapabilityGraph) EgressReport {
	report := EgressReport{Target: graph.Target, Hosts: []EgressHost{}}
	byHost := map[string]*EgressHost{}
	for _, server := range graph.Servers {
		sensitive := len(server.SensitivePaths) > 0 || len(server.BroadRoots) > 0
		for _, ep := range server.Endpoints {
			host := byHost[ep.Host]
			if host == nil {
				host = &EgressHost{Host: ep.Host}
				byHost[ep.Host] = host
			}
			host.Ports = appendUniqueInt(host.Ports, ep.Port)
			host.Schemes = appendUniqueString(host.Schemes, ep.Scheme)
			host.Servers = appendUniqueString(host.Servers, server.Name)
			host.Sensitive = host.Sensitive || sensitive
		}
	}
	for _, host := range byHost {
		sort.Ints(host.Ports)
		sort.Strings(host.Schemes)
		sort.Strings(host.Servers)
		report.Hosts = append(report.Hosts, *host)
	}
	sort.SliceStable(report.Hosts, func(i, j int) bool { return report.Hosts[i].Host < report.Hosts[j].Host })
	for _, host := range report.Hosts {
		if host.Sensitive {
			report.Risks = append(report.Risks,
				fmt.Sprintf("%s is reachable from a server with sensitive filesystem access (%s)", host.Host, strings.Join(host.Servers, ", ")))
		}
	}
	return report
}

func appendUniqueInt(values []int, value int) []int {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func appendUniqueString(values []string, value string) []string {
	if value == "" {
		return values
	}
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

// CiliumPolicy renders a CiliumNetworkPolicy with DNS and FQDN egress rules.
func CiliumPolicy(report EgressReport, namespace string, selector map[string]string) string {
	if namespace == "" {
		namespace = "default"
	}
	var b strings.Builder
	b.WriteString("apiVersion: cilium.io/v2\n")
	b.WriteString("kind: CiliumNetworkPolicy\n")
	b.WriteString("metadata:\n")
	b.WriteString("  name: agent-preflight-egress\n")
	fmt.Fprintf(&b, "  namespace: %s\n", namespace)
	b.WriteString("spec:\n")
	b.WriteString("  endpointSelector:\n")
	if len(selector) == 0 {
		b.WriteString("    matchLabels: {}\n")
	} else {
		b.WriteString("    matchLabels:\n")
		keys := make([]string, 0, len(selector))
		for key := range selector {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			fmt.Fprintf(&b, "      %s: %s\n", key, yamlScalar(selector[key]))
		}
	}
	b.WriteString("  egress:\n")
	b.WriteString("    # DNS is required before toFQDNs rules can resolve.\n")
	b.WriteString("    - toEndpoints:\n")
	b.WriteString("        - matchLabels:\n")
	b.WriteString("            io.kubernetes.pod.namespace: kube-system\n")
	b.WriteString("            k8s-app: kube-dns\n")
	b.WriteString("      toPorts:\n")
	b.WriteString("        - ports:\n")
	b.WriteString("            - port: \"53\"\n")
	b.WriteString("              protocol: UDP\n")
	b.WriteString("            - port: \"53\"\n")
	b.WriteString("              protocol: TCP\n")
	for _, host := range report.Hosts {
		if host.Host == "" || host.Host == "localhost" || strings.HasPrefix(host.Host, "127.") || host.Host == "::1" {
			continue
		}
		b.WriteString("    - toFQDNs:\n")
		fmt.Fprintf(&b, "        - matchName: %s\n", yamlScalar(host.Host))
		b.WriteString("      toPorts:\n")
		b.WriteString("        - ports:\n")
		for _, port := range host.Ports {
			if port == 0 {
				continue
			}
			fmt.Fprintf(&b, "            - port: \"%d\"\n", port)
			b.WriteString("              protocol: TCP\n")
		}
	}
	return b.String()
}

// Allowlist returns host:port entries for a proxy or firewall allowlist.
func Allowlist(report EgressReport) string {
	var lines []string
	for _, host := range report.Hosts {
		if host.Host == "" {
			continue
		}
		if len(host.Ports) == 0 {
			lines = append(lines, host.Host)
			continue
		}
		for _, port := range host.Ports {
			lines = append(lines, fmt.Sprintf("%s:%d", strings.ToLower(host.Host), port))
		}
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n") + "\n"
}

func yamlScalar(value string) string {
	if value == "" {
		return `""`
	}
	if strings.ContainsAny(value, " :#{}[],&*?|-<>=!%@`\"'") {
		return fmt.Sprintf("%q", value)
	}
	return value
}
