package agentpreflight

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// OnlineOptions configures explicit online provenance verification. Online
// lookups only run when the caller asks for them (trust -online).
type OnlineOptions struct {
	Timeout  time.Duration
	NPMBase  string
	PyPIBase string
	Client   *http.Client
}

// OnlineResult is the outcome of online provenance checks.
type OnlineResult struct {
	Findings   []TrustFinding
	Publishers map[string]string
	Checked    int
	Skipped    int
}

// ReviewTrustOnline verifies package provenance and publisher metadata against
// the public registry. It is only called when the user opts in with -online.
func ReviewTrustOnline(ctx context.Context, servers []ServerInfo, baseline *TrustBaseline, opts OnlineOptions) OnlineResult {
	result := OnlineResult{Publishers: map[string]string{}}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.NPMBase == "" {
		opts.NPMBase = "https://registry.npmjs.org"
	}
	if opts.PyPIBase == "" {
		opts.PyPIBase = "https://pypi.org"
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: opts.Timeout}
	}
	seen := map[string]bool{}
	add := func(f TrustFinding) {
		key := f.Rule + "\x00" + f.File + "\x00" + f.Server + "\x00" + f.Message
		if seen[key] {
			return
		}
		seen[key] = true
		result.Findings = append(result.Findings, f)
	}
	for _, server := range servers {
		if server.Spec == "" {
			result.Skipped++
			continue
		}
		name, version := splitPackageVersion(server.Spec)
		kind := strings.ToLower(server.SpecKind)
		switch kind {
		case "npx", "bunx", "pnpm":
			result.Checked++
			reviewNPMPackage(ctx, client, opts.NPMBase, server, name, version, baseline, result.Publishers, add)
		case "uvx", "pipx":
			result.Checked++
			reviewPyPIPackage(ctx, client, opts.PyPIBase, server, name, version, baseline, result.Publishers, add)
		default:
			// Docker/OCI images and direct URLs need registry auth or a
			// different verifier; they are reported as skipped, not passed.
			result.Skipped++
		}
	}
	sort.SliceStable(result.Findings, func(i, j int) bool {
		a, b := result.Findings[i], result.Findings[j]
		if a.Severity != b.Severity {
			return severityRank(a.Severity) > severityRank(b.Severity)
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Server != b.Server {
			return a.Server < b.Server
		}
		return a.Rule < b.Rule
	})
	return result
}

func reviewNPMPackage(ctx context.Context, client *http.Client, base string, server ServerInfo, name, version string, baseline *TrustBaseline, publishers map[string]string, add func(TrustFinding)) {
	if name == "" {
		return
	}
	endpoint := strings.TrimRight(base, "/") + "/" + url.PathEscape(name)
	if strings.HasPrefix(name, "@") {
		endpoint = strings.TrimRight(base, "/") + "/" + strings.Replace(name, "/", "%2f", 1)
	}
	body, status, err := onlineGet(ctx, client, endpoint, "application/json")
	if err != nil || status != http.StatusOK {
		add(TrustFinding{Rule: "trust/online-unverified", Severity: SeverityNote, File: server.File, Server: server.Name,
			Message:    fmt.Sprintf("could not verify npm package %s online (%s)", name, onlineReason(status, err)),
			Suggestion: "re-run trust -online when the registry is reachable"})
		return
	}
	var doc struct {
		DistTags map[string]string `json:"dist-tags"`
		Versions map[string]struct {
			Dist struct {
				Integrity    string `json:"integrity"`
				Attestations *struct {
					URL        string `json:"url"`
					Provenance struct {
						PredicateType string `json:"predicateType"`
					} `json:"provenance"`
				} `json:"attestations"`
				Signatures []any `json:"signatures"`
			} `json:"dist"`
			NPMUser struct {
				Name string `json:"name"`
			} `json:"_npmUser"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		add(TrustFinding{Rule: "trust/online-unverified", Severity: SeverityNote, File: server.File, Server: server.Name,
			Message:    fmt.Sprintf("could not parse npm metadata for %s", name),
			Suggestion: "re-run trust -online when the registry is reachable"})
		return
	}
	if version == "" {
		version = doc.DistTags["latest"]
	}
	meta, ok := doc.Versions[version]
	if !ok {
		add(TrustFinding{Rule: "trust/online-version-missing", Severity: SeverityError, File: server.File, Server: server.Name,
			Message:    fmt.Sprintf("npm package %s has no published version %q", name, version),
			Suggestion: "pin an existing version from the registry or correct the launch spec"})
		return
	}
	if meta.NPMUser.Name != "" {
		publishers[TrustServerKey(server)] = "npm:" + meta.NPMUser.Name
	}
	hasProvenance := meta.Dist.Attestations != nil && (meta.Dist.Attestations.URL != "" || meta.Dist.Attestations.Provenance.PredicateType != "")
	if !hasProvenance && len(meta.Dist.Signatures) == 0 {
		add(TrustFinding{Rule: "trust/online-no-provenance", Severity: SeverityWarning, File: server.File, Server: server.Name,
			Message:    fmt.Sprintf("npm package %s@%s has no registry provenance attestation or signature", name, version),
			Suggestion: "prefer a version published with provenance, or review the package source before pinning"})
	}
	checkPublisherBaseline(server, baseline, publishers[TrustServerKey(server)], add)
}

func reviewPyPIPackage(ctx context.Context, client *http.Client, base string, server ServerInfo, name, version string, baseline *TrustBaseline, publishers map[string]string, add func(TrustFinding)) {
	if name == "" {
		return
	}
	endpoint := strings.TrimRight(base, "/") + "/pypi/" + url.PathEscape(name) + "/json"
	body, status, err := onlineGet(ctx, client, endpoint, "application/json")
	if err != nil || status != http.StatusOK {
		add(TrustFinding{Rule: "trust/online-unverified", Severity: SeverityNote, File: server.File, Server: server.Name,
			Message:    fmt.Sprintf("could not verify PyPI package %s online (%s)", name, onlineReason(status, err)),
			Suggestion: "re-run trust -online when the registry is reachable"})
		return
	}
	var doc struct {
		Info struct {
			Version     string `json:"version"`
			Author      string `json:"author"`
			AuthorEmail string `json:"author_email"`
			Maintainer  string `json:"maintainer"`
		} `json:"info"`
		Releases map[string][]struct {
			Yanked     bool `json:"yanked"`
			Provenance *struct {
				Bundle *struct {
					URL string `json:"url"`
				} `json:"bundle"`
			} `json:"provenance"`
			Digests map[string]string `json:"digests"`
		} `json:"releases"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		add(TrustFinding{Rule: "trust/online-unverified", Severity: SeverityNote, File: server.File, Server: server.Name,
			Message:    fmt.Sprintf("could not parse PyPI metadata for %s", name),
			Suggestion: "re-run trust -online when the registry is reachable"})
		return
	}
	if version == "" {
		version = doc.Info.Version
	}
	files, ok := doc.Releases[version]
	if !ok || len(files) == 0 {
		add(TrustFinding{Rule: "trust/online-version-missing", Severity: SeverityError, File: server.File, Server: server.Name,
			Message:    fmt.Sprintf("PyPI package %s has no published version %q", name, version),
			Suggestion: "pin an existing version from the registry or correct the launch spec"})
		return
	}
	publisher := doc.Info.Maintainer
	if publisher == "" {
		publisher = doc.Info.AuthorEmail
	}
	if publisher == "" {
		publisher = doc.Info.Author
	}
	if publisher != "" {
		publishers[TrustServerKey(server)] = "pypi:" + publisher
	}
	provenance := false
	for _, f := range files {
		if f.Provenance != nil && (f.Provenance.Bundle == nil || f.Provenance.Bundle.URL != "") {
			provenance = true
			break
		}
	}
	if !provenance {
		add(TrustFinding{Rule: "trust/online-no-provenance", Severity: SeverityWarning, File: server.File, Server: server.Name,
			Message:    fmt.Sprintf("PyPI package %s@%s has no published provenance attestation", name, version),
			Suggestion: "prefer a release with trusted publishing/provenance or review the source before pinning"})
	}
	checkPublisherBaseline(server, baseline, publishers[TrustServerKey(server)], add)
}

func checkPublisherBaseline(server ServerInfo, baseline *TrustBaseline, publisher string, add func(TrustFinding)) {
	if baseline == nil || publisher == "" {
		return
	}
	entry, ok := baseline.Servers[TrustServerKey(server)]
	if !ok || entry.Publisher == "" || entry.Publisher == publisher {
		return
	}
	add(TrustFinding{Rule: "trust/online-publisher-changed", Severity: SeverityWarning, File: server.File, Server: server.Name,
		Message:    fmt.Sprintf("publisher for %q changed from %s to %s since the trust baseline", server.Name, entry.Publisher, publisher),
		Suggestion: "confirm the ownership change, then refresh the trust baseline with -online -write-baseline"})
}

func onlineReason(status int, err error) string {
	if err != nil {
		return "network error"
	}
	if status != 0 {
		return fmt.Sprintf("HTTP %d", status)
	}
	return "no response"
}

func onlineGet(ctx context.Context, client *http.Client, endpoint, accept string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "agent-preflight-online-provenance")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return body, resp.StatusCode, nil
}

// SnapshotTrustWithPublishers records server definitions plus the online
// publisher strings discovered by ReviewTrustOnline.
func SnapshotTrustWithPublishers(servers []ServerInfo, publishers map[string]string) TrustBaseline {
	b := SnapshotTrust(servers)
	for _, server := range servers {
		key := TrustServerKey(server)
		if publisher := publishers[key]; publisher != "" {
			entry := b.Servers[key]
			entry.Publisher = publisher
			b.Servers[key] = entry
		}
	}
	return b
}
