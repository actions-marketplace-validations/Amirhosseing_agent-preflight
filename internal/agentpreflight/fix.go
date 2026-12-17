package agentpreflight

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// Fix is one deterministic, conservative configuration improvement.
type Fix struct {
	File          string `json:"file"`
	Kind          string `json:"kind"`
	Rule          string `json:"rule"`
	Message       string `json:"message"`
	Line          int    `json:"line,omitempty"`
	PermissionOld string `json:"permission_old,omitempty"`
	PermissionNew string `json:"permission_new,omitempty"`
}

// FileFix is the original and proposed content for one config file plus the
// fixes that explain the change.
type FileFix struct {
	Path     string          `json:"path"`
	Original []byte          `json:"-"`
	Updated  []byte          `json:"-"`
	Mode     *FileModeChange `json:"mode,omitempty"`
	Fixes    []Fix           `json:"fixes"`
}

// FileModeChange describes a planned file permission tightening.
type FileModeChange struct {
	Old string `json:"old"`
	New string `json:"new"`
}

// FixPlan is the result of planning fixes for a repository.
type FixPlan struct {
	Target string    `json:"target"`
	Files  []FileFix `json:"files"`
}

// Fixes returns all individual fixes in the plan.
func (p FixPlan) Fixes() []Fix {
	var out []Fix
	for _, f := range p.Files {
		out = append(out, f.Fixes...)
	}
	return out
}

// Empty reports whether the plan has no changes.
func (p FixPlan) Empty() bool { return len(p.Fixes()) == 0 }

var (
	pinRangeRE         = regexp.MustCompile(`@(?:\^|~)(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)$`)
	wildcardPermRE     = regexp.MustCompile(`^\s*(?:"(?:\*|[A-Za-z_][A-Za-z0-9_-]*\(\*\)|mcp__\*)"|'(?:\*|[A-Za-z_][A-Za-z0-9_-]*\(\*\))')\s*,?\s*$`)
	trailingCommaRE    = regexp.MustCompile(`,(\s*[\]}])`)
	credentialAssignRE = regexp.MustCompile(`(?i)(?:api[_-]?key|secret|token|password|passwd|access_key)\s*[:=]\s*["']?[A-Za-z0-9_\-]{16,}`)
	urlUserInfoRE      = regexp.MustCompile(`://[^/\s"']+:[^/\s"']+@`)
	awsKeyRE           = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	ghTokenRE          = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`)
	openAIKeyRE        = regexp.MustCompile(`\bsk-[A-Za-z0-9]{20,}\b`)
	scopeKeyRE         = regexp.MustCompile(`"(allow|ask|enabledMcpjsonServers|permissions|hooks|mcpServers)"|\[(allow|ask)\]`)
)

// PlanFixes computes conservative, deterministic fixes for the discovered
// configs. It never writes to disk.
func PlanFixes(target string, cfgs []ParsedConfig) FixPlan {
	plan := FixPlan{Target: target}
	for _, cfg := range cfgs {
		original := append([]byte(nil), cfg.Raw...)
		updated := string(original)
		var fixes []Fix
		servers := Servers([]ParsedConfig{cfg})
		changed := false
		for _, server := range servers {
			// Unpinned range spec such as pkg@^1.2.3 -> pkg@1.2.3 when the
			// concrete version is already present.
			if server.Spec != "" && !server.Pinned && pinRangeRE.MatchString(server.Spec) {
				newSpec := pinRangeRE.ReplaceAllString(server.Spec, "@$1")
				if newSpec != server.Spec && strings.Contains(updated, server.Spec) {
					updated = strings.ReplaceAll(updated, server.Spec, newSpec)
					fixes = append(fixes, Fix{
						File: cfg.Path, Kind: "pin-version", Rule: "fix/pin-version",
						Message: fmt.Sprintf("pin %s to exact version %s", server.Name, newSpec),
						Line:    lineOf(updated, newSpec),
					})
					changed = true
				}
			}
			// Plain HTTP for non-loopback remote servers -> HTTPS.
			if strings.HasPrefix(server.URL, "http://") {
				rest := strings.TrimPrefix(server.URL, "http://")
				host := strings.SplitN(rest, "/", 2)[0]
				hostOnly := strings.SplitN(host, ":", 2)[0]
				if !isLoopbackHost(hostOnly) && strings.Contains(updated, server.URL) {
					newURL := "https://" + rest
					updated = strings.ReplaceAll(updated, server.URL, newURL)
					fixes = append(fixes, Fix{
						File: cfg.Path, Kind: "remote-https", Rule: "fix/remote-https",
						Message: fmt.Sprintf("use https for server %s (%s)", server.Name, newURL),
						Line:    lineOf(updated, newURL),
					})
					changed = true
				}
			}
		}
		// Narrow obvious wildcard permission rules in JSON/JSONC agent configs.
		if wildcardFixes, newText, removed := narrowWildcardPermissions(updated); removed > 0 {
			updated = newText
			for _, w := range wildcardFixes {
				w.File = cfg.Path
				w.Line = lineOf(updated, "]")
				fixes = append(fixes, w)
			}
			changed = true
		}
		// Tighten file permissions on credential-bearing configs.
		var modeChange *FileModeChange
		if runtime.GOOS != "windows" && configHasCredentialMaterial(cfg) {
			if info, err := os.Stat(cfg.Path); err == nil {
				old := info.Mode().Perm()
				if old&0o077 != 0 {
					modeChange = &FileModeChange{Old: fmt.Sprintf("%04o", old), New: "0600"}
					fixes = append(fixes, Fix{
						File: cfg.Path, Kind: "file-mode", Rule: "fix/file-mode",
						Message: fmt.Sprintf("tighten %s permissions from %04o to 0600 (credential-bearing config)", filepath.Base(cfg.Path), old),
					})
				}
			}
		}
		if !changed && modeChange == nil {
			continue
		}
		plan.Files = append(plan.Files, FileFix{
			Path: cfg.Path, Original: original, Updated: []byte(updated), Mode: modeChange, Fixes: fixes,
		})
	}
	sort.SliceStable(plan.Files, func(i, j int) bool { return plan.Files[i].Path < plan.Files[j].Path })
	return plan
}

func lineOf(text, needle string) int {
	if needle == "" {
		return 0
	}
	idx := strings.Index(text, needle)
	if idx < 0 {
		return 0
	}
	return strings.Count(text[:idx], "\n") + 1
}

func narrowWildcardPermissions(text string) ([]Fix, string, int) {
	if !scopeKeyRE.MatchString(text) {
		return nil, text, 0
	}
	lines := strings.Split(text, "\n")
	kept := make([]string, 0, len(lines))
	var fixes []Fix
	removed := 0
	lastKeyLine := -100
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, `":"`) || strings.HasPrefix(trimmed, `"`) && strings.HasSuffix(trimmed, `": {`) || scopeKeyRE.MatchString(line) {
			lastKeyLine = len(kept)
		}
		if wildcardPermRE.MatchString(line) && len(kept)-lastKeyLine <= 12 {
			removed++
			rule := strings.TrimSpace(line)
			rule = strings.Trim(rule, `,'"`)
			rule = strings.TrimSuffix(rule, ",")
			fixes = append(fixes, Fix{
				Kind: "narrow-permissions", Rule: "fix/narrow-permissions",
				Message: fmt.Sprintf("remove wildcard permission rule %s", strings.TrimSpace(rule)),
			})
			continue
		}
		kept = append(kept, line)
	}
	if removed == 0 {
		return nil, text, 0
	}
	out := strings.Join(kept, "\n")
	out = trailingCommaRE.ReplaceAllString(out, "$1")
	return fixes, out, removed
}

func configHasCredentialMaterial(cfg ParsedConfig) bool {
	raw := string(cfg.Raw)
	return awsKeyRE.MatchString(raw) || ghTokenRE.MatchString(raw) || openAIKeyRE.MatchString(raw) ||
		credentialAssignRE.MatchString(raw) || urlUserInfoRE.MatchString(raw)
}

// UnifiedDiff renders a unified diff for the plan.
func (p FixPlan) UnifiedDiff() string {
	var b strings.Builder
	for _, file := range p.Files {
		before := strings.Split(strings.ReplaceAll(string(file.Original), "\r\n", "\n"), "\n")
		after := strings.Split(strings.ReplaceAll(string(file.Updated), "\r\n", "\n"), "\n")
		if string(file.Original) == string(file.Updated) {
			for _, fix := range file.Fixes {
				if fix.Kind == "file-mode" {
					fmt.Fprintf(&b, "# %s: %s\n", file.Path, fix.Message)
				}
			}
			continue
		}
		b.WriteString(UnifiedDiffLines(file.Path, before, after))
	}
	return b.String()
}

// UnifiedDiffLines renders a unified diff between two line slices.
func UnifiedDiffLines(path string, before, after []string) string {
	if len(before) > 4000 || len(after) > 4000 {
		return fmt.Sprintf("--- a/%s\n+++ b/%s\n@@ -1,%d +1,%d @@\n# file too large for inline diff; %d -> %d lines\n",
			filepath.ToSlash(path), filepath.ToSlash(path), len(before), len(after), len(before), len(after))
	}
	type op struct {
		kind byte // ' ', '-', '+'
		text string
	}
	n, m := len(before), len(after)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if before[i] == after[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else if lcs[i+1][j] >= lcs[i][j+1] {
				lcs[i][j] = lcs[i+1][j]
			} else {
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	var ops []op
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && before[i] == after[j]:
			ops = append(ops, op{' ', before[i]})
			i++
			j++
		case j < m && (i >= n || lcs[i][j+1] > lcs[i+1][j]):
			ops = append(ops, op{'+', after[j]})
			j++
		default:
			ops = append(ops, op{'-', before[i]})
			i++
		}
	}
	var b strings.Builder
	slash := filepath.ToSlash(path)
	fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", slash, slash)
	const context = 3
	pos := 0
	for pos < len(ops) {
		// find next change
		start := pos
		for start < len(ops) && ops[start].kind == ' ' {
			start++
		}
		if start >= len(ops) {
			break
		}
		hunkStart := start - context
		if hunkStart < 0 {
			hunkStart = 0
		}
		end := start
		for end < len(ops) {
			if ops[end].kind != ' ' {
				end++
				continue
			}
			run := 0
			for end+run < len(ops) && ops[end+run].kind == ' ' {
				run++
			}
			if run > context*2 {
				break
			}
			end += run
		}
		hunkEnd := end + context
		if hunkEnd > len(ops) {
			hunkEnd = len(ops)
		}
		// compute old/new start lines
		oldLine, newLine := 1, 1
		for k := 0; k < hunkStart; k++ {
			if ops[k].kind != '+' {
				oldLine++
			}
			if ops[k].kind != '-' {
				newLine++
			}
		}
		oldCount, newCount := 0, 0
		for k := hunkStart; k < hunkEnd; k++ {
			if ops[k].kind != '+' {
				oldCount++
			}
			if ops[k].kind != '-' {
				newCount++
			}
		}
		fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", oldLine, oldCount, newLine, newCount)
		for k := hunkStart; k < hunkEnd; k++ {
			b.WriteByte(ops[k].kind)
			b.WriteString(ops[k].text)
			b.WriteByte('\n')
		}
		pos = hunkEnd
	}
	return b.String()
}

// ApplyFixPlan writes the planned text changes and permission changes. When
// writeMode is false nothing is written and the number of pending changes is
// returned.
func ApplyFixPlan(plan FixPlan, writeMode bool) (int, error) {
	applied := 0
	for _, file := range plan.Files {
		if !bytes.Equal(file.Original, file.Updated) {
			applied++
			if !writeMode {
				continue
			}
			info, err := os.Stat(file.Path)
			if err != nil {
				return applied, err
			}
			if err := os.WriteFile(file.Path, file.Updated, info.Mode().Perm()); err != nil {
				return applied, err
			}
		}
		if file.Mode != nil {
			applied++
			if !writeMode {
				continue
			}
			if err := os.Chmod(file.Path, 0o600); err != nil {
				return applied, err
			}
		}
	}
	return applied, nil
}

// SARIFForFixPlan renders the planned fixes as SARIF 2.1.0 results.
func SARIFForFixPlan(plan FixPlan) sarifLog {
	var findings []featureFinding
	var fixes [][]Fix
	for _, file := range plan.Files {
		lineCount := bytes.Count(file.Updated, []byte("\n")) + 1
		for _, fix := range file.Fixes {
			findings = append(findings, featureFinding{Rule: fix.Rule, Severity: SeverityNote, Message: fix.Message, File: fix.File, Line: fix.Line})
			var sf *sarifFix
			if !bytes.Equal(file.Original, file.Updated) {
				sf = &sarifFix{
					Description: sarifMessage{Text: fix.Message},
					ArtifactChanges: []sarifArtifactChange{{
						ArtifactLocation: sarifArtifactLocation{URI: sarifURI(file.Path)},
						Replacements: []sarifReplacement{{
							DeletedRegion:   sarifDeletedRegion{StartLine: 1, StartColumn: 1, EndLine: lineCount, EndColumn: 1},
							InsertedContent: &sarifInsertedText{Text: string(file.Updated)},
						}},
					}},
				}
			}
			var list []Fix
			if sf != nil {
				list = []Fix{fix}
			}
			fixes = append(fixes, list)
		}
	}
	log := featureSARIF(findings)
	for i := range log.Runs[0].Results {
		if i < len(fixes) && len(fixes[i]) > 0 {
			file := findFileFix(plan, fixes[i][0].File)
			if file != nil && !bytes.Equal(file.Original, file.Updated) {
				lineCount := bytes.Count(file.Updated, []byte("\n")) + 1
				log.Runs[0].Results[i].Fixes = []sarifFix{{
					Description: sarifMessage{Text: fixes[i][0].Message},
					ArtifactChanges: []sarifArtifactChange{{
						ArtifactLocation: sarifArtifactLocation{URI: sarifURI(file.Path)},
						Replacements: []sarifReplacement{{
							DeletedRegion:   sarifDeletedRegion{StartLine: 1, StartColumn: 1, EndLine: lineCount, EndColumn: 1},
							InsertedContent: &sarifInsertedText{Text: string(file.Updated)},
						}},
					}},
				}}
			}
		}
	}
	return log
}

func findFileFix(plan FixPlan, path string) *FileFix {
	for i := range plan.Files {
		if plan.Files[i].Path == path {
			return &plan.Files[i]
		}
	}
	return nil
}

// FixFingerprint is a stable identifier for a fix.
func FixFingerprint(fix Fix) string {
	sum := sha256.Sum256([]byte(fix.Kind + "|" + fix.File + "|" + fix.Message))
	return hex.EncodeToString(sum[:8])
}
