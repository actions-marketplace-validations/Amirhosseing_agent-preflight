package agentpreflight

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ArtifactFinding is one secret-like or PII value found in an AI tool artifact.
type ArtifactFinding struct {
	File        string `json:"file"`
	Line        int    `json:"line"`
	Offset      int64  `json:"offset,omitempty"`
	Kind        string `json:"kind"`
	Category    string `json:"category,omitempty"`
	Preview     string `json:"preview"`
	Occurrences int    `json:"occurrences,omitempty"`
}

// ArtifactReport summarizes a local artifact scan.
type ArtifactReport struct {
	Roots         []string          `json:"roots"`
	FilesScanned  int               `json:"files_scanned"`
	Findings      []ArtifactFinding `json:"findings"`
	FindingsCount int               `json:"findings_count"`
	Duplicates    int               `json:"duplicates,omitempty"`
	Kinds         map[string]int    `json:"kinds,omitempty"`
	Retention     map[string]int    `json:"retention,omitempty"`
	OldestDays    int               `json:"oldest_days,omitempty"`
	NewestDays    int               `json:"newest_days,omitempty"`
}

// ArtifactOptions configures an artifact scan. Include and Exclude are path
// globs matched against the full path, the basename and the path relative to
// each scan root.
type ArtifactOptions struct {
	MaxSize  int64
	MaxFiles int
	Include  []string
	Exclude  []string
	NoPII    bool
}

type secretPattern struct {
	name     string
	category string
	re       *regexp.Regexp
	validate func(string) bool
}

func luhnValid(value string) bool {
	digits := make([]int, 0, 19)
	for _, r := range value {
		if r >= '0' && r <= '9' {
			digits = append(digits, int(r-'0'))
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum, alt := 0, false
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

func validSSN(value string) bool {
	parts := strings.Split(value, "-")
	if len(parts) != 3 {
		return false
	}
	area, group, serial := parts[0], parts[1], parts[2]
	if area == "000" || area == "666" || strings.HasPrefix(area, "9") {
		return false
	}
	return group != "00" && serial != "0000"
}

var artifactPatterns = []secretPattern{
	{"aws-access-key", "secret", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), nil},
	{"github-token", "secret", regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`), nil},
	{"slack-token", "secret", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`), nil},
	{"openai-key", "secret", regexp.MustCompile(`\bsk-[A-Za-z0-9]{20,}\b`), nil},
	{"stripe-key", "secret", regexp.MustCompile(`\bsk_live_[A-Za-z0-9]{20,}\b`), nil},
	{"google-api-key", "secret", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`), nil},
	{"private-key", "secret", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`), nil},
	{"jwt", "secret", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`), nil},
	{"bearer-token", "secret", regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._-]{20,}`), nil},
	{"credential-assignment", "secret", regexp.MustCompile(`(?i)(?:api[_-]?key|secret|token|password|passwd|client_secret|access_key)\s*[:=]\s*["']?[A-Za-z0-9_\-]{16,}`), nil},
	{"pii-email", "pii", regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`), nil},
	{"pii-us-ssn", "pii", regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), validSSN},
	{"pii-credit-card", "pii", regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`), luhnValid},
}

// artifactSkipExts lists extensions that never hold scannable prompts or logs.
// They are skipped up front instead of being read and rejected as binary.
var artifactSkipExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".ico": true,
	".bmp": true, ".tiff": true, ".pdf": true, ".zip": true, ".gz": true, ".bz2": true,
	".xz": true, ".zst": true, ".7z": true, ".tar": true, ".woff": true, ".woff2": true,
	".ttf": true, ".otf": true, ".mp3": true, ".mp4": true, ".mov": true, ".wasm": true,
	".exe": true, ".dll": true, ".so": true, ".dylib": true, ".node": true, ".class": true,
	".jar": true, ".pyc": true, ".pack": true, ".idx": true,
}

var artifactBinaryExts = map[string]bool{
	".sqlite": true, ".sqlite3": true, ".db": true, ".db-wal": true, ".db-shm": true,
}

// DefaultArtifactRoots lists known AI tool data directories. Only existing
// directories are returned by ScanArtifacts.
func DefaultArtifactRoots() []string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	rels := []string{
		".claude", ".codex", ".cursor", ".gemini", ".continue",
		".codeium/windsurf", ".kiro", ".aws/amazonq",
		".config/opencode", ".local/share/opencode",
		".config/Code/User/globalStorage/saoudrizwan.claude-dev",
		".config/Code/User/globalStorage/rooveterinaryinc.roo-cline",
	}
	roots := make([]string, 0, len(rels)+4)
	for _, rel := range rels {
		roots = append(roots, filepath.Join(home, filepath.FromSlash(rel)))
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		roots = append(roots,
			filepath.Join(appData, "Code", "User", "globalStorage", "saoudrizwan.claude-dev"),
			filepath.Join(appData, "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline"),
			filepath.Join(appData, "Claude"),
			filepath.Join(appData, "Zed"),
		)
	}
	sort.Strings(roots)
	return roots
}

var artifactSkipDirs = map[string]bool{
	"Cache": true, "CachedData": true, "Code Cache": true, "GPUCache": true,
	"DawnCache": true, "blob_storage": true, "Service Worker": true,
	"node_modules": true, ".git": true, "Crashpad": true,
}

// ScanArtifacts scans AI tool data directories for secret-like values using
// the default secret + PII pattern set.
func ScanArtifacts(roots []string, maxSize int64, maxFiles int) (ArtifactReport, error) {
	return ScanArtifactsWithOptions(roots, ArtifactOptions{MaxSize: maxSize, MaxFiles: maxFiles})
}

// ScanArtifactsWithOptions scans local AI tool artifacts. Nothing is uploaded;
// previews are always masked and full values are never stored in the report.
func ScanArtifactsWithOptions(roots []string, opts ArtifactOptions) (ArtifactReport, error) {
	maxSize := opts.MaxSize
	if maxSize <= 0 {
		maxSize = 2 << 20
	}
	maxFiles := opts.MaxFiles
	if maxFiles <= 0 {
		maxFiles = 10000
	}
	patterns := make([]secretPattern, 0, len(artifactPatterns))
	for _, p := range artifactPatterns {
		if p.category == "pii" && opts.NoPII {
			continue
		}
		patterns = append(patterns, p)
	}
	report := ArtifactReport{Kinds: map[string]int{}, Retention: map[string]int{}}
	seenRoots := map[string]bool{}
	now := time.Now()
	minAge, maxAge := -1, -1
	recordAge := func(path string) {
		info, err := os.Stat(path)
		if err != nil {
			return
		}
		days := int(now.Sub(info.ModTime()).Hours() / 24)
		if days < 0 {
			days = 0
		}
		if minAge < 0 || days > maxAge {
			maxAge = days
		}
		if minAge < 0 || days < minAge {
			minAge = days
		}
		switch {
		case days <= 7:
			report.Retention["0-7d"]++
		case days <= 30:
			report.Retention["8-30d"]++
		case days <= 90:
			report.Retention["31-90d"]++
		default:
			report.Retention["90d+"]++
		}
	}
	for _, root := range roots {
		abs, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		if seenRoots[abs] {
			continue
		}
		info, err := os.Stat(abs)
		if err != nil || !info.IsDir() {
			continue
		}
		seenRoots[abs] = true
		report.Roots = append(report.Roots, abs)
		scanned := 0
		err = filepath.WalkDir(abs, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if path != abs && artifactSkipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if !artifactPathAllowed(abs, path, opts.Include, opts.Exclude) {
				return nil
			}
			if scanned >= maxFiles {
				return filepath.SkipAll
			}
			info, err := d.Info()
			if err != nil || info.Size() == 0 || info.Size() > maxSize {
				return nil
			}
			scanned++
			report.FilesScanned++
			recordAge(path)
			ext := strings.ToLower(filepath.Ext(path))
			if artifactSkipExts[ext] {
				return nil
			}
			var findings []ArtifactFinding
			if artifactBinaryExts[ext] {
				findings = scanArtifactBinary(path, patterns)
			} else {
				findings, err = scanArtifactFile(path, patterns)
				if err != nil {
					return nil
				}
			}
			report.Findings = append(report.Findings, findings...)
			return nil
		})
		if err != nil {
			return report, err
		}
	}
	sort.SliceStable(report.Findings, func(i, j int) bool {
		a, b := report.Findings[i], report.Findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Kind < b.Kind
	})
	// Deduplicate identical masked findings across files while keeping counts.
	type dedupKey struct{ kind, preview string }
	unique := make([]ArtifactFinding, 0, len(report.Findings))
	index := map[dedupKey]int{}
	total := 0
	for _, f := range report.Findings {
		total++
		report.Kinds[f.Kind]++
		key := dedupKey{f.Kind, f.Preview}
		if i, ok := index[key]; ok && f.Kind == "pii-email" {
			// Recurring PII such as the same email appears in many sessions.
			unique[i].Occurrences++
			report.Duplicates++
			continue
		}
		index[key] = len(unique)
		f.Occurrences = 1
		unique = append(unique, f)
	}
	report.Findings = unique
	report.FindingsCount = len(unique)
	if report.OldestDays, report.NewestDays = 0, 0; minAge >= 0 {
		report.OldestDays = maxAge
		report.NewestDays = minAge
	}
	return report, nil
}

func artifactPathAllowed(root, path string, include, exclude []string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		rel = path
	}
	targets := []string{filepath.ToSlash(path), filepath.Base(path), filepath.ToSlash(rel)}
	if len(include) > 0 {
		ok := false
		for _, pattern := range include {
			for _, target := range targets {
				if globMatch(pattern, target) {
					ok = true
				}
			}
		}
		if !ok {
			return false
		}
	}
	for _, pattern := range exclude {
		for _, target := range targets {
			if globMatch(pattern, target) {
				return false
			}
		}
	}
	return true
}

func scanArtifactFile(path string, patterns []secretPattern) ([]ArtifactFinding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	head := make([]byte, 8192)
	n, _ := io.ReadFull(f, head)
	if bytes.IndexByte(head[:n], 0) >= 0 {
		// Non-database binary content (images, caches) is skipped.
		return nil, nil
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	var findings []ArtifactFinding
	reader := bufio.NewReaderSize(f, 64*1024)
	line := 0
	for {
		row, err := reader.ReadString('\n')
		line++
		if row != "" {
			findings = append(findings, scanArtifactLine(path, line, row, patterns)...)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return findings, err
		}
	}
	return findings, nil
}

func scanArtifactBinary(path string, patterns []secretPattern) []ArtifactFinding {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	const chunkSize = 1 << 20
	const overlap = 256
	buf := make([]byte, chunkSize+overlap)
	var findings []ArtifactFinding
	seen := map[string]bool{}
	var offset int64
	carry := 0
	for {
		n, err := io.ReadFull(f, buf[carry:chunkSize+carry])
		if n == 0 {
			break
		}
		chunk := string(buf[:carry+n])
		for _, p := range patterns {
			for _, match := range p.re.FindAllString(chunk, 20) {
				if p.validate != nil && !p.validate(match) {
					continue
				}
				preview := maskArtifactValue(p.name, match)
				key := p.name + "|" + preview
				if seen[key] || len(findings) >= 200 {
					continue
				}
				seen[key] = true
				findings = append(findings, ArtifactFinding{
					File: path, Offset: offset, Kind: p.name, Category: p.category, Preview: preview, Occurrences: 1,
				})
			}
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if carry+n < overlap {
			break
		}
		// Keep overlap so patterns split across chunks are still found.
		copy(buf[:overlap], buf[carry+n-overlap:carry+n])
		offset += int64(carry + n - overlap)
		carry = overlap
	}
	return findings
}

func scanArtifactLine(path string, line int, row string, patterns []secretPattern) []ArtifactFinding {
	if len(row) > 1<<20 {
		row = row[:1<<20]
	}
	var out []ArtifactFinding
	for _, pattern := range patterns {
		for _, match := range pattern.re.FindAllString(row, 8) {
			if pattern.validate != nil && !pattern.validate(match) {
				continue
			}
			preview := maskArtifactValue(pattern.name, match)
			duplicate := false
			for _, existing := range out {
				if existing.Kind == pattern.name && existing.Preview == preview {
					duplicate = true
					break
				}
			}
			if duplicate {
				continue
			}
			out = append(out, ArtifactFinding{
				File: path, Line: line, Kind: pattern.name, Category: pattern.category, Preview: preview, Occurrences: 1,
			})
		}
	}
	return out
}

// maskArtifactValue keeps a short prefix/suffix for secret patterns and
// fully masks PII (only the domain of an email is kept, never the local part).
func maskArtifactValue(kind, value string) string {
	value = strings.TrimSpace(value)
	switch kind {
	case "pii-email":
		if at := strings.LastIndex(value, "@"); at >= 0 {
			return "***@" + value[at+1:]
		}
		return "***"
	case "pii-credit-card", "pii-us-ssn":
		return "***"
	case "bearer-token":
		if i := strings.IndexAny(value, " \t"); i >= 0 {
			return maskSecret(value[i+1:])
		}
	case "credential-assignment":
		if i := strings.LastIndexAny(value, "=: "); i >= 0 && i+1 < len(value) {
			prefix := value[:i+1]
			return strings.TrimRight(prefix, " ") + " " + maskSecret(strings.TrimSpace(value[i+1:]))
		}
	}
	return maskSecret(value)
}

func maskSecret(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "***"
	}
	if len(value) <= 8 {
		return "***"
	}
	return fmt.Sprintf("%s…%s", value[:4], value[len(value)-2:])
}
