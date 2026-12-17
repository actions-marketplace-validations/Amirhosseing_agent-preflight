package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/Amirhosseing/agent-preflight/internal/agentpreflight"
)

func runArtifacts(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("artifacts", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", "", "comma-separated artifact directories (default: known AI tool data dirs)")
	maxSizeMB := fs.Int("max-size-mb", 2, "skip files larger than this size in MB")
	maxFiles := fs.Int("max-files", 10000, "maximum files to scan")
	include := fs.String("include", "", "comma-separated path globs to include")
	exclude := fs.String("exclude", "", "comma-separated path globs to skip")
	noPII := fs.Bool("no-pii", false, "skip PII patterns (email, card, SSN) and report secrets only")
	format := fs.String("format", "text", "text, json or markdown")
	output := fs.String("output", "", "write the report to this file")
	failOn := fs.String("fail-on", "any", "any or none")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	roots := splitList(*path)
	if len(roots) == 0 {
		roots = agentpreflight.DefaultArtifactRoots()
	}
	if *maxSizeMB < 1 {
		fmt.Fprintln(stderr, "-max-size-mb must be at least 1")
		return 2
	}
	report, err := agentpreflight.ScanArtifactsWithOptions(roots, agentpreflight.ArtifactOptions{
		MaxSize:  int64(*maxSizeMB) << 20,
		MaxFiles: *maxFiles,
		Include:  splitList(*include),
		Exclude:  splitList(*exclude),
		NoPII:    *noPII,
	})
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	var data []byte
	switch *format {
	case "text":
		data = []byte(renderArtifactsText(report))
	case "json":
		data = renderJSON(report)
	case "markdown":
		data = []byte(renderArtifactsMarkdown(report))
	default:
		fmt.Fprintf(stderr, "invalid -format %q: use text, json or markdown\n", *format)
		return 2
	}
	if data == nil {
		return 2
	}
	if code := writeOutput(*output, stdout, data); code != 0 {
		fmt.Fprintln(stderr, "agent-preflight: write artifact report")
		return 2
	}
	if *failOn == "none" {
		return 0
	}
	if report.FindingsCount > 0 {
		return 1
	}
	return 0
}

func retentionSummary(report agentpreflight.ArtifactReport) string {
	if len(report.Retention) == 0 {
		return ""
	}
	order := []string{"0-7d", "8-30d", "31-90d", "90d+"}
	var parts []string
	for _, key := range order {
		if n := report.Retention[key]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s: %d", key, n))
		}
	}
	return strings.Join(parts, "  ")
}

func renderArtifactsText(report agentpreflight.ArtifactReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "roots: %d  files scanned: %d  findings: %d\n", len(report.Roots), report.FilesScanned, report.FindingsCount)
	if retention := retentionSummary(report); retention != "" {
		fmt.Fprintf(&b, "retention: %s\n", retention)
	}
	if report.Duplicates > 0 {
		fmt.Fprintf(&b, "collapsed %d repeated PII occurrence(s)\n", report.Duplicates)
	}
	for _, root := range report.Roots {
		fmt.Fprintf(&b, "  %s\n", root)
	}
	for _, finding := range report.Findings {
		location := fmt.Sprintf("%s:%d", finding.File, finding.Line)
		if finding.Line == 0 && finding.Offset > 0 {
			location = fmt.Sprintf("%s@%d", finding.File, finding.Offset)
		}
		extra := ""
		if finding.Occurrences > 1 {
			extra = fmt.Sprintf("  (%d occurrences)", finding.Occurrences)
		}
		fmt.Fprintf(&b, "\n%s  %s  (%s)%s\n", finding.Kind, location, finding.Preview, extra)
	}
	if report.FindingsCount == 0 {
		b.WriteString("\nNo secret-like or PII values found.\n")
	} else {
		b.WriteString("\nValues are masked. Nothing was uploaded and no full secret was printed.\n")
	}
	return b.String()
}

func renderArtifactsMarkdown(report agentpreflight.ArtifactReport) string {
	var b strings.Builder
	b.WriteString("## AI artifact secret and PII scan\n\n")
	fmt.Fprintf(&b, "**%d files scanned · %d findings**\n\n", report.FilesScanned, report.FindingsCount)
	if retention := retentionSummary(report); retention != "" {
		fmt.Fprintf(&b, "Retention: %s\n\n", retention)
	}
	if report.FindingsCount == 0 {
		b.WriteString("No secret-like or PII values found.\n")
		return b.String()
	}
	b.WriteString("| Kind | Category | File | Line | Preview |\n| --- | --- | --- | --- | --- |\n")
	for _, finding := range report.Findings {
		fmt.Fprintf(&b, "| %s | %s | %s | %d | `%s` |\n",
			finding.Kind, finding.Category, mdCell(finding.File), finding.Line, finding.Preview)
	}
	b.WriteString("\nPreviews are masked; full values are never printed or uploaded.\n")
	return b.String()
}
