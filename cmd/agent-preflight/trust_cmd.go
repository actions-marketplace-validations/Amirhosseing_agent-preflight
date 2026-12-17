package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Amirhosseing/agent-preflight/internal/agentpreflight"
)

func runTrust(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("trust", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", ".", "repository, directory or config file")
	home := fs.Bool("home", false, "also scan known user-level configs")
	exclude := fs.String("exclude", "", "comma-separated path globs to skip")
	changedOnly := fs.Bool("changed-only", false, "only scan files changed in git")
	since := fs.String("since", "", "git ref for -changed-only")
	baselinePath := fs.String("baseline", "", "trust baseline for schema drift")
	writeBaseline := fs.String("write-baseline", "", "write a trust baseline snapshot to this file")
	online := fs.Bool("online", false, "explicitly allow registry lookups for provenance and publisher checks")
	onlineTimeout := fs.Duration("online-timeout", 10*time.Second, "timeout per registry request with -online")
	format := fs.String("format", "text", "text, json, markdown or sarif")
	output := fs.String("output", "", "write the report to this file")
	failOn := fs.String("fail-on", "error", "error, warning, note or none")
	diffBaseline := fs.Bool("diff", false, "summarize drift relative to -baseline as a PR comment")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	threshold, err := agentpreflight.ParseSeverity(*failOn)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	cfgs, _, err := agentpreflight.Analyze(*path, featureOptions(*home, *exclude, *changedOnly, *since))
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	var baseline *agentpreflight.TrustBaseline
	if *baselinePath != "" {
		baseline, err = agentpreflight.LoadTrustBaseline(*baselinePath)
		if err != nil {
			fmt.Fprintln(stderr, "agent-preflight:", err)
			return 2
		}
	}
	servers := agentpreflight.Servers(cfgs)
	var onlineResult agentpreflight.OnlineResult
	if *online {
		if *onlineTimeout <= 0 {
			*onlineTimeout = 10 * time.Second
		}
		fmt.Fprintf(stderr, "agent-preflight: -online enabled; contacting public package registries for provenance metadata\n")
		onlineResult = agentpreflight.ReviewTrustOnline(context.Background(), servers, baseline, agentpreflight.OnlineOptions{Timeout: *onlineTimeout})
	}
	if *writeBaseline != "" {
		var snapshot agentpreflight.TrustBaseline
		if *online {
			snapshot = agentpreflight.SnapshotTrustWithPublishers(servers, onlineResult.Publishers)
		} else {
			snapshot = agentpreflight.SnapshotTrust(servers)
		}
		raw := renderJSON(snapshot)
		if raw == nil {
			return 2
		}
		if err := os.WriteFile(*writeBaseline, raw, 0o644); err != nil {
			fmt.Fprintln(stderr, "agent-preflight:", err)
			return 2
		}
		fmt.Fprintf(stderr, "trust baseline: %d server(s) written to %s\n", len(snapshot.Servers), *writeBaseline)
		if *baselinePath == "" && *format == "text" && *output == "" && !*online {
			return 0
		}
	}
	report := agentpreflight.ReviewTrust(*path, cfgs, baseline)
	if *online {
		report.Online = true
		report.OnlineChecked = onlineResult.Checked
		report.OnlineSkipped = onlineResult.Skipped
		report.Findings = append(report.Findings, onlineResult.Findings...)
		agentpreflight.SortTrustFindings(report.Findings)
	}
	var data []byte
	if *diffBaseline {
		diff := agentpreflight.DiffTrust(report)
		switch *format {
		case "json":
			data = renderJSON(diff)
		case "text":
			data = []byte(diff.Sentence() + "\n")
		default:
			data = []byte(renderTrustDiffMarkdown(diff))
		}
	} else {
		switch *format {
		case "text":
			data = []byte(renderTrustText(report))
		case "json":
			data = renderJSON(report)
		case "markdown":
			data = []byte(renderTrustMarkdown(report))
		case "sarif":
			data = renderJSON(agentpreflight.SARIFTrust(report))
		default:
			fmt.Fprintf(stderr, "invalid -format %q: use text, json, markdown or sarif\n", *format)
			return 2
		}
	}
	if data == nil {
		return 2
	}
	if code := writeOutput(*output, stdout, data); code != 0 {
		fmt.Fprintln(stderr, "agent-preflight: write trust report")
		return 2
	}
	if threshold != "" {
		for _, finding := range report.Findings {
			if rankSeverity(finding.Severity) >= rankSeverity(threshold) {
				return 1
			}
		}
	}
	return 0
}

func renderTrustText(report agentpreflight.TrustReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "target: %s\nservers: %d  findings: %d\n", report.Target, report.Servers, len(report.Findings))
	if report.Online {
		fmt.Fprintf(&b, "online provenance: %d checked, %d skipped\n", report.OnlineChecked, report.OnlineSkipped)
	}
	for _, f := range report.Findings {
		location := f.File
		if f.Server != "" {
			location += " (" + f.Server + ")"
		}
		fmt.Fprintf(&b, "\n[%s] %s\n  %s\n  at: %s\n", strings.ToUpper(string(f.Severity)), f.Rule, f.Message, location)
		if f.Suggestion != "" {
			fmt.Fprintf(&b, "  fix: %s\n", f.Suggestion)
		}
	}
	if len(report.Findings) == 0 {
		b.WriteString("\nNo trust findings.\n")
	}
	return b.String()
}

func renderTrustMarkdown(report agentpreflight.TrustReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## MCP trust review: `%s`\n\n", report.Target)
	fmt.Fprintf(&b, "**%d servers · %d findings**\n\n", report.Servers, len(report.Findings))
	if report.Online {
		fmt.Fprintf(&b, "_Online provenance: %d package(s) checked, %d skipped (registries contacted because `-online` was set)._\n\n",
			report.OnlineChecked, report.OnlineSkipped)
	}
	if len(report.Findings) == 0 {
		b.WriteString("No trust findings.\n")
		return b.String()
	}
	b.WriteString("| Severity | Rule | Server | Detail |\n| --- | --- | --- | --- |\n")
	for _, f := range report.Findings {
		fmt.Fprintf(&b, "| %s | `%s` | %s | %s |\n", f.Severity, f.Rule, mdCell(f.Server), mdCell(f.Message))
	}
	return b.String()
}

func renderTrustDiffMarkdown(diff agentpreflight.TrustDiff) string {
	var b strings.Builder
	fmt.Fprintf(&b, "### MCP trust drift: `%s`\n\n%s\n", diff.Target, diff.Sentence())
	if diff.Empty() {
		return b.String()
	}
	if len(diff.AddedServers) > 0 {
		b.WriteString("\n**New servers:** " + strings.Join(diff.AddedServers, ", ") + "\n")
	}
	if len(diff.DriftedServers) > 0 {
		b.WriteString("\n**Changed definitions:** " + strings.Join(diff.DriftedServers, ", ") + "\n")
	}
	if len(diff.RemovedServers) > 0 {
		b.WriteString("\n**Removed:** " + strings.Join(diff.RemovedServers, ", ") + "\n")
	}
	return b.String()
}
