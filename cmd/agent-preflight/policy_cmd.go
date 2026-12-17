package main

import (
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Amirhosseing/agent-preflight/internal/agentpreflight"
)

func runPolicy(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("policy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", ".", "repository, directory or config file")
	home := fs.Bool("home", false, "also scan known user-level configs")
	exclude := fs.String("exclude", "", "comma-separated path globs to skip")
	changedOnly := fs.Bool("changed-only", false, "only scan files changed in git")
	since := fs.String("since", "", "git ref for -changed-only")
	policyPath := fs.String("config", "", "policy file (default: search for .agent-policy.yaml)")
	format := fs.String("format", "text", "text, json, markdown, sarif or evidence")
	output := fs.String("output", "", "write the report to this file")
	profile := fs.String("profile", "", "baseline, hardened or strict (applies to the check findings)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	policyFile := *policyPath
	if policyFile == "" {
		policyFile = agentpreflight.FindPolicy(*path)
	}
	if policyFile == "" {
		fmt.Fprintln(stderr, "agent-preflight: no policy file found; create .agent-policy.yaml or pass -config")
		return 2
	}
	policy, err := agentpreflight.LoadOrgPolicy(policyFile)
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	cfg, err := resolveConfig("", *path)
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	if *exclude != "" {
		cfg.Exclude = append(cfg.Exclude, splitList(*exclude)...)
	}
	if *home {
		cfg.Home = true
	}
	if *changedOnly {
		cfg.ChangedOnly = true
	}
	if *since != "" {
		cfg.Since = *since
	}
	profileName := cfg.Profile
	if *profile != "" {
		profileName = *profile
	}
	if profileName != "" {
		if err := applyProfile(profileName, &cfg); err != nil {
			fmt.Fprintln(stderr, "agent-preflight:", err)
			return 2
		}
	}
	suppressed, expired := 0, 0
	checkReport, err := agentpreflight.RunOptions(*path, cfg.Options())
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	checkReport.Findings, suppressed, expired = agentpreflight.ApplyInlineWaivers(checkReport.Findings, time.Now())
	if cfg.Baseline != "" {
		baselinePath := cfg.Baseline
		baseline, err := agentpreflight.LoadBaseline(baselinePath)
		if err != nil {
			fmt.Fprintln(stderr, "agent-preflight:", err)
			return 2
		}
		remaining, baseSuppressed, _ := baseline.Apply(checkReport.Findings, time.Now())
		checkReport.Findings = remaining
		suppressed += baseSuppressed
	}
	cfgs, files, err := agentpreflight.Analyze(*path, cfg.Options())
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	graph := agentpreflight.BuildGraph(*path, cfgs, files)
	trustReport := agentpreflight.ReviewTrust(*path, cfgs, nil)
	report := agentpreflight.EvaluatePolicy(agentpreflight.PolicyInput{
		Target: *path, PolicyPath: policyFile, Policy: policy,
		Check: checkReport, Graph: graph, Trust: trustReport,
	})
	if suppressed > 0 || expired > 0 {
		fmt.Fprintf(stderr, "agent-preflight: %d finding(s) suppressed, %d expired waiver(s)\n", suppressed, expired)
	}
	var data []byte
	switch *format {
	case "text":
		data = []byte(renderPolicyText(report))
	case "json":
		data = renderJSON(report)
	case "markdown":
		data = []byte(agentpreflight.EvidenceMarkdown(agentpreflight.BuildEvidencePack(report)))
	case "sarif":
		data = renderJSON(agentpreflight.SARIFPolicy(report.Findings))
	case "evidence":
		data = renderJSON(agentpreflight.BuildEvidencePack(report))
	default:
		fmt.Fprintf(stderr, "invalid -format %q: use text, json, markdown, sarif or evidence\n", *format)
		return 2
	}
	if data == nil {
		return 2
	}
	if code := writeOutput(*output, stdout, data); code != 0 {
		fmt.Fprintln(stderr, "agent-preflight: write policy report")
		return 2
	}
	if !report.Passed {
		return 1
	}
	return 0
}

func renderPolicyText(report agentpreflight.PolicyReport) string {
	var b strings.Builder
	state := "passed"
	if !report.Passed {
		state = "FAILED"
	}
	fmt.Fprintf(&b, "target: %s\npolicy: %s\nresult: %s  findings: %d\n", report.Target, report.Policy, state, len(report.Findings))
	if len(report.Overrides) > 0 {
		b.WriteString("\noverrides:\n")
		for _, o := range report.Overrides {
			fmt.Fprintf(&b, "  - %s\n", o)
		}
	}
	for _, f := range report.Findings {
		fmt.Fprintf(&b, "\n[%s] %s\n  %s\n", f.Severity, f.Rule, f.Message)
		if f.File != "" {
			fmt.Fprintf(&b, "  at: %s\n", f.File)
		}
		if f.Owner != "" {
			fmt.Fprintf(&b, "  owner: %s\n", f.Owner)
		}
		if len(f.Controls) > 0 {
			fmt.Fprintf(&b, "  mapped evidence: %s\n", joinComma(f.Controls))
		}
	}
	b.WriteString("\nMapped evidence for review preparation; not a certification or audit opinion.\n")
	return b.String()
}

func joinComma(items []string) string {
	out := ""
	for i, item := range items {
		if i > 0 {
			out += ", "
		}
		out += item
	}
	return out
}
