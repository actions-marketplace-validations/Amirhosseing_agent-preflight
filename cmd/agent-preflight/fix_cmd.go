package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/Amirhosseing/agent-preflight/internal/agentpreflight"
)

func runFix(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", ".", "repository, directory or config file")
	home := fs.Bool("home", false, "also scan known user-level configs")
	exclude := fs.String("exclude", "", "comma-separated path globs to skip")
	changedOnly := fs.Bool("changed-only", false, "only inspect files changed in git")
	since := fs.String("since", "", "git ref for -changed-only")
	write := fs.Bool("write", false, "apply the planned fixes (default: dry run, nothing is written)")
	format := fs.String("format", "diff", "diff, text, json, markdown or sarif")
	output := fs.String("output", "", "write the plan to this file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	cfgs, _, err := agentpreflight.Analyze(*path, featureOptions(*home, *exclude, *changedOnly, *since))
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	plan := agentpreflight.PlanFixes(*path, cfgs)
	if *write {
		applied, err := agentpreflight.ApplyFixPlan(plan, true)
		if err != nil {
			fmt.Fprintln(stderr, "agent-preflight:", err)
			return 2
		}
		fmt.Fprintf(stderr, "fix: applied %d change(s)\n", applied)
		if applied == 0 {
			fmt.Fprintln(stdout, "No conservative fixes available.")
			return 0
		}
		return 0
	}
	var data []byte
	switch *format {
	case "diff":
		data = []byte(plan.UnifiedDiff())
		if len(data) == 0 {
			data = []byte("No conservative fixes available.\n")
		}
	case "text":
		data = []byte(renderFixText(plan))
	case "json":
		payload := struct {
			Target string    `json:"target"`
			Fixes  []FixJSON `json:"fixes"`
		}{Target: plan.Target}
		for _, file := range plan.Files {
			for _, fix := range file.Fixes {
				payload.Fixes = append(payload.Fixes, FixJSON{
					File: fix.File, Kind: fix.Kind, Rule: fix.Rule, Message: fix.Message,
					Line: fix.Line, Fingerprint: agentpreflight.FixFingerprint(fix),
				})
			}
		}
		data = renderJSON(payload)
	case "markdown":
		data = []byte(renderFixMarkdown(plan))
	case "sarif":
		data = renderJSON(agentpreflight.SARIFForFixPlan(plan))
	default:
		fmt.Fprintf(stderr, "invalid -format %q: use diff, text, json, markdown or sarif\n", *format)
		return 2
	}
	if data == nil {
		return 2
	}
	if code := writeOutput(*output, stdout, data); code != 0 {
		fmt.Fprintln(stderr, "agent-preflight: write fix plan")
		return 2
	}
	if plan.Empty() {
		return 0
	}
	return 1
}

// FixJSON is the stable JSON shape for a planned fix.
type FixJSON struct {
	File        string `json:"file"`
	Kind        string `json:"kind"`
	Rule        string `json:"rule"`
	Message     string `json:"message"`
	Line        int    `json:"line,omitempty"`
	Fingerprint string `json:"fingerprint"`
}

func renderFixText(plan agentpreflight.FixPlan) string {
	if plan.Empty() {
		return "No conservative fixes available.\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "target: %s\nfiles to change: %d  fixes: %d\n\n", plan.Target, len(plan.Files), len(plan.Fixes()))
	current := ""
	for _, file := range plan.Files {
		if file.Path != current {
			current = file.Path
			fmt.Fprintf(&b, "%s\n", file.Path)
		}
		for _, fix := range file.Fixes {
			line := ""
			if fix.Line > 0 {
				line = fmt.Sprintf(":%d", fix.Line)
			}
			fmt.Fprintf(&b, "  [%s]%s %s\n", fix.Rule, line, fix.Message)
		}
	}
	b.WriteString("\nDry run. Re-run with -write to apply these changes.\n")
	return b.String()
}

func renderFixMarkdown(plan agentpreflight.FixPlan) string {
	var b strings.Builder
	b.WriteString("## Conservative fixes\n\n")
	if plan.Empty() {
		b.WriteString("No conservative fixes available.\n")
		return b.String()
	}
	fmt.Fprintf(&b, "**%d file(s) · %d fix(es)** — dry run, nothing written.\n\n", len(plan.Files), len(plan.Fixes()))
	b.WriteString("| Rule | File | Line | Change |\n| --- | --- | --- | --- |\n")
	for _, file := range plan.Files {
		for _, fix := range file.Fixes {
			fmt.Fprintf(&b, "| `%s` | %s | %d | %s |\n", fix.Rule, mdCell(fix.File), fix.Line, mdCell(fix.Message))
		}
	}
	b.WriteString("\nApply with `agent-preflight fix -write` after reviewing the diff.\n")
	return b.String()
}
