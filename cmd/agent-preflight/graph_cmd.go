package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/Amirhosseing/agent-preflight/internal/agentpreflight"
)

func runGraph(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("graph", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", ".", "repository, directory or config file")
	home := fs.Bool("home", false, "also scan known user-level configs")
	exclude := fs.String("exclude", "", "comma-separated path globs to skip")
	changedOnly := fs.Bool("changed-only", false, "only scan files changed in git")
	since := fs.String("since", "", "git ref for -changed-only")
	format := fs.String("format", "text", "text, json, markdown, html or sarif")
	output := fs.String("output", "", "write the report to this file")
	diffPath := fs.String("diff", "", "compare against a graph JSON baseline")
	assert := fs.String("assert", "", "policy assertions, e.g. no-agent-reads-ssh,no-unpinned")
	policyPath := fs.String("policy", "", "organization policy file (.agent-policy.yaml)")
	failOn := fs.String("fail-on", "none", "exit 1 on graph risks at or above: error, warning, note, none (default none; opt in for CI gating)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	assertions, err := agentpreflight.ParseAssertions(*assert)
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	threshold, err := agentpreflight.ParseSeverity(*failOn)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	cfgs, files, err := agentpreflight.Analyze(*path, featureOptions(*home, *exclude, *changedOnly, *since))
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	graph := agentpreflight.BuildGraph(*path, cfgs, files)
	var diff *agentpreflight.GraphDiff
	if *diffPath != "" {
		baseline, err := agentpreflight.LoadGraph(*diffPath)
		if err != nil {
			fmt.Fprintln(stderr, "agent-preflight:", err)
			return 2
		}
		d := agentpreflight.DiffGraph(baseline, graph)
		diff = &d
	}
	results := agentpreflight.EvaluateAssertions(graph, assertions)
	if *assert != "" {
		for _, r := range results {
			state := "pass"
			if !r.Passed {
				state = "FAIL"
			}
			fmt.Fprintf(stderr, "assert %s: %s (%d violation(s))\n", r.Assertion, state, len(r.Violations))
		}
	}
	var data []byte
	if diff != nil {
		switch *format {
		case "markdown":
			data = []byte(diff.Markdown())
		case "text":
			data = []byte(diff.Text())
		case "json":
			data = renderJSON(diff)
		case "html":
			data = []byte(renderGraphDiffHTML(*diff))
		case "sarif":
			data = renderJSON(agentpreflight.SARIFGraph(graph))
		default:
			fmt.Fprintf(stderr, "invalid -format %q: use text, json, markdown, html or sarif\n", *format)
			return 2
		}
	}
	if data == nil {
		switch *format {
		case "text":
			data = []byte(renderGraphText(graph, results))
		case "json":
			payload := struct {
				agentpreflight.CapabilityGraph
				Assertions []agentpreflight.AssertionResult `json:"assertions,omitempty"`
			}{CapabilityGraph: graph, Assertions: results}
			data = renderJSON(payload)
		case "markdown":
			data = []byte(renderGraphMarkdown(graph))
		case "html":
			data = []byte(renderGraphHTML(graph))
		case "sarif":
			data = renderJSON(agentpreflight.SARIFGraph(graph))
		default:
			fmt.Fprintf(stderr, "invalid -format %q: use text, json, markdown, html or sarif\n", *format)
			return 2
		}
	}
	if data == nil {
		return 2
	}
	if code := writeOutput(*output, stdout, data); code != 0 {
		fmt.Fprintln(stderr, "agent-preflight: write report")
		return 2
	}
	if !agentpreflight.AllAssertionsPassed(results) {
		return 1
	}
	if *policyPath != "" {
		policy, err := agentpreflight.LoadOrgPolicy(*policyPath)
		if err != nil {
			fmt.Fprintln(stderr, "agent-preflight:", err)
			return 2
		}
		report := agentpreflight.EvaluatePolicy(agentpreflight.PolicyInput{
			Target: *path, PolicyPath: *policyPath, Policy: policy, Graph: graph,
		})
		if !report.Passed {
			fmt.Fprintf(stderr, "agent-preflight: org policy %s failed (%d finding(s))\n", *policyPath, len(report.Findings))
			return 1
		}
	}
	if threshold != "" {
		for _, risk := range graph.Risks {
			if rankSeverity(risk.Severity) >= rankSeverity(threshold) {
				return 1
			}
		}
	}
	return 0
}

func rankSeverity(s agentpreflight.Severity) int {
	switch s {
	case agentpreflight.SeverityError:
		return 3
	case agentpreflight.SeverityWarning:
		return 2
	case agentpreflight.SeverityNote:
		return 1
	}
	return 0
}
