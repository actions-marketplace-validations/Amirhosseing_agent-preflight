package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Amirhosseing/agent-preflight/internal/agentpreflight"
)

var version = "1.0.0"

const usage = `agent-preflight - offline config preflight for AI coding agents and MCP servers

Usage:
  agent-preflight check [flags]
  agent-preflight graph [flags]        capability graph and blast radius
  agent-preflight inventory [flags]    AI-BOM / asset inventory (CycloneDX/SPDX)
  agent-preflight trust [flags]        MCP trust and tool-poisoning review
  agent-preflight egress [flags]       egress allowlist / Cilium and other policies
  agent-preflight artifacts [flags]    scan local AI tool data for secrets and PII
  agent-preflight fix [flags]          conservative config fixes (dry run by default)
  agent-preflight policy [flags]       evaluate an org policy and emit evidence
  agent-preflight baseline [flags]
  agent-preflight doctor [-path DIR] [-format text|json]
  agent-preflight rules [-format text|json]
  agent-preflight explain RULE-ID
  agent-preflight schema [NAME...]     print published JSON Schemas
  agent-preflight completions SHELL    bash, zsh, fish or powershell
  agent-preflight version [-format text|json]

Flags for check:
  -path .               repository or directory to scan (or one config file)
  -home                 also scan known user-level agent/MCP configs
  -config FILE          repository config (default: search for .agent-preflight.yaml)
  -profile NAME         baseline (error), hardened (warning) or strict (note)
  -exclude GLOBS        comma-separated path globs to skip
  -changed-only         only scan files changed in git
  -since REF            git ref for -changed-only (default: working tree)
  -format text          output format: text, json, sarif, markdown, codeclimate, csv or html
  -output FILE          write the report to FILE instead of stdout
  -sarif-output FILE    also write SARIF to FILE
  -baseline FILE        suppress accepted findings from a JSON baseline
  -warn-days N          warn about baseline entries expiring within N days
  -fail-on error        exit 1 on findings at or above: error, warning, note, none
  -allow-empty          return success when no agent/MCP config is found
  -github-summary       append Markdown to GITHUB_STEP_SUMMARY
  -github-output        write findings/errors/warnings/notes to GITHUB_OUTPUT
  -annotations          emit GitHub Actions annotations for findings

Flags for baseline:
  -path .               repository or directory to scan
  -home                 also scan known user-level agent/MCP configs
  -config FILE          repository config
  -exclude GLOBS        comma-separated path globs to skip
  -changed-only         only accept findings from files changed in git
  -since REF            git ref for -changed-only
  -expires YYYY-MM-DD   baseline expiry date (default: 30 days from today)
  -days N               days until expiry (default 30)
  -reason TEXT          reason recorded on every baseline entry
  -owner TEXT           owner recorded on every baseline entry
  -output FILE          write baseline JSON to FILE instead of stdout
  -prune FILE           remove expired entries from an existing baseline file

Inline waivers:
  Add a comment near a finding to accept it without a baseline entry:
    # agent-preflight:ignore RULE-ID owner=@team reason="why" expires=2027-01-01
    # agent-preflight:ignore-file RULE-ID
  Use * as the rule ID to accept every rule in that file.

Offline by default:
  Every command is local and read-only. No MCP server is launched, no hook is
  executed and no network request is made unless you explicitly opt in with
  "trust -online" (registry provenance) or "egress -resolve" (DNS lookups).

Exit codes:
  0  no findings at or above -fail-on
  1  findings at or above -fail-on
  2  usage, parse, discovery or I/O error

The tool only reads configuration. It never starts an MCP server, runs a hook,
or makes a network request.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version", "--version", "-version":
		return runVersion(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	case "rules":
		return runRules(args[1:], stdout, stderr)
	case "explain":
		return runExplain(args[1:], stdout, stderr)
	case "schema":
		return runSchema(args[1:], stdout, stderr)
	case "completions":
		return runCompletions(args[1:], stdout, stderr)
	case "baseline":
		return runBaseline(args[1:], stdout, stderr)
	case "doctor":
		return runDoctor(args[1:], stdout, stderr)
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "graph":
		return runGraph(args[1:], stdout, stderr)
	case "inventory":
		return runInventory(args[1:], stdout, stderr)
	case "trust":
		return runTrust(args[1:], stdout, stderr)
	case "egress":
		return runEgress(args[1:], stdout, stderr)
	case "artifacts":
		return runArtifacts(args[1:], stdout, stderr)
	case "fix":
		return runFix(args[1:], stdout, stderr)
	case "policy":
		return runPolicy(args[1:], stdout, stderr)
	case "action":
		return runAction(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "text or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *format == "json" {
		return writeJSON(stdout, stderr, map[string]any{
			"name":    "agent-preflight",
			"version": version,
			"offline": true,
			"schemas": agentpreflight.SchemaNames(),
		})
	}
	if *format != "text" {
		fmt.Fprintf(stderr, "invalid -format %q: use text or json\n", *format)
		return 2
	}
	fmt.Fprintf(stdout, "agent-preflight %s\n", version)
	return 0
}

func runSchema(args []string, stdout, stderr io.Writer) int {
	names := args
	if len(names) == 0 {
		names = agentpreflight.SchemaNames()
	}
	multiple := len(names) > 1
	for _, name := range names {
		raw, ok := agentpreflight.Schema(name)
		if !ok {
			fmt.Fprintf(stderr, "unknown schema %q: available: %s\n", name, strings.Join(agentpreflight.SchemaNames(), ", "))
			return 2
		}
		if multiple {
			fmt.Fprintf(stdout, "# %s\n", name)
		}
		if _, err := stdout.Write(raw); err != nil {
			fmt.Fprintln(stderr, "agent-preflight:", err)
			return 2
		}
		if multiple {
			fmt.Fprintln(stdout)
		}
	}
	return 0
}

func runCompletions(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: agent-preflight completions bash|zsh|fish|powershell")
		return 2
	}
	commands := "check graph inventory trust egress artifacts fix policy baseline doctor rules explain schema completions version help"
	switch args[0] {
	case "bash":
		fmt.Fprintf(stdout, `_agent_preflight() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  if [ "$COMP_CWORD" -eq 1 ]; then
    COMPREPLY=( $(compgen -W "%s" -- "$cur") )
  fi
}
complete -F _agent_preflight agent-preflight
`, commands)
	case "zsh":
		fmt.Fprintf(stdout, `#compdef agent-preflight
_agent_preflight() {
  local -a commands
  commands=(%s)
  if (( CURRENT == 2 )); then
    _describe 'command' commands
  fi
}
_agent_preflight "$@"
`, commands)
	case "fish":
		for _, cmd := range strings.Fields(commands) {
			fmt.Fprintf(stdout, "complete -c agent-preflight -f -a %s\n", cmd)
		}
	case "powershell":
		fmt.Fprintf(stdout, `Register-ArgumentCompleter -Native -CommandName agent-preflight -ScriptBlock {
  param($wordToComplete, $commandAst, $cursorPosition)
  '%s'.Split(' ') | Where-Object { $_ -like "$wordToComplete*" } |
    ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }
}
`, commands)
	default:
		fmt.Fprintf(stderr, "unsupported shell %q: use bash, zsh, fish or powershell\n", args[0])
		return 2
	}
	return 0
}

func runRules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "text or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	rules := agentpreflight.Rules()
	rules = append(rules, agentpreflight.FeatureRules()...)
	switch *format {
	case "text":
		for _, r := range rules {
			fmt.Fprintf(stdout, "%s  [%s]\n  %s\n  %s\n  docs: %s\n\n", r.ID, r.DefaultSeverity, r.Title, r.Description, agentpreflight.RuleHelpURI(r.ID))
		}
		return 0
	case "json":
		rows := make([]struct {
			agentpreflight.Rule
			HelpURI string `json:"help_uri"`
		}, 0, len(rules))
		for _, r := range rules {
			rows = append(rows, struct {
				agentpreflight.Rule
				HelpURI string `json:"help_uri"`
			}{Rule: r, HelpURI: agentpreflight.RuleHelpURI(r.ID)})
		}
		return writeJSON(stdout, stderr, rows)
	default:
		fmt.Fprintf(stderr, "invalid -format %q: use text or json\n", *format)
		return 2
	}
}

func runExplain(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: agent-preflight explain RULE-ID")
		return 2
	}
	for _, r := range append(agentpreflight.Rules(), agentpreflight.FeatureRules()...) {
		if r.ID == args[0] {
			fmt.Fprintf(stdout, "%s\n  Severity: %s\n  Title: %s\n  %s\n  Reference: %s\n  Docs: %s\n",
				r.ID, r.DefaultSeverity, r.Title, r.Description, r.Reference, agentpreflight.RuleHelpURI(r.ID))
			return 0
		}
	}
	fmt.Fprintf(stderr, "unknown rule %q\n", args[0])
	return 2
}

func runBaseline(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("baseline", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", ".", "repository, directory or config file")
	home := fs.Bool("home", false, "also scan known user-level configs")
	configPath := fs.String("config", "", "repository config file (default: search upwards)")
	exclude := fs.String("exclude", "", "comma-separated path globs to skip")
	changedOnly := fs.Bool("changed-only", false, "only accept findings from files changed in git")
	since := fs.String("since", "", "git ref for -changed-only")
	profile := fs.String("profile", "", "baseline, hardened or strict")
	expires := fs.String("expires", "", "baseline expiry date YYYY-MM-DD")
	days := fs.Int("days", 0, "days until expiry")
	reason := fs.String("reason", "", "reason recorded on entries")
	owner := fs.String("owner", "", "owner recorded on entries")
	output := fs.String("output", "", "write baseline JSON to this file")
	prune := fs.String("prune", "", "remove expired entries from this baseline file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if *prune != "" {
		b, err := agentpreflight.LoadBaseline(*prune)
		if err != nil {
			fmt.Fprintln(stderr, "agent-preflight:", err)
			return 2
		}
		pruned, removed := b.Prune(time.Now())
		if err := writeBaseline(*output, stdout, pruned); err != nil {
			fmt.Fprintln(stderr, "agent-preflight:", err)
			return 2
		}
		fmt.Fprintf(stderr, "baseline: pruned %d expired entries, %d remaining\n", len(removed), len(pruned.Entries))
		return 0
	}
	cfg, err := resolveConfig(*configPath, *path)
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	if err := applyProfile(func() string {
		if *profile != "" {
			return *profile
		}
		return cfg.Profile
	}(), &cfg); err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	if *exclude != "" {
		cfg.Exclude = append(cfg.Exclude, splitList(*exclude)...)
	}
	if *changedOnly {
		cfg.ChangedOnly = true
	}
	if *since != "" {
		cfg.Since = *since
	}
	if *home {
		cfg.Home = true
	}
	if *expires != "" && *days != 0 {
		fmt.Fprintln(stderr, "use either -expires or -days, not both")
		return 2
	}
	var end time.Time
	if *expires != "" {
		parsed, err := time.Parse("2006-01-02", *expires)
		if err != nil {
			fmt.Fprintf(stderr, "invalid -expires %q: use YYYY-MM-DD\n", *expires)
			return 2
		}
		end = parsed
	} else {
		d := *days
		if d == 0 {
			d = 30
		}
		if d < 1 {
			fmt.Fprintln(stderr, "-days must be at least 1")
			return 2
		}
		end = time.Now().AddDate(0, 0, d)
	}
	report, err := agentpreflight.RunOptions(*path, cfg.Options())
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	baseline := agentpreflight.GenerateBaselineWithOwner(report.Findings, end, *reason, *owner)
	if err := writeBaseline(*output, stdout, baseline); err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	fmt.Fprintf(stderr, "baseline: %d entries accepted until %s\n", len(baseline.Entries), end.Format("2006-01-02"))
	return 0
}

func writeBaseline(output string, stdout io.Writer, b agentpreflight.Baseline) error {
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if output == "" {
		_, err := stdout.Write(raw)
		return err
	}
	return os.WriteFile(output, raw, 0o644)
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", ".", "repository, directory or config file")
	home := fs.Bool("home", false, "also scan known user-level configs")
	configPath := fs.String("config", "", "repository config file (default: search upwards)")
	exclude := fs.String("exclude", "", "comma-separated path globs to skip")
	changedOnly := fs.Bool("changed-only", false, "only scan files changed in git")
	since := fs.String("since", "", "git ref for -changed-only")
	profile := fs.String("profile", "", "baseline, hardened or strict")
	format := fs.String("format", "text", "text, json, sarif, markdown, codeclimate, csv or html")
	output := fs.String("output", "", "write report to this file")
	sarifOutput := fs.String("sarif-output", "", "also write SARIF to this file")
	baselineFile := fs.String("baseline", "", "JSON baseline of accepted findings")
	warnDays := fs.Int("warn-days", 0, "warn about baseline entries expiring within N days")
	failOn := fs.String("fail-on", "error", "error, warning, note or none")
	allowEmpty := fs.Bool("allow-empty", false, "return success when no config is found")
	githubSummary := fs.Bool("github-summary", false, "append Markdown to GITHUB_STEP_SUMMARY")
	githubOutput := fs.Bool("github-output", false, "write counts to GITHUB_OUTPUT")
	annotations := fs.Bool("annotations", false, "emit GitHub Actions annotations")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	cfg, err := resolveConfig(*configPath, *path)
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
	if *exclude != "" {
		cfg.Exclude = append(cfg.Exclude, splitList(*exclude)...)
	}
	if setFlags["changed-only"] {
		cfg.ChangedOnly = *changedOnly
	}
	if setFlags["since"] {
		cfg.Since = *since
	}
	if setFlags["home"] {
		cfg.Home = *home
	}
	if setFlags["allow-empty"] {
		cfg.AllowEmpty = *allowEmpty
	}
	if setFlags["warn-days"] {
		cfg.WarnDays = *warnDays
	}
	if setFlags["baseline"] {
		cfg.Baseline = *baselineFile
	}
	if cfg.Baseline != "" && !filepath.IsAbs(cfg.Baseline) {
		cfg.Baseline = filepath.Join(cfg.Dir, cfg.Baseline)
	}
	profileName := cfg.Profile
	if setFlags["profile"] {
		profileName = *profile
	}
	if profileName != "" {
		if err := applyProfile(profileName, &cfg); err != nil {
			fmt.Fprintln(stderr, "agent-preflight:", err)
			return 2
		}
	}
	if !setFlags["format"] && cfg.Format != "" {
		*format = cfg.Format
	}
	thresholdName := *failOn
	if !setFlags["fail-on"] && cfg.FailOn != "" {
		thresholdName = cfg.FailOn
	}
	threshold, err := agentpreflight.ParseSeverity(thresholdName)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if cfg.WarnDays < 0 {
		fmt.Fprintln(stderr, "-warn-days must be zero or greater")
		return 2
	}
	var baseline *agentpreflight.Baseline
	if cfg.Baseline != "" {
		baseline, err = agentpreflight.LoadBaseline(cfg.Baseline)
		if err != nil {
			fmt.Fprintln(stderr, "agent-preflight:", err)
			return 2
		}
	}
	report, err := agentpreflight.RunOptions(*path, cfg.Options())
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	if len(report.Files) == 0 {
		if cfg.ChangedOnly {
			fmt.Fprintln(stdout, "No changed agent or MCP configuration.")
			return 0
		}
		if !cfg.AllowEmpty {
			fmt.Fprintf(stderr, "agent-preflight: no agent or MCP configuration found in %s\n", *path)
			return 2
		}
		fmt.Fprintln(stdout, "No agent or MCP configuration found.")
		return 0
	}
	var inlineSuppressed, inlineExpired int
	report.Findings, inlineSuppressed, inlineExpired = agentpreflight.ApplyInlineWaivers(report.Findings, time.Now())
	if inlineSuppressed > 0 {
		fmt.Fprintf(stderr, "inline waivers suppressed %d finding(s)\n", inlineSuppressed)
	}
	if inlineExpired > 0 {
		fmt.Fprintf(stderr, "inline waiver expired for %d finding(s); fix or remove the directive\n", inlineExpired)
	}
	if baseline != nil {
		now := time.Now()
		remaining, suppressed, expired := baseline.Apply(report.Findings, now)
		report.Findings = remaining
		for _, e := range expired {
			fmt.Fprintf(stderr, "baseline entry expired: %s (expired %s)\n", e.RuleID, e.Expires)
		}
		if suppressed > 0 {
			fmt.Fprintf(stderr, "baseline suppressed %d finding(s)\n", suppressed)
		}
		for _, e := range baseline.Expiring(now, *warnDays) {
			fmt.Fprintf(stderr, "baseline entry expiring soon: %s (expires %s)\n", e.RuleID, e.Expires)
		}
	}
	if *annotations {
		if err := agentpreflight.WriteGitHubAnnotations(stderr, report); err != nil {
			fmt.Fprintln(stderr, "agent-preflight:", err)
			return 2
		}
	}
	var rendered []byte
	switch *format {
	case "text":
		rendered = renderWith(func(w io.Writer) error { return agentpreflight.WriteText(w, report) })
	case "json":
		rendered = renderWith(func(w io.Writer) error { return agentpreflight.WriteJSON(w, report) })
	case "sarif":
		rendered = renderJSON(agentpreflight.SARIF(report))
	case "markdown":
		rendered = renderWith(func(w io.Writer) error { return agentpreflight.WriteMarkdown(w, report) })
	case "codeclimate":
		rendered = renderWith(func(w io.Writer) error { return agentpreflight.WriteCodeClimate(w, report) })
	case "csv":
		rendered = renderWith(func(w io.Writer) error { return agentpreflight.WriteCSV(w, report) })
	case "html":
		rendered = renderWith(func(w io.Writer) error { return agentpreflight.WriteHTML(w, report) })
	default:
		fmt.Fprintf(stderr, "invalid -format %q: use text, json, sarif, markdown, codeclimate, csv or html\n", *format)
		return 2
	}
	if rendered == nil {
		return 2
	}
	if *output == "" {
		if _, err := stdout.Write(rendered); err != nil {
			fmt.Fprintln(stderr, "agent-preflight:", err)
			return 2
		}
	} else if err := os.WriteFile(*output, rendered, 0o644); err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	if *sarifOutput != "" {
		raw := renderJSON(agentpreflight.SARIF(report))
		if raw == nil {
			return 2
		}
		if err := os.WriteFile(*sarifOutput, raw, 0o644); err != nil {
			fmt.Fprintln(stderr, "agent-preflight:", err)
			return 2
		}
	}
	if *githubSummary {
		if summaryPath := os.Getenv("GITHUB_STEP_SUMMARY"); summaryPath != "" {
			md := renderWith(func(w io.Writer) error { return agentpreflight.WriteMarkdown(w, report) })
			if md == nil {
				return 2
			}
			f, err := os.OpenFile(summaryPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
			if err != nil {
				fmt.Fprintln(stderr, "agent-preflight:", err)
				return 2
			}
			_, werr := f.Write(append(md, '\n'))
			cerr := f.Close()
			if werr != nil || cerr != nil {
				fmt.Fprintln(stderr, "agent-preflight: write summary:", werr)
				return 2
			}
		}
	}
	if *githubOutput {
		if outputPath := os.Getenv("GITHUB_OUTPUT"); outputPath != "" {
			s := report.Summarize()
			lines := fmt.Sprintf("findings=%d\nerrors=%d\nwarnings=%d\nnotes=%d\nfiles=%d\ntarget=%s\n",
				len(report.Findings), s.Errors, s.Warnings, s.Notes, len(report.Files), *path)
			if *sarifOutput != "" {
				lines += "sarif-file=" + *sarifOutput + "\n"
			}
			f, err := os.OpenFile(outputPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
			if err != nil {
				fmt.Fprintln(stderr, "agent-preflight:", err)
				return 2
			}
			_, werr := f.WriteString(lines)
			cerr := f.Close()
			if werr != nil || cerr != nil {
				fmt.Fprintln(stderr, "agent-preflight: write outputs:", werr)
				return 2
			}
		}
	}
	if report.AtLeast(threshold) {
		return 1
	}
	return 0
}

func runDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", ".", "repository, directory or config file")
	home := fs.Bool("home", false, "also scan known user-level configs")
	configPath := fs.String("config", "", "repository config file (default: search upwards)")
	exclude := fs.String("exclude", "", "comma-separated path globs to skip")
	changedOnly := fs.Bool("changed-only", false, "only inspect files changed in git")
	since := fs.String("since", "", "git ref for -changed-only")
	format := fs.String("format", "text", "text or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	cfg, err := resolveConfig(*configPath, *path)
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
	if *exclude != "" {
		cfg.Exclude = append(cfg.Exclude, splitList(*exclude)...)
	}
	if setFlags["home"] {
		cfg.Home = *home
	}
	if setFlags["changed-only"] {
		cfg.ChangedOnly = *changedOnly
	}
	if setFlags["since"] {
		cfg.Since = *since
	}
	files, err := agentpreflight.DiscoverOptions(*path, cfg.Options())
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	type doctorFile struct {
		Path    string `json:"path"`
		Kind    string `json:"kind"`
		Format  string `json:"format"`
		Servers int    `json:"servers,omitempty"`
		Error   string `json:"error,omitempty"`
	}
	rows := make([]doctorFile, 0, len(files))
	for _, file := range files {
		row := doctorFile{Path: file}
		parsed, err := agentpreflight.Load(file)
		if err != nil {
			row.Error = err.Error()
			rows = append(rows, row)
			continue
		}
		row.Format = parsed.Format
		row.Servers = len(parsed.Servers)
		switch {
		case parsed.IsMCP && parsed.IsAgent:
			row.Kind = "mcp+agent"
		case parsed.IsMCP:
			row.Kind = "mcp"
		case parsed.IsAgent:
			row.Kind = "agent"
		default:
			row.Kind = "unknown"
		}
		rows = append(rows, row)
	}
	type doctorHome struct {
		Path   string `json:"path"`
		Exists bool   `json:"exists"`
	}
	homeDir, _ := os.UserHomeDir()
	var homeRows []doctorHome
	for _, candidate := range agentpreflight.HomeConfigFiles() {
		_, err := os.Stat(candidate)
		display := candidate
		if homeDir != "" {
			if rel, err := filepath.Rel(homeDir, candidate); err == nil && !strings.HasPrefix(rel, "..") {
				display = "~/" + filepath.ToSlash(rel)
			}
		}
		homeRows = append(homeRows, doctorHome{Path: display, Exists: err == nil})
	}
	if *format == "json" {
		payload := struct {
			Target string       `json:"target"`
			Files  []doctorFile `json:"files"`
			Home   []doctorHome `json:"home_candidates,omitempty"`
		}{Target: *path, Files: rows, Home: homeRows}
		return writeJSON(stdout, stderr, payload)
	}
	if *format != "text" {
		fmt.Fprintf(stderr, "invalid -format %q: use text or json\n", *format)
		return 2
	}
	fmt.Fprintf(stdout, "target: %s\ndiscovered: %d config file(s)\n", *path, len(rows))
	for _, row := range rows {
		if row.Error != "" {
			fmt.Fprintf(stdout, "  %s\n    error: %s\n", row.Path, row.Error)
			continue
		}
		fmt.Fprintf(stdout, "  %s\n    kind: %s  format: %s  servers: %d\n", row.Path, row.Kind, row.Format, row.Servers)
	}
	found := 0
	for _, row := range homeRows {
		if row.Exists {
			found++
		}
	}
	fmt.Fprintf(stdout, "home candidates: %d found, %d missing\n", found, len(homeRows)-found)
	for _, row := range homeRows {
		state := "missing"
		if row.Exists {
			state = "found"
		}
		fmt.Fprintf(stdout, "  %s  (%s)\n", row.Path, state)
	}
	return 0
}

func resolveConfig(explicit, target string) (agentpreflight.FileConfig, error) {
	configPath := explicit
	if configPath == "" {
		configPath = agentpreflight.FindConfig(target)
	}
	if configPath == "" {
		return agentpreflight.FileConfig{}, nil
	}
	return agentpreflight.LoadConfig(configPath)
}

func applyProfile(profile string, cfg *agentpreflight.FileConfig) error {
	if profile == "" {
		return nil
	}
	threshold, err := agentpreflight.ProfileFailOn(profile)
	if err != nil {
		return err
	}
	cfg.FailOn = threshold
	return nil
}

func splitList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func renderWith(fn func(io.Writer) error) []byte {
	var b strings.Builder
	if err := fn(&b); err != nil {
		return nil
	}
	return []byte(b.String())
}

func renderJSON(v any) []byte {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil
	}
	return append(raw, '\n')
}

func writeJSON(stdout, stderr io.Writer, v any) int {
	raw := renderJSON(v)
	if raw == nil {
		fmt.Fprintln(stderr, "agent-preflight: encode JSON")
		return 2
	}
	_, _ = stdout.Write(raw)
	return 0
}
