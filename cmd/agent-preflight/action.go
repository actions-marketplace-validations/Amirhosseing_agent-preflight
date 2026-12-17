package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
)

// actionInputs mirrors the GitHub Action inputs. Docker container actions and
// composite steps both receive them as INPUT_* environment variables.
type actionInputs struct {
	Command       string
	Path          string
	Home          bool
	Baseline      string
	FailOn        string
	Format        string
	Output        string
	SarifOutput   string
	GitHubSummary bool
	GitHubOutput  bool
	Annotations   bool
	AllowEmpty    bool
	Exclude       string
	ChangedOnly   bool
	Since         string
	Diff          string
	Assert        string
	Policy        string
	Online        bool
	Resolve       bool
	Namespace     string
	Selector      string
	FixWrite      bool
	ArtifactPath  string
	Include       string
	NoPII         bool
	Comment       bool
}

func actionEnv(name string) string {
	return strings.TrimSpace(os.Getenv("INPUT_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))))
}

func actionBool(name string) bool {
	return strings.EqualFold(actionEnv(name), "true")
}

func readActionInputs() actionInputs {
	in := actionInputs{
		Command:       strings.ToLower(actionEnv("command")),
		Path:          actionEnv("path"),
		Home:          actionBool("home"),
		Baseline:      actionEnv("baseline"),
		FailOn:        actionEnv("fail-on"),
		Format:        actionEnv("format"),
		Output:        actionEnv("output"),
		SarifOutput:   actionEnv("sarif-output"),
		GitHubSummary: actionBool("github-summary"),
		GitHubOutput:  actionBool("github-output"),
		Annotations:   actionBool("annotations"),
		AllowEmpty:    actionBool("allow-empty"),
		Exclude:       actionEnv("exclude"),
		ChangedOnly:   actionBool("changed-only"),
		Since:         actionEnv("since"),
		Diff:          actionEnv("diff"),
		Assert:        actionEnv("assert"),
		Policy:        actionEnv("policy"),
		Online:        actionBool("online"),
		Resolve:       actionBool("resolve"),
		Namespace:     actionEnv("namespace"),
		Selector:      actionEnv("selector"),
		FixWrite:      actionBool("fix-write"),
		ArtifactPath:  actionEnv("artifact-path"),
		Include:       actionEnv("include"),
		NoPII:         actionBool("no-pii"),
		Comment:       actionBool("comment"),
	}
	if in.Command == "" {
		in.Command = "check"
	}
	if in.Path == "" {
		in.Path = "."
	}
	return in
}

// buildActionArgs translates Action inputs into CLI arguments for the selected
// command. Only flags the command accepts are passed.
func buildActionArgs(in actionInputs) ([]string, error) {
	args := []string{in.Command}
	add := func(flag, value string) {
		if value != "" {
			args = append(args, "-"+flag+"="+value)
		}
	}
	formatOrDefault := func(def string) string {
		if in.Format == "" {
			return def
		}
		return in.Format
	}
	switch in.Command {
	case "check", "baseline", "doctor":
		add("path", in.Path)
		add("exclude", in.Exclude)
		if in.Home {
			args = append(args, "-home")
		}
		if in.ChangedOnly {
			args = append(args, "-changed-only")
		}
		add("since", in.Since)
		add("baseline", in.Baseline)
		add("fail-on", in.FailOn)
		add("format", formatOrDefault(""))
		add("sarif-output", in.SarifOutput)
		if in.Annotations {
			args = append(args, "-annotations")
		}
		if in.AllowEmpty {
			args = append(args, "-allow-empty")
		}
		if in.GitHubSummary {
			args = append(args, "-github-summary")
		}
		if in.GitHubOutput {
			args = append(args, "-github-output")
		}
	case "graph":
		add("path", in.Path)
		add("exclude", in.Exclude)
		if in.Home {
			args = append(args, "-home")
		}
		if in.ChangedOnly {
			args = append(args, "-changed-only")
		}
		add("since", in.Since)
		add("format", formatOrDefault("markdown"))
		add("diff", in.Diff)
		add("assert", in.Assert)
		add("policy", in.Policy)
		add("fail-on", in.FailOn)
	case "inventory":
		add("path", in.Path)
		add("exclude", in.Exclude)
		if in.Home {
			args = append(args, "-home")
		}
		if in.ChangedOnly {
			args = append(args, "-changed-only")
		}
		add("since", in.Since)
		add("format", formatOrDefault("markdown"))
		add("diff", in.Diff)
	case "trust":
		add("path", in.Path)
		add("exclude", in.Exclude)
		if in.Home {
			args = append(args, "-home")
		}
		if in.ChangedOnly {
			args = append(args, "-changed-only")
		}
		add("since", in.Since)
		add("format", formatOrDefault("markdown"))
		add("baseline", in.Baseline)
		add("fail-on", in.FailOn)
		if in.Diff != "" {
			args = append(args, "-diff")
		}
		if in.Online {
			args = append(args, "-online")
		}
	case "egress":
		add("path", in.Path)
		add("exclude", in.Exclude)
		if in.Home {
			args = append(args, "-home")
		}
		if in.ChangedOnly {
			args = append(args, "-changed-only")
		}
		add("since", in.Since)
		add("format", formatOrDefault("markdown"))
		add("namespace", in.Namespace)
		add("selector", in.Selector)
		if in.Resolve {
			args = append(args, "-resolve")
		}
	case "artifacts":
		roots := in.ArtifactPath
		if roots == "" {
			roots = in.Path
			if roots == "." {
				roots = ""
			}
		}
		add("path", roots)
		add("include", in.Include)
		add("exclude", in.Exclude)
		add("format", formatOrDefault("markdown"))
		// artifacts only understands "any" or "none"; anything else keeps the
		// default so a shared fail-on input does not invalidate the run.
		switch strings.ToLower(in.FailOn) {
		case "any", "none":
			add("fail-on", strings.ToLower(in.FailOn))
		}
		if in.NoPII {
			args = append(args, "-no-pii")
		}
	case "policy":
		add("path", in.Path)
		add("exclude", in.Exclude)
		if in.Home {
			args = append(args, "-home")
		}
		if in.ChangedOnly {
			args = append(args, "-changed-only")
		}
		add("since", in.Since)
		add("format", formatOrDefault("markdown"))
		add("config", in.Policy)
	case "fix":
		add("path", in.Path)
		add("exclude", in.Exclude)
		if in.ChangedOnly {
			args = append(args, "-changed-only")
		}
		add("since", in.Since)
		add("format", formatOrDefault("diff"))
		if in.FixWrite {
			args = append(args, "-write")
		}
	default:
		return nil, fmt.Errorf("unsupported action command %q: use check, graph, inventory, trust, egress, artifacts, policy or fix", in.Command)
	}
	add("output", in.Output)
	return args, nil
}

// actionFlagValues collects -key=value overrides supplied by the Action args.
func actionFlagValues(args []string, stderr io.Writer) (map[string]string, bool) {
	values := map[string]string{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") {
			fmt.Fprintf(stderr, "agent-preflight: unexpected action argument %q\n", arg)
			return nil, false
		}
		name := strings.TrimLeft(arg, "-")
		if key, value, ok := strings.Cut(name, "="); ok {
			values[key] = value
			continue
		}
		if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			values[name] = args[i+1]
			i++
			continue
		}
		values[name] = "true"
	}
	return values, true
}

// applyActionOverrides merges explicit Action args over INPUT_* defaults.
func applyActionOverrides(in actionInputs, values map[string]string) actionInputs {
	get := func(key string) (string, bool) {
		v, ok := values[key]
		return strings.TrimSpace(v), ok
	}
	setBool := func(key string, target *bool) {
		if v, ok := get(key); ok {
			*target = strings.EqualFold(v, "true")
		}
	}
	if v, ok := get("command"); ok && v != "" {
		in.Command = strings.ToLower(v)
	}
	if v, ok := get("path"); ok && v != "" {
		in.Path = v
	}
	setBool("home", &in.Home)
	for key, target := range map[string]*string{
		"baseline":      &in.Baseline,
		"fail-on":       &in.FailOn,
		"format":        &in.Format,
		"output":        &in.Output,
		"sarif-output":  &in.SarifOutput,
		"exclude":       &in.Exclude,
		"since":         &in.Since,
		"diff":          &in.Diff,
		"assert":        &in.Assert,
		"policy":        &in.Policy,
		"namespace":     &in.Namespace,
		"selector":      &in.Selector,
		"artifact-path": &in.ArtifactPath,
		"include":       &in.Include,
	} {
		if v, ok := get(key); ok {
			*target = v
		}
	}
	setBool("github-summary", &in.GitHubSummary)
	setBool("github-output", &in.GitHubOutput)
	setBool("annotations", &in.Annotations)
	setBool("allow-empty", &in.AllowEmpty)
	setBool("changed-only", &in.ChangedOnly)
	setBool("online", &in.Online)
	setBool("resolve", &in.Resolve)
	setBool("fix-write", &in.FixWrite)
	setBool("no-pii", &in.NoPII)
	setBool("comment", &in.Comment)
	return in
}

// runAction executes the Action command, mirroring the rendered report into a
// file, the job summary and Action outputs so a follow-up step can post it as a
// sticky pull request comment. The report file is controlled by -report or
// AGENT_PREFLIGHT_REPORT; when neither is set no file is written, so the
// checked-out workspace stays clean.
func runAction(args []string, stdout, stderr io.Writer) int {
	values, ok := actionFlagValues(args, stderr)
	if !ok {
		return 2
	}
	reportPath := strings.TrimSpace(values["report"])
	if reportPath == "" {
		reportPath = os.Getenv("AGENT_PREFLIGHT_REPORT")
	}
	in := applyActionOverrides(readActionInputs(), values)
	cliArgs, err := buildActionArgs(in)
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	fmt.Fprintf(stderr, "agent-preflight: action command %q\n", in.Command)
	var report bytes.Buffer
	code := run(cliArgs, io.MultiWriter(stdout, &report), stderr)
	if reportPath != "" && code != 2 && report.Len() > 0 {
		body := report.Bytes()
		if !bytes.HasPrefix(body, []byte("<!-- agent-preflight-report -->")) {
			// The marker lets a follow-up step find and update a sticky comment.
			body = append([]byte("<!-- agent-preflight-report -->\n\n"), body...)
		}
		if err := os.WriteFile(reportPath, body, 0o644); err != nil {
			fmt.Fprintln(stderr, "agent-preflight: write report:", err)
		} else {
			fmt.Fprintf(stderr, "agent-preflight: report written to %s\n", reportPath)
		}
	}
	if summaryPath := os.Getenv("GITHUB_STEP_SUMMARY"); summaryPath != "" && report.Len() > 0 && in.GitHubSummary {
		if f, err := os.OpenFile(summaryPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			_, _ = f.Write(append(report.Bytes(), '\n'))
			_ = f.Close()
		}
	}
	if outputPath := os.Getenv("GITHUB_OUTPUT"); outputPath != "" {
		lines := fmt.Sprintf("exit-code=%d\ncommand=%s\n", code, in.Command)
		if reportPath != "" {
			lines += "report-file=" + reportPath + "\n"
		}
		if f, err := os.OpenFile(outputPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			_, _ = f.WriteString(lines)
			_ = f.Close()
		}
	}
	return code
}
