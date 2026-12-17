package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Amirhosseing/agent-preflight/internal/agentpreflight"
)

func runInventory(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("inventory", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", ".", "repository, directory or config file")
	home := fs.Bool("home", false, "also scan known user-level configs")
	exclude := fs.String("exclude", "", "comma-separated path globs to skip")
	changedOnly := fs.Bool("changed-only", false, "only scan files changed in git")
	since := fs.String("since", "", "git ref for -changed-only")
	format := fs.String("format", "text", "text, markdown, json, cyclonedx or spdx")
	output := fs.String("output", "", "write the inventory to this file")
	diffPath := fs.String("diff", "", "compare against an inventory JSON or CycloneDX baseline")
	merge := fs.String("merge", "", "comma-separated CycloneDX or Preflight report JSON files to merge into the BOM")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	cfgs, files, err := agentpreflight.Analyze(*path, featureOptions(*home, *exclude, *changedOnly, *since))
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	inv := agentpreflight.BuildInventory(*path, cfgs, files)
	if *diffPath != "" {
		baseline, err := agentpreflight.LoadInventoryBaseline(*diffPath)
		if err != nil {
			fmt.Fprintln(stderr, "agent-preflight:", err)
			return 2
		}
		diff := agentpreflight.DiffInventory(baseline, inv)
		var data []byte
		switch *format {
		case "markdown":
			data = []byte(diff.Markdown())
		case "json":
			data = renderJSON(diff)
		case "text":
			data = []byte(diff.Text())
		default:
			fmt.Fprintf(stderr, "invalid -format %q for -diff: use text, json or markdown\n", *format)
			return 2
		}
		if data == nil {
			return 2
		}
		if code := writeOutput(*output, stdout, data); code != 0 {
			fmt.Fprintln(stderr, "agent-preflight: write inventory diff")
			return 2
		}
		return 0
	}
	var data []byte
	switch *format {
	case "text":
		data = []byte(renderInventoryText(inv))
	case "markdown":
		data = []byte(renderInventoryMarkdown(inv))
	case "json":
		data = renderJSON(inv)
	case "cyclonedx", "bom":
		bom := agentpreflight.CycloneDX(inv, cfgs, version)
		if *merge != "" {
			bom, err = mergeBOMFiles(bom, splitList(*merge))
			if err != nil {
				fmt.Fprintln(stderr, "agent-preflight:", err)
				return 2
			}
		}
		data = renderJSON(bom)
	case "spdx":
		data = renderJSON(agentpreflight.SPDX(inv, cfgs, version))
	default:
		fmt.Fprintf(stderr, "invalid -format %q: use text, markdown, json, cyclonedx or spdx\n", *format)
		return 2
	}
	if data == nil {
		return 2
	}
	if code := writeOutput(*output, stdout, data); code != 0 {
		fmt.Fprintln(stderr, "agent-preflight: write inventory")
		return 2
	}
	return 0
}

func mergeBOMFiles(base map[string]any, paths []string) (map[string]any, error) {
	out := base
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read merge input %s: %w", path, err)
		}
		doc, err := agentpreflight.ExtractCycloneDX(raw)
		if err != nil {
			merged, reportErr := agentpreflight.MergePreflightReport(out, raw)
			if reportErr != nil {
				return nil, fmt.Errorf("merge %s: %v (not CycloneDX and not a Preflight report)", path, err)
			}
			out = merged
			continue
		}
		out = agentpreflight.MergeBOM(out, doc)
	}
	return out, nil
}

func renderInventoryText(inv agentpreflight.Inventory) string {
	var b strings.Builder
	fmt.Fprintf(&b, "target: %s\nclients: %s\nservers: %d  models: %d  files: %d\n",
		inv.Target, strings.Join(inv.Clients, ", "), len(inv.Servers), len(inv.Models), len(inv.Files))
	for _, server := range inv.Servers {
		line := fmt.Sprintf("\n%s  [%s]", server.Name, server.Transport)
		if server.Spec != "" {
			line += fmt.Sprintf("  %s (pinned=%t)", server.Spec, server.Pinned)
		} else if server.URL != "" {
			line += "  " + server.URL
		}
		fmt.Fprintf(&b, "%s\n  file: %s\n", line, server.File)
		for _, tool := range server.Tools {
			fmt.Fprintf(&b, "  tool: %s\n", tool.Name)
		}
	}
	if len(inv.Models) > 0 {
		fmt.Fprintf(&b, "\nmodels: %s\n", strings.Join(inv.Models, ", "))
	}
	if len(inv.Datasets) > 0 {
		fmt.Fprintf(&b, "datasets: %s\n", strings.Join(inv.Datasets, ", "))
	}
	if len(inv.Tools) > 0 {
		fmt.Fprintf(&b, "tools: %s\n", strings.Join(inv.Tools, ", "))
	}
	return b.String()
}

func renderInventoryMarkdown(inv agentpreflight.Inventory) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## AI inventory: `%s`\n\n", inv.Target)
	fmt.Fprintf(&b, "**%d servers · %d models · %d clients**\n\n", len(inv.Servers), len(inv.Models), len(inv.Clients))
	b.WriteString("| Server | Transport | Launch | Pinned | Tools | File |\n| --- | --- | --- | --- | --- | --- |\n")
	for _, server := range inv.Servers {
		launch := server.Spec
		if launch == "" {
			launch = server.URL
		}
		var tools []string
		for _, tool := range server.Tools {
			tools = append(tools, "`"+tool.Name+"`")
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %t | %s | %s |\n",
			mdCell(server.Name), server.Transport, mdCell(launch), server.Pinned,
			mdCell(strings.Join(tools, ", ")), mdCell(server.File))
	}
	if len(inv.Models) > 0 {
		b.WriteString("\nModels: " + strings.Join(inv.Models, ", ") + "\n")
	}
	if len(inv.Datasets) > 0 {
		b.WriteString("Datasets: " + strings.Join(inv.Datasets, ", ") + "\n")
	}
	if len(inv.Licenses) > 0 {
		b.WriteString("Licenses: " + strings.Join(inv.Licenses, ", ") + "\n")
	}
	return b.String()
}
