package agentpreflight

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// benchConfig writes a synthetic agent config containing many servers so the
// analyzers can be measured on realistic estate sizes.
func benchConfig(b *testing.B, servers int) string {
	b.Helper()
	dir := b.TempDir()
	var sb strings.Builder
	sb.WriteString(`{"mcpServers":{`)
	for i := 0; i < servers; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		if i%3 == 0 {
			fmt.Fprintf(&sb, `"srv%d":{"command":"npx","args":["@acme/mcp-%d@1.%d.0","/srv/work/%d"],"env":{"API_KEY":"${BENCH_KEY}","ROOT":"/srv/data"}}`, i, i, i, i)
			continue
		}
		if i%3 == 1 {
			fmt.Fprintf(&sb, `"srv%d":{"url":"https://mcp%d.example.com/mcp","headers":{"Authorization":"Bearer x"}}`, i, i)
			continue
		}
		fmt.Fprintf(&sb, `"srv%d":{"command":"docker","args":["run","-v","/home/u/.ssh:/keys","ghcr.io/acme/mcp:%d.0.0"]}`, i, i)
	}
	sb.WriteString(`}}`)
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(sb.String()), 0o600); err != nil {
		b.Fatal(err)
	}
	return dir
}

func benchmarkAnalyze(b *testing.B, servers int, fn func(cfgs []ParsedConfig, files []string)) {
	dir := benchConfig(b, servers)
	cfgs, files, err := Analyze(dir, Options{})
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		fn(cfgs, files)
	}
}

func BenchmarkBuildGraph20(b *testing.B) {
	benchmarkAnalyze(b, 20, func(cfgs []ParsedConfig, files []string) {
		_ = BuildGraph("bench", cfgs, files)
	})
}

func BenchmarkBuildGraph200(b *testing.B) {
	benchmarkAnalyze(b, 200, func(cfgs []ParsedConfig, files []string) {
		_ = BuildGraph("bench", cfgs, files)
	})
}

func BenchmarkBuildInventory200(b *testing.B) {
	benchmarkAnalyze(b, 200, func(cfgs []ParsedConfig, files []string) {
		_ = BuildInventory("bench", cfgs, files)
	})
}

func BenchmarkCycloneDX200(b *testing.B) {
	dir := benchConfig(b, 200)
	cfgs, files, err := Analyze(dir, Options{})
	if err != nil {
		b.Fatal(err)
	}
	inv := BuildInventory("bench", cfgs, files)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = CycloneDX(inv, cfgs, "bench")
	}
}

func BenchmarkReviewTrust200(b *testing.B) {
	benchmarkAnalyze(b, 200, func(cfgs []ParsedConfig, files []string) {
		_ = ReviewTrust("bench", cfgs, nil)
	})
}

func BenchmarkBuildEgress200(b *testing.B) {
	dir := benchConfig(b, 200)
	cfgs, files, err := Analyze(dir, Options{})
	if err != nil {
		b.Fatal(err)
	}
	graph := BuildGraph("bench", cfgs, files)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = BuildEgress(graph)
	}
}

func BenchmarkPlanFixes200(b *testing.B) {
	dir := benchConfig(b, 200)
	cfgs, _, err := Analyze(dir, Options{})
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = PlanFixes(dir, cfgs)
	}
}

func BenchmarkDiffGraph200(b *testing.B) {
	dir := benchConfig(b, 200)
	cfgs, files, err := Analyze(dir, Options{})
	if err != nil {
		b.Fatal(err)
	}
	graph := BuildGraph("bench", cfgs, files)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = DiffGraph(graph, graph)
	}
}
