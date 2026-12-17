package agentpreflight

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

const spdxDocumentID = "SPDXRef-DOCUMENT"

func spdxID(prefix, value string) string {
	clean := slug(value)
	if clean == "unknown" {
		clean = "asset"
	}
	return prefix + "-" + clean + "-" + shortHash(value)
}

// SPDX renders an SPDX 2.3 JSON document for the same inventory as CycloneDX.
func SPDX(inv Inventory, cfgs []ParsedConfig, version string) map[string]any {
	packages := []any{}
	relationships := []any{}
	serverIDsByFile := map[string][]string{}
	modelSeen := map[string]bool{}
	for _, model := range inv.Models {
		if modelSeen[model] {
			continue
		}
		modelSeen[model] = true
		id := spdxID("SPDXRef-Model", model)
		packages = append(packages, map[string]any{
			"SPDXID":                id,
			"name":                  model,
			"versionInfo":           "NOASSERTION",
			"downloadLocation":      "NOASSERTION",
			"filesAnalyzed":         false,
			"supplier":              "NOASSERTION",
			"licenseConcluded":      "NOASSERTION",
			"licenseDeclared":       "NOASSERTION",
			"primaryPackagePurpose": "OTHER",
			"comment":               "AI model discovered in agent configuration",
		})
		relationships = append(relationships, map[string]any{
			"spdxElementId": spdxDocumentID, "relationshipType": "DESCRIBES", "relatedSpdxElement": id,
		})
	}
	for _, dataset := range inv.Datasets {
		id := spdxID("SPDXRef-Dataset", dataset)
		packages = append(packages, map[string]any{
			"SPDXID": id, "name": dataset, "versionInfo": "NOASSERTION", "downloadLocation": "NOASSERTION",
			"filesAnalyzed": false, "supplier": "NOASSERTION", "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
			"primaryPackagePurpose": "DATA", "comment": "AI dataset reference discovered in agent configuration",
		})
		relationships = append(relationships, map[string]any{
			"spdxElementId": spdxDocumentID, "relationshipType": "DESCRIBES", "relatedSpdxElement": id,
		})
	}
	configIDs := map[string]string{}
	for _, cfg := range cfgs {
		id := spdxID("SPDXRef-Config", filepath.ToSlash(cfg.Path))
		configIDs[cfg.Path] = id
		license := configLicense(cfg.Root)
		if license == "" {
			license = "NOASSERTION"
		}
		packages = append(packages, map[string]any{
			"SPDXID": id, "name": ClientName(cfg.Path) + " config", "versionInfo": "unversioned",
			"downloadLocation": "NOASSERTION", "filesAnalyzed": false, "supplier": "NOASSERTION",
			"licenseConcluded": "NOASSERTION", "licenseDeclared": license, "primaryPackagePurpose": "APPLICATION",
			"comment": "file: " + filepath.ToSlash(cfg.Path) + " sha256: " + FileHash(cfg),
		})
		relationships = append(relationships, map[string]any{
			"spdxElementId": spdxDocumentID, "relationshipType": "DESCRIBES", "relatedSpdxElement": id,
		})
		serverIDsByFile[cfg.Path] = append(serverIDsByFile[cfg.Path], id)
	}
	for _, server := range inv.Servers {
		id := spdxID("SPDXRef-Server", server.File+"::"+server.Name)
		pkg := map[string]any{
			"SPDXID": id, "name": server.Name, "versionInfo": "NOASSERTION",
			"downloadLocation": "NOASSERTION", "filesAnalyzed": false, "supplier": "NOASSERTION",
			"licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION", "primaryPackagePurpose": "APPLICATION",
			"comment": fmt.Sprintf("MCP server transport=%s file=%s pinned=%t", server.Transport, filepath.ToSlash(server.File), server.Pinned),
		}
		if server.Spec != "" {
			pkg["versionInfo"] = packageVersion(server.Spec)
			if purl := PackagePURL(server.SpecKind, server.Spec); purl != "" {
				pkg["externalRefs"] = []any{
					map[string]any{
						"referenceCategory": "PACKAGE-MANAGER",
						"referenceType":     "purl",
						"referenceLocator":  purl,
					},
				}
			}
		}
		packages = append(packages, pkg)
		relationships = append(relationships, map[string]any{
			"spdxElementId": spdxDocumentID, "relationshipType": "DESCRIBES", "relatedSpdxElement": id,
		})
		serverIDsByFile[server.File] = append(serverIDsByFile[server.File], id)
	}
	for _, cfg := range cfgs {
		cfgID := configIDs[cfg.Path]
		for _, serverID := range serverIDsByFile[cfg.Path] {
			if serverID == cfgID {
				continue
			}
			relationships = append(relationships, map[string]any{
				"spdxElementId": cfgID, "relationshipType": "DEPENDS_ON", "relatedSpdxElement": serverID,
			})
		}
	}
	sort.SliceStable(packages, func(i, j int) bool {
		a, _ := packages[i].(map[string]any)["SPDXID"].(string)
		b, _ := packages[j].(map[string]any)["SPDXID"].(string)
		return a < b
	})
	toolVersion := version
	if toolVersion == "" {
		toolVersion = "dev"
	}
	return map[string]any{
		"spdxVersion":       "SPDX-2.3",
		"dataLicense":       "CC0-1.0",
		"SPDXID":            spdxDocumentID,
		"name":              "agent-preflight-ai-bom",
		"documentNamespace": "https://github.com/Amirhosseing/agent-preflight/spdx/" + shortHash(inv.Target+strings.Join(inv.Clients, ",")),
		"creationInfo": map[string]any{
			"created":  "1970-01-01T00:00:00Z",
			"creators": []any{"Tool: agent-preflight-" + toolVersion},
			"comment":  "deterministic timestamp; target=" + inv.Target,
		},
		"packages":      packages,
		"relationships": relationships,
	}
}

// MergeBOM merges a second CycloneDX document into base, deduplicating
// components and dependencies by bom-ref. It does not mutate its inputs.
func MergeBOM(base, other map[string]any) map[string]any {
	out := cloneJSONMap(base)
	components := toAnySlice(out["components"])
	seen := map[string]bool{}
	for _, c := range components {
		if ref, ok := c.(map[string]any)["bom-ref"].(string); ok {
			seen[ref] = true
		}
	}
	for _, c := range toAnySlice(other["components"]) {
		cm, ok := c.(map[string]any)
		if !ok {
			continue
		}
		if ref, _ := cm["bom-ref"].(string); ref != "" && seen[ref] {
			continue
		}
		if ref, _ := cm["bom-ref"].(string); ref != "" {
			seen[ref] = true
		}
		components = append(components, cloneJSONMap(cm))
	}
	out["components"] = components
	deps := toAnySlice(out["dependencies"])
	depIndex := map[string]int{}
	for i, d := range deps {
		if dm, ok := d.(map[string]any); ok {
			if ref, ok := dm["ref"].(string); ok {
				depIndex[ref] = i
			}
		}
	}
	for _, d := range toAnySlice(other["dependencies"]) {
		dm, ok := d.(map[string]any)
		if !ok {
			continue
		}
		ref, _ := dm["ref"].(string)
		if ref == "" {
			continue
		}
		entry, exists := depIndex[ref]
		if !exists {
			deps = append(deps, cloneJSONMap(dm))
			depIndex[ref] = len(deps) - 1
			continue
		}
		existing, _ := deps[entry].(map[string]any)
		merged := append([]any{}, toAnySlice(existing["dependsOn"])...)
		have := map[string]bool{}
		for _, x := range merged {
			if s, ok := x.(string); ok {
				have[s] = true
			}
		}
		for _, x := range toAnySlice(dm["dependsOn"]) {
			if s, ok := x.(string); ok && !have[s] {
				have[s] = true
				merged = append(merged, s)
			}
		}
		existing["dependsOn"] = merged
	}
	out["dependencies"] = deps
	sort.SliceStable(components, func(i, j int) bool {
		a, _ := components[i].(map[string]any)["bom-ref"].(string)
		b, _ := components[j].(map[string]any)["bom-ref"].(string)
		return a < b
	})
	sort.SliceStable(deps, func(i, j int) bool {
		a, _ := deps[i].(map[string]any)["ref"].(string)
		b, _ := deps[j].(map[string]any)["ref"].(string)
		return a < b
	})
	return out
}

// MergePreflightReport converts Preflight Security Config report JSON (one
// report or an array of reports) into CycloneDX components and merges them into
// base, producing an estate BOM.
func MergePreflightReport(base map[string]any, raw []byte) (map[string]any, error) {
	type preflightFinding struct {
		RuleID   string `json:"rule_id"`
		Title    string `json:"title"`
		Severity string `json:"severity"`
		File     string `json:"file"`
	}
	type preflightReport struct {
		Adapter  string             `json:"adapter"`
		Path     string             `json:"path"`
		Findings []preflightFinding `json:"findings"`
	}
	var reports []preflightReport
	if strings.HasPrefix(strings.TrimSpace(string(raw)), "[") {
		if err := json.Unmarshal(raw, &reports); err != nil {
			return nil, fmt.Errorf("parse preflight reports: %w", err)
		}
	} else {
		var one preflightReport
		if err := json.Unmarshal(raw, &one); err != nil {
			return nil, fmt.Errorf("parse preflight report: %w", err)
		}
		reports = []preflightReport{one}
	}
	components := []any{}
	dependencies := []any{}
	seenRule := map[string]bool{}
	for _, report := range reports {
		adapter := report.Adapter
		if adapter == "" {
			adapter = "unknown"
		}
		configRef := "preflight-config:" + slug(adapter) + ":" + shortHash(report.Path)
		components = append(components, map[string]any{
			"type":    "application",
			"bom-ref": configRef,
			"name":    "preflight:" + adapter + " config",
			"properties": []any{
				prop("preflight:asset", "preflight-config"),
				prop("preflight:adapter", adapter),
				prop("preflight:path", filepath.ToSlash(report.Path)),
				prop("preflight:findings", fmt.Sprintf("%d", len(report.Findings))),
			},
		})
		refs := map[string]bool{}
		for _, f := range report.Findings {
			if f.RuleID == "" {
				continue
			}
			ruleRef := "preflight-rule:" + slug(f.RuleID)
			refs[ruleRef] = true
			if !seenRule[ruleRef] {
				seenRule[ruleRef] = true
				components = append(components, map[string]any{
					"type":    "data",
					"bom-ref": ruleRef,
					"name":    f.RuleID,
					"properties": []any{
						prop("preflight:asset", "preflight-rule"),
						prop("preflight:severity", f.Severity),
						prop("preflight:title", f.Title),
					},
				})
			}
		}
		if len(refs) > 0 {
			var deps []any
			for ref := range refs {
				deps = append(deps, ref)
			}
			sort.SliceStable(deps, func(i, j int) bool { return deps[i].(string) < deps[j].(string) })
			dependencies = append(dependencies, map[string]any{"ref": configRef, "dependsOn": deps})
		}
	}
	other := map[string]any{"components": components, "dependencies": dependencies}
	out := MergeBOM(base, other)
	meta, _ := out["metadata"].(map[string]any)
	if meta != nil {
		tools := toAnySlice(meta["tools"])
		meta["tools"] = append(tools, map[string]any{"vendor": "Amirhosseing", "name": "preflight", "component": "Preflight Security Config"})
	}
	return out, nil
}

// ExtractCycloneDX finds a CycloneDX document inside a release SBOM or returns
// the document itself, making -merge forgiving about input shape.
func ExtractCycloneDX(raw []byte) (map[string]any, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse CycloneDX document: %w", err)
	}
	if _, ok := doc["components"]; !ok {
		return nil, fmt.Errorf("not a CycloneDX document: missing components")
	}
	return doc, nil
}

func cloneJSONMap(in map[string]any) map[string]any {
	raw, err := json.Marshal(in)
	if err != nil {
		out := map[string]any{}
		for k, v := range in {
			out[k] = v
		}
		return out
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return map[string]any{}
	}
	return out
}

func toAnySlice(v any) []any {
	if list, ok := v.([]any); ok {
		return list
	}
	return nil
}
