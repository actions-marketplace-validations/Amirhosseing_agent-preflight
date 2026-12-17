package agentpreflight

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// Inventory is the AI asset inventory derived from agent and MCP configs.
type Inventory struct {
	Target   string       `json:"target"`
	Files    []string     `json:"files"`
	Clients  []string     `json:"clients"`
	Servers  []ServerInfo `json:"servers"`
	Models   []string     `json:"models"`
	Datasets []string     `json:"datasets,omitempty"`
	Tools    []string     `json:"tools,omitempty"`
	Licenses []string     `json:"licenses,omitempty"`
}

// BuildInventory summarizes configs for inventory and AI-BOM output.
func BuildInventory(target string, cfgs []ParsedConfig, files []string) Inventory {
	inv := Inventory{Target: target, Files: files}
	clientSet := map[string]bool{}
	modelSet := map[string]bool{}
	datasetSet := map[string]bool{}
	toolSet := map[string]bool{}
	licenseSet := map[string]bool{}
	for _, cfg := range cfgs {
		client := ClientName(cfg.Path)
		clientSet[client] = true
		collectModels(cfg.Root, modelSet)
		collectKeyedStrings(cfg.Root, map[string]bool{
			"dataset": true, "datasets": true, "trainingdata": true, "training_data": true,
			"knowledgebase": true, "knowledge_base": true,
		}, datasetSet)
		for _, tool := range extractTools(cfg.Root["tools"]) {
			toolSet[tool.Name] = true
		}
		collectKeyedStrings(cfg.Root, map[string]bool{
			"license": true, "license_id": true, "licenseid": true,
		}, licenseSet)
	}
	inv.Servers = Servers(cfgs)
	if inv.Servers == nil {
		inv.Servers = []ServerInfo{}
	}
	if inv.Files == nil {
		inv.Files = []string{}
	}
	for _, server := range inv.Servers {
		for _, tool := range server.Tools {
			toolSet[tool.Name] = true
		}
	}
	inv.Clients = sortedKeys(clientSet)
	inv.Models = sortedKeys(modelSet)
	inv.Datasets = sortedKeys(datasetSet)
	inv.Tools = sortedKeys(toolSet)
	inv.Licenses = sortedKeys(licenseSet)
	return inv
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func collectModels(v any, out map[string]bool) {
	collectKeyedStrings(v, map[string]bool{
		"model": true, "modelid": true, "model_id": true, "model_name": true,
		"modelname": true, "defaultmodel": true, "default_model": true,
	}, out)
}

func collectKeyedStrings(v any, keys map[string]bool, out map[string]bool) {
	switch t := v.(type) {
	case map[string]any:
		for key, value := range t {
			if keys[strings.ToLower(key)] {
				switch mv := value.(type) {
				case string:
					if s := strings.TrimSpace(mv); s != "" {
						out[s] = true
					}
				case []any:
					for _, item := range mv {
						if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
							out[strings.TrimSpace(s)] = true
						}
					}
				}
			}
			collectKeyedStrings(value, keys, out)
		}
	case []any:
		for _, item := range t {
			collectKeyedStrings(item, keys, out)
		}
	}
}

// Stable bom-ref helpers. Refs are derived from identity (client/path, server
// name/file, model name) so they stay stable across releases when contents
// change, which makes BOM diffs meaningful.
func configBomRef(cfg ParsedConfig) string {
	return "agent-config:" + slug(ClientName(cfg.Path)) + ":" + shortHash(filepath.ToSlash(cfg.Path))
}

func serverBomRef(server ServerInfo) string {
	return "mcp-server:" + slug(server.Name) + ":" + shortHash(filepath.ToSlash(server.File))
}

func modelBomRef(model string) string     { return "model:" + slug(model) }
func datasetBomRef(dataset string) string { return "dataset:" + slug(dataset) }

func serverSupplier(server ServerInfo) map[string]any {
	kind := strings.ToLower(server.SpecKind)
	host := packageRegistryHost(server.Spec)
	switch {
	case strings.HasPrefix(kind, "npx") || strings.HasPrefix(kind, "pnpm") || strings.HasPrefix(kind, "bunx"):
		return map[string]any{"name": "npm registry", "url": []string{"https://www.npmjs.com/"}}
	case strings.HasPrefix(kind, "uvx") || strings.HasPrefix(kind, "pipx"):
		return map[string]any{"name": "PyPI", "url": []string{"https://pypi.org/"}}
	case strings.HasPrefix(kind, "docker") || strings.HasPrefix(kind, "podman"):
		if host != "" {
			return map[string]any{"name": host, "url": []string{"https://" + host}}
		}
		return map[string]any{"name": "container registry"}
	case host != "":
		return map[string]any{"name": host, "url": []string{"https://" + host}}
	}
	return nil
}

// CycloneDX renders a deterministic CycloneDX 1.6 BOM with AI/ML components.
func CycloneDX(inv Inventory, cfgs []ParsedConfig, version string) map[string]any {
	components := []any{}
	dependencies := []any{}
	serverRefsByFile := map[string][]string{}
	modelSeen := map[string]bool{}
	for _, model := range inv.Models {
		ref := modelBomRef(model)
		if modelSeen[ref] {
			continue
		}
		modelSeen[ref] = true
		components = append(components, map[string]any{
			"type":    "machine-learning-model",
			"bom-ref": ref,
			"name":    model,
			"properties": []any{
				prop("preflight:asset", "model"),
			},
			"modelCard": map[string]any{
				"bom-ref": "model-card:" + slug(model),
				"properties": []any{
					prop("preflight:asset", "model-card"),
					prop("preflight:model", model),
				},
			},
		})
	}
	for _, dataset := range inv.Datasets {
		components = append(components, map[string]any{
			"type":    "data",
			"bom-ref": datasetBomRef(dataset),
			"name":    dataset,
			"properties": []any{
				prop("preflight:asset", "dataset"),
			},
		})
	}
	for _, cfg := range cfgs {
		ref := configBomRef(cfg)
		component := map[string]any{
			"type":    "application",
			"bom-ref": ref,
			"name":    ClientName(cfg.Path) + " config",
			"version": "unversioned",
			"hashes": []any{
				map[string]any{"alg": "SHA-256", "content": FileHash(cfg)},
			},
			"properties": []any{
				prop("preflight:asset", "agent"),
				prop("preflight:file", filepath.ToSlash(cfg.Path)),
				prop("preflight:format", cfg.Format),
			},
		}
		if license := configLicense(cfg.Root); license != "" {
			component["licenses"] = []any{map[string]any{"license": map[string]any{"name": license}}}
		}
		components = append(components, component)
		serverRefsByFile[cfg.Path] = append(serverRefsByFile[cfg.Path], ref)
	}
	for _, server := range inv.Servers {
		ref := serverBomRef(server)
		component := map[string]any{
			"type":    "application",
			"bom-ref": ref,
			"name":    server.Name,
			"properties": []any{
				prop("preflight:asset", "mcp-server"),
				prop("preflight:file", filepath.ToSlash(server.File)),
				prop("preflight:transport", server.Transport),
				prop("preflight:pinned", fmt.Sprintf("%t", server.Pinned)),
			},
		}
		if supplier := serverSupplier(server); supplier != nil {
			component["supplier"] = supplier
		}
		if server.Spec != "" {
			component["version"] = packageVersion(server.Spec)
			if purl := PackagePURL(server.SpecKind, server.Spec); purl != "" {
				component["purl"] = purl
			}
			component["hashes"] = []any{
				map[string]any{"alg": "SHA-256", "content": CanonicalServerHash(server)},
			}
		} else if server.URL != "" {
			component["properties"] = append(component["properties"].([]any), prop("preflight:url", server.URL))
		}
		for _, key := range server.EnvKeys {
			component["properties"] = append(component["properties"].([]any), prop("preflight:env-key", key))
		}
		for _, key := range server.HeaderKeys {
			component["properties"] = append(component["properties"].([]any), prop("preflight:header-key", key))
		}
		for _, tool := range server.Tools {
			component["properties"] = append(component["properties"].([]any), prop("preflight:tool", tool.Name))
			if tool.Description != "" {
				component["properties"] = append(component["properties"].([]any), prop("preflight:tool-description", tool.Name+": "+tool.Description))
			}
		}
		components = append(components, component)
		serverRefsByFile[server.File] = append(serverRefsByFile[server.File], ref)
	}
	seenDep := map[string]bool{}
	for _, cfg := range cfgs {
		ref := configBomRef(cfg)
		deps := []any{}
		for _, dep := range serverRefsByFile[cfg.Path] {
			if dep == ref || seenDep[ref+"->"+dep] {
				continue
			}
			seenDep[ref+"->"+dep] = true
			deps = append(deps, dep)
		}
		if len(deps) > 0 {
			dependencies = append(dependencies, map[string]any{"ref": ref, "dependsOn": deps})
		}
	}
	sort.SliceStable(components, func(i, j int) bool {
		ci, _ := components[i].(map[string]any)["bom-ref"].(string)
		cj, _ := components[j].(map[string]any)["bom-ref"].(string)
		return ci < cj
	})
	sort.SliceStable(dependencies, func(i, j int) bool {
		di, _ := dependencies[i].(map[string]any)["ref"].(string)
		dj, _ := dependencies[j].(map[string]any)["ref"].(string)
		return di < dj
	})
	toolVersion := version
	if toolVersion == "" {
		toolVersion = "dev"
	}
	metaProps := []any{
		prop("preflight:target", inv.Target),
		prop("preflight:clients", strings.Join(inv.Clients, ",")),
	}
	if len(inv.Tools) > 0 {
		metaProps = append(metaProps, prop("preflight:tools", strings.Join(inv.Tools, ",")))
	}
	if len(inv.Licenses) > 0 {
		metaProps = append(metaProps, prop("preflight:licenses", strings.Join(inv.Licenses, ",")))
	}
	return map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": "urn:uuid:" + bomUUID(inv),
		"version":      1,
		"metadata": map[string]any{
			"tools": []any{
				map[string]any{"vendor": "Amirhosseing", "name": "agent-preflight", "version": toolVersion},
			},
			"component": map[string]any{
				"type":       "application",
				"name":       "agent-preflight",
				"properties": metaProps,
			},
		},
		"components":   components,
		"dependencies": dependencies,
	}
}

func configLicense(root map[string]any) string {
	keys := map[string]bool{"license": true, "license_id": true, "licenseid": true}
	found := map[string]bool{}
	collectKeyedStrings(root, keys, found)
	if len(found) == 0 {
		return ""
	}
	values := sortedKeys(found)
	return strings.Join(values, ", ")
}

func prop(name, value string) map[string]any {
	return map[string]any{"name": name, "value": value}
}

func packageVersion(spec string) string {
	if i := strings.LastIndex(spec, "@"); i > 0 {
		return spec[i+1:]
	}
	return "unversioned"
}

func shortHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])[:12]
}

func slug(value string) string {
	value = strings.ToLower(value)
	var b strings.Builder
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == '/' || r == ' ' || r == ':' || r == '\\' {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func bomUUID(inv Inventory) string {
	h := sha256.New()
	h.Write([]byte(inv.Target))
	for _, client := range inv.Clients {
		h.Write([]byte(client))
	}
	for _, server := range inv.Servers {
		h.Write([]byte(server.Name))
		h.Write([]byte(server.File))
	}
	sum := h.Sum(nil)
	hexed := hex.EncodeToString(sum)
	return hexed[0:8] + "-" + hexed[8:12] + "-5" + hexed[13:16] + "-a" + hexed[17:20] + "-" + hexed[20:32]
}
