package network

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/agenttrust/agenttrust/internal/manifest"
	"github.com/agenttrust/agenttrust/internal/model"
	"github.com/agenttrust/agenttrust/internal/network/schemas"
	"github.com/agenttrust/agenttrust/internal/security"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

var (
	compileOnce sync.Once
	compiledSch *jsonschema.Schema
	compileErr  error
	tokenRe     = regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)
)

func getSchema() (*jsonschema.Schema, error) {
	compileOnce.Do(func() {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.NeuroSANNetworkSchema))
		if err != nil {
			compileErr = fmt.Errorf("unmarshaling Neuro SAN schema: %w", err)
			return
		}
		c := jsonschema.NewCompiler()
		if err := c.AddResource("agent_network.schema.json", doc); err != nil {
			compileErr = fmt.Errorf("adding Neuro SAN schema resource: %w", err)
			return
		}
		compiledSch, compileErr = c.Compile("agent_network.schema.json")
	})
	return compiledSch, compileErr
}

// ValidationIssue represents a schema validation failure with JSON Pointer location.
type ValidationIssue struct {
	Pointer string `json:"pointer"`
	Message string `json:"message"`
}

// ValidateAgainstSchema validates parsed network JSON against the pinned Neuro SAN Draft 2020-12 schema.
func ValidateAgainstSchema(rawBytes []byte) ([]ValidationIssue, error) {
	sch, err := getSchema()
	if err != nil {
		return nil, err
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(rawBytes))
	if err != nil {
		return nil, fmt.Errorf("malformed network JSON: %w", err)
	}
	err = sch.Validate(inst)
	if err == nil {
		return nil, nil
	}
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return []ValidationIssue{{Pointer: "/", Message: err.Error()}}, nil
	}
	var issues []ValidationIssue
	collectValidationIssues(ve, &issues)
	if len(issues) == 0 {
		issues = append(issues, ValidationIssue{Pointer: "/", Message: ve.Error()})
	}
	return issues, nil
}

func collectValidationIssues(ve *jsonschema.ValidationError, out *[]ValidationIssue) {
	if len(ve.Causes) == 0 {
		ptr := "/" + strings.Join(ve.InstanceLocation, "/")
		if ptr == "/" && len(ve.InstanceLocation) == 0 {
			ptr = "/"
		}
		*out = append(*out, ValidationIssue{
			Pointer: ptr,
			Message: fmt.Sprintf("%v", ve.ErrorKind),
		})
		return
	}
	for _, c := range ve.Causes {
		collectValidationIssues(c, out)
	}
}

// ParseAndNormalize resolves commondefs, pushes defaults down, and produces a normalized model.AgentNetwork.
func ParseAndNormalize(
	scanID string,
	entry manifest.NetworkEntry,
	m *manifest.Manifest,
	links *manifest.LinksMap,
	siteBaseURL string,
	sourceOrigin string,
	artifactID string,
	sourceURL string,
	rawBytes []byte,
) (*model.AgentNetwork, error) {
	var rawMap map[string]any
	if err := json.Unmarshal(rawBytes, &rawMap); err != nil {
		return nil, fmt.Errorf("malformed network JSON: %w", err)
	}
	if rawMap == nil {
		return nil, errors.New("network definition must be a JSON object")
	}

	resolved := filterConfig(rawMap)
	netName := entry.Name
	if netName == "" {
		netName = "default"
	}

	frontAgent := entry.FrontMan
	if frontAgent == "" {
		frontAgent = findFrontMan(resolved)
	}

	var siteLinks map[string]string
	if links != nil && links.Networks != nil {
		if mLinks, ok := links.Networks[netName]; ok {
			siteLinks = mLinks
		}
	}
	if rawLinks, ok := resolved["links"].(map[string]any); ok {
		if siteLinks == nil {
			siteLinks = make(map[string]string)
		}
		for k, v := range rawLinks {
			if vs, ok := v.(string); ok {
				siteLinks[k] = vs
			}
		}
	}

	var actionTools []string
	if m != nil && m.Actions != nil {
		actionTools = append(actionTools, m.Actions.AgentTools...)
	}
	var allowedPeers []string
	peerMode := ""
	if m != nil {
		allowedPeers = append(allowedPeers, m.AllowedPeers...)
		if m.PeerPolicy != nil {
			peerMode = m.PeerPolicy.Mode
		}
	}

	metaJSON := ""
	if meta, ok := resolved["metadata"]; ok {
		if b, err := json.Marshal(meta); err == nil {
			metaJSON = string(b)
		}
	}
	netDesc := entry.Description
	if netDesc == "" {
		if metaMap, ok := resolved["metadata"].(map[string]any); ok {
			if d, ok := metaMap["description"].(string); ok {
				netDesc = d
			}
		}
	}

	an := &model.AgentNetwork{
		Name:             netName,
		FrontAgent:       frontAgent,
		Description:      netDesc,
		SourceArtifactID: artifactID,
		SourceURL:        sourceURL,
		AllowedPeers:     allowedPeers,
		PeerPolicyMode:   peerMode,
		Links:            siteLinks,
		ActionTools:      actionTools,
		Constraints:      extractConstraints(resolved),
		MetadataJSON:     metaJSON,
		RawNetworkMap:    resolved,
	}
	if m != nil {
		an.RawManifestMap = m.Raw
	}
	if links != nil {
		an.RawLinksMap = links.Raw
	}

	toolsList, _ := resolved["tools"].([]any)
	agentNameSet := make(map[string]struct{}, len(toolsList))
	for _, item := range toolsList {
		if obj, ok := item.(map[string]any); ok {
			if n, ok := obj["name"].(string); ok && n != "" {
				agentNameSet[strings.TrimSpace(n)] = struct{}{}
			}
		}
	}

	for idx, item := range toolsList {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		agName, _ := obj["name"].(string)
		agName = strings.TrimSpace(agName)
		ptr := fmt.Sprintf("/tools/%d", idx)

		fnMap, _ := obj["function"].(map[string]any)
		desc, _ := fnMap["description"].(string)
		if desc == "" {
			desc, _ = obj["description"].(string)
		}
		fnBytes, _ := json.Marshal(fnMap)

		inst, _ := obj["instructions"].(string)
		instHash := ""
		instRedacted := ""
		if inst != "" {
			sum := sha256.Sum256([]byte(inst))
			instHash = hex.EncodeToString(sum[:])
			instRedacted = security.RedactText(inst)
		}

		classStr, _ := obj["class"].(string)
		toolboxStr, _ := obj["toolbox"].(string)
		allowMap, _ := obj["allow"].(map[string]any)
		subTools, _ := obj["tools"].([]any)

		nodeType := "agent"
		if agName == frontAgent && frontAgent != "" {
			nodeType = "front_agent"
		} else if classStr != "" {
			nodeType = "coded_tool"
		} else if toolboxStr != "" {
			nodeType = "local_tool"
		} else if agName != frontAgent && inst != "" {
			nodeType = "helper_agent"
		}

		agMeta, _ := json.Marshal(map[string]any{
			"class":       classStr,
			"toolbox":     toolboxStr,
			"display_as":  obj["display_as"],
			"allow":       allowMap,
			"constraints": extractConstraints(obj),
			"llm_config":  obj["llm_config"],
			"middleware":  obj["middleware"],
		})

		ag := model.Agent{
			ID:                  fmt.Sprintf("%s:%s:%s", scanID, netName, agName),
			ScanID:              scanID,
			NetworkName:         netName,
			AgentName:           agName,
			IsFrontAgent:        agName == frontAgent && frontAgent != "",
			NodeType:            nodeType,
			Description:         security.RedactText(desc),
			InstructionHash:     instHash,
			InstructionRedacted: instRedacted,
			FunctionSchemaJSON:  string(fnBytes),
			MetadataJSON:        string(agMeta),
			Tools:               subTools,
			Class:               classStr,
			Toolbox:             toolboxStr,
			Allow:               allowMap,
			Constraints:         extractConstraints(obj),
			SourcePointer:       ptr,
		}
		an.Agents = append(an.Agents, ag)

		// Extract declared capabilities and peers from this agent's tools list.
		for tidx, tref := range subTools {
			tptr := fmt.Sprintf("%s/tools/%d", ptr, tidx)
			switch tv := tref.(type) {
			case map[string]any:
				// Dictionary-form MCP server ref.
				mcpURL, _ := tv["url"].(string)
				ori := extractOrigin(mcpURL, sourceOrigin)
				capBytes, _ := json.Marshal(tv)
				an.Capabilities = append(an.Capabilities, model.Capability{
					ID:             fmt.Sprintf("%s:%s:%s:mcp:%d", scanID, netName, agName, tidx),
					ScanID:         scanID,
					AgentName:      agName,
					CapabilityName: mcpURL,
					CapabilityType: "mcp",
					EndpointOrigin: ori,
					Effect:         "unknown",
					MetadataJSON:   string(capBytes),
					SourcePointer:  tptr,
				})
			case string:
				if isMCPURL(tv) {
					ori := extractOrigin(tv, sourceOrigin)
					an.Capabilities = append(an.Capabilities, model.Capability{
						ID:             fmt.Sprintf("%s:%s:%s:mcp:%d", scanID, netName, agName, tidx),
						ScanID:         scanID,
						AgentName:      agName,
						CapabilityName: tv,
						CapabilityType: "mcp",
						EndpointOrigin: ori,
						Effect:         "unknown",
						SourcePointer:  tptr,
					})
				} else if isExternalRef(tv) {
					resolvedURL := tv
					if !strings.HasPrefix(strings.ToLower(tv), "http://") && !strings.HasPrefix(strings.ToLower(tv), "https://") && siteBaseURL != "" {
						if rurl, rerr := manifest.ResolveRef(siteBaseURL, tv); rerr == nil {
							resolvedURL = rurl
						}
					}
					ori := extractOrigin(resolvedURL, sourceOrigin)
					peerNetName := extractNetworkNameFromURL(resolvedURL)
					permitted := isPeerPermitted(ori, sourceOrigin, m)
					an.Peers = append(an.Peers, model.PeerNetwork{
						Reference:     tv,
						ResolvedURL:   resolvedURL,
						Origin:        ori,
						NetworkName:   peerNetName,
						SourceAgent:   agName,
						SourcePointer: tptr,
						Permitted:     permitted,
						Resolved:      true,
					})
					an.Capabilities = append(an.Capabilities, model.Capability{
						ID:             fmt.Sprintf("%s:%s:%s:peer:%d", scanID, netName, agName, tidx),
						ScanID:         scanID,
						AgentName:      agName,
						CapabilityName: tv,
						CapabilityType: "external_network",
						EndpointOrigin: ori,
						Effect:         "unknown",
						SourcePointer:  tptr,
					})
				} else if strings.HasPrefix(tv, "website_") {
					actName := strings.TrimPrefix(tv, "website_")
					an.Capabilities = append(an.Capabilities, model.Capability{
						ID:             fmt.Sprintf("%s:%s:%s:act:%d", scanID, netName, agName, tidx),
						ScanID:         scanID,
						AgentName:      agName,
						CapabilityName: actName,
						CapabilityType: "site_action",
						EndpointOrigin: sourceOrigin,
						Effect:         "unknown",
						SourcePointer:  tptr,
					})
				} else if linkedURL, hasLink := siteLinks[tv]; hasLink {
					resolvedLink := linkedURL
					if !strings.HasPrefix(strings.ToLower(linkedURL), "http://") && !strings.HasPrefix(strings.ToLower(linkedURL), "https://") && siteBaseURL != "" {
						if rurl, rerr := manifest.ResolveRef(siteBaseURL, linkedURL); rerr == nil {
							resolvedLink = rurl
						}
					}
					ori := extractOrigin(resolvedLink, sourceOrigin)
					an.Peers = append(an.Peers, model.PeerNetwork{
						Reference:     tv,
						ResolvedURL:   resolvedLink,
						Origin:        ori,
						NetworkName:   extractNetworkNameFromURL(resolvedLink),
						SourceAgent:   agName,
						SourcePointer: tptr,
						Permitted:     isPeerPermitted(ori, sourceOrigin, m),
						Resolved:      true,
					})
				} else if _, exists := agentNameSet[tv]; exists {
					// Internal delegation or coded/toolbox agent.
					an.Capabilities = append(an.Capabilities, model.Capability{
						ID:             fmt.Sprintf("%s:%s:%s:loc:%d", scanID, netName, agName, tidx),
						ScanID:         scanID,
						AgentName:      agName,
						CapabilityName: tv,
						CapabilityType: "local_tool",
						EndpointOrigin: sourceOrigin,
						Effect:         "read",
						SourcePointer:  tptr,
					})
				}
			}
		}

		// Record coded_tool capability if class is present on agent spec itself.
		if classStr != "" {
			an.Capabilities = append(an.Capabilities, model.Capability{
				ID:             fmt.Sprintf("%s:%s:%s:coded", scanID, netName, agName),
				ScanID:         scanID,
				AgentName:      agName,
				CapabilityName: classStr,
				CapabilityType: "coded_tool",
				EndpointOrigin: sourceOrigin,
				Effect:         "unknown",
				SchemaJSON:     string(fnBytes),
				SourcePointer:  ptr + "/class",
			})
		}
	}

	// Also register site actions from manifest that may not have been referenced yet.
	_ = siteBaseURL
	return an, nil
}

// filterConfig mirrors kernel.js filterConfig: expands commondefs and pushes top-level defaults down.
func filterConfig(raw map[string]any) map[string]any {
	b, _ := json.Marshal(raw)
	var cfg map[string]any
	_ = json.Unmarshal(b, &cfg)

	cd, _ := cfg["commondefs"].(map[string]any)
	strs := map[string]string{}
	if rs, ok := cd["replacement_strings"].(map[string]any); ok {
		for k, v := range rs {
			if vs, ok := v.(string); ok {
				strs[k] = vs
			}
		}
	}
	vals, _ := cd["replacement_values"].(map[string]any)

	walkReplace(cfg, strs, vals)

	defaultKeys := []string{
		"llm_config", "verbose", "max_steps", "max_iterations",
		"max_execution_seconds", "max_attempts", "error_formatter", "error_fragments",
	}
	if tools, ok := cfg["tools"].([]any); ok {
		for _, item := range tools {
			agent, ok := item.(map[string]any)
			if !ok {
				continue
			}
			for _, dk := range defaultKeys {
				topVal, hasTop := cfg[dk]
				if !hasTop {
					continue
				}
				agVal, hasAg := agent[dk]
				topMap, topIsMap := topVal.(map[string]any)
				agMap, agIsMap := agVal.(map[string]any)
				if topIsMap && agIsMap {
					agent[dk] = deepMerge(topMap, agMap)
				} else if !hasAg {
					agent[dk] = topVal
				}
			}
		}
	}
	return cfg
}

func walkReplace(v any, strs map[string]string, vals map[string]any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			x[k] = walkReplace(val, strs, vals)
		}
		return x
	case []any:
		for i, val := range x {
			x[i] = walkReplace(val, strs, vals)
		}
		return x
	case string:
		if val, ok := vals[x]; ok {
			return val
		}
		if len(strs) == 0 {
			return x
		}
		return tokenRe.ReplaceAllStringFunc(x, func(m string) string {
			key := m[1 : len(m)-1]
			if rep, ok := strs[key]; ok {
				return rep
			}
			return m
		})
	default:
		return v
	}
}

func deepMerge(base, over map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(over))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range over {
		if bv, ok := out[k].(map[string]any); ok {
			if ov, ok2 := v.(map[string]any); ok2 {
				out[k] = deepMerge(bv, ov)
				continue
			}
		}
		out[k] = v
	}
	return out
}

func findFrontMan(cfg map[string]any) string {
	tools, _ := cfg["tools"].([]any)
	for _, item := range tools {
		ag, ok := item.(map[string]any)
		if !ok {
			continue
		}
		inst, _ := ag["instructions"].(string)
		cls, _ := ag["class"].(string)
		tb, _ := ag["toolbox"].(string)
		if inst != "" && cls == "" && tb == "" {
			if name, _ := ag["name"].(string); name != "" {
				return strings.TrimSpace(name)
			}
		}
	}
	if len(tools) > 0 {
		if ag, ok := tools[0].(map[string]any); ok {
			if name, _ := ag["name"].(string); name != "" {
				return strings.TrimSpace(name)
			}
		}
	}
	return ""
}

func extractConstraints(obj map[string]any) model.ExecutionConstraint {
	return model.ExecutionConstraint{
		MaxSteps:            intPtr(obj["max_steps"]),
		MaxIterations:       intPtr(obj["max_iterations"]),
		MaxExecutionSeconds: intPtr(obj["max_execution_seconds"]),
		MaxAttempts:         intPtr(obj["max_attempts"]),
		RequestTimeoutSecs:  intPtr(obj["request_timeout_seconds"]),
		MaxMessageHistory:   intPtr(obj["max_message_history"]),
	}
}

func intPtr(v any) *int {
	switch x := v.(type) {
	case float64:
		n := int(x)
		return &n
	case int:
		return &x
	default:
		return nil
	}
}

func isExternalRef(s string) bool {
	ls := strings.ToLower(s)
	return strings.HasPrefix(ls, "http://") || strings.HasPrefix(ls, "https://") || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../")
}

func isMCPURL(s string) bool {
	ls := strings.ToLower(s)
	if !strings.HasPrefix(ls, "http://") && !strings.HasPrefix(ls, "https://") {
		return false
	}
	return strings.Contains(ls, "/mcp/") || strings.HasSuffix(ls, "/mcp") || strings.Contains(ls, "//mcp.") || strings.Contains(ls, ".mcp.")
}

func extractOrigin(rawURL, fallback string) string {
	if strings.HasPrefix(rawURL, "/") || strings.HasPrefix(rawURL, "./") || strings.HasPrefix(rawURL, "../") {
		return fallback
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func extractNetworkNameFromURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segs) == 0 {
		return ""
	}
	return segs[len(segs)-1]
}

func isPeerPermitted(origin, selfOrigin string, m *manifest.Manifest) bool {
	if origin == "" || origin == selfOrigin {
		return true
	}
	if m == nil {
		return false
	}
	if m.PeerPolicy != nil {
		for _, denied := range m.PeerPolicy.DenyOrigins {
			if strings.EqualFold(strings.TrimRight(denied, "/"), origin) {
				return false
			}
		}
		if strings.EqualFold(m.PeerPolicy.Mode, "open") {
			return true
		}
	}
	for _, allowed := range m.AllowedPeers {
		a := strings.TrimRight(strings.TrimSpace(allowed), "/")
		if a == "*" || strings.EqualFold(a, origin) {
			return true
		}
	}
	return false
}
