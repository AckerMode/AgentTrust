package diff

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"

	"github.com/agenttrust/agenttrust/internal/model"
)

// ScanSnapshot holds the persisted parsed structures of a scan for structural diffing.
type ScanSnapshot struct {
	Run       model.ScanRun
	Artifacts []model.Artifact
	Agents    []model.Agent
	Edges     []model.GraphEdge
	Caps      []model.Capability
	Findings  []model.Finding
}

// ChangeItem describes a single semantic difference between two scans.
type ChangeItem struct {
	ChangeType string `json:"change_type"` // AGENT_ADDED, AGENT_REMOVED, FRONT_AGENT_CHANGED, TOOL_ADDED, TOOL_REMOVED, MCP_ENDPOINT_CHANGED, PEER_ORIGIN_ADDED, PEER_ORIGIN_REMOVED, INPUT_SCHEMA_CHANGED, INSTRUCTION_CHANGED, PRIVATE_CONTEXT_RULE_CHANGED, EXECUTION_SETTING_CHANGED, CODED_TOOL_CHANGED, ARTIFACT_HASH_CHANGED
	Resource   string `json:"resource"`
	Before     string `json:"before,omitempty"`
	After      string `json:"after,omitempty"`
	Detail     string `json:"detail"`
}

// ComparisonResult holds structural drift and finding deltas (PRD Section 11.3 & 11.4).
type ComparisonResult struct {
	BaselineScanID   string          `json:"baseline_scan_id"`
	CurrentScanID    string          `json:"current_scan_id"`
	TrustDelta       int             `json:"trust_delta"`
	RiskDelta        int             `json:"risk_delta"`
	CoverageDelta    float64         `json:"coverage_delta"`
	Changes          []ChangeItem    `json:"changes"`
	NewFindings      []model.Finding `json:"new_findings"`
	ResolvedFindings []model.Finding `json:"resolved_findings"`
	Summary          map[string]int  `json:"summary"`
}

// Compare performs semantic structural comparison between baseline and current snapshots.
// It normalizes JSON maps rather than comparing raw key ordering.
func Compare(base, curr ScanSnapshot) ComparisonResult {
	res := ComparisonResult{
		BaselineScanID: base.Run.ID,
		CurrentScanID:  curr.Run.ID,
		TrustDelta:     curr.Run.TrustScore - base.Run.TrustScore,
		RiskDelta:      curr.Run.RiskIndex - base.Run.RiskIndex,
		CoverageDelta:  curr.Run.CoveragePercent - base.Run.CoveragePercent,
		Summary:        make(map[string]int),
	}

	addChange := func(ct, resource, before, after, detail string) {
		res.Changes = append(res.Changes, ChangeItem{
			ChangeType: ct, Resource: resource, Before: before, After: after, Detail: detail,
		})
		res.Summary[ct]++
	}

	// 1. Artifact hashes
	baseArts := make(map[string]model.Artifact)
	for _, a := range base.Artifacts {
		baseArts[a.ArtifactType+"|"+a.SourceURL] = a
	}
	for _, a := range curr.Artifacts {
		key := a.ArtifactType + "|" + a.SourceURL
		if prev, ok := baseArts[key]; ok && prev.ContentSHA256 != a.ContentSHA256 {
			addChange("ARTIFACT_HASH_CHANGED", a.SourceURL, prev.ContentSHA256, a.ContentSHA256,
				"Artifact content digest changed ("+a.ArtifactType+")")
		}
	}

	// 2. Agents (added, removed, front agent, instruction, schema, private context, execution, coded tool)
	baseAg := make(map[string]model.Agent, len(base.Agents))
	currAg := make(map[string]model.Agent, len(curr.Agents))
	var baseFront, currFront string
	for _, a := range base.Agents {
		baseAg[a.AgentName] = a
		if a.IsFrontAgent {
			baseFront = a.AgentName
		}
	}
	for _, a := range curr.Agents {
		currAg[a.AgentName] = a
		if a.IsFrontAgent {
			currFront = a.AgentName
		}
	}
	if baseFront != currFront && (baseFront != "" || currFront != "") {
		addChange("FRONT_AGENT_CHANGED", "front_agent", baseFront, currFront, "Front agent changed")
	}

	for name, cur := range currAg {
		prev, existed := baseAg[name]
		if !existed {
			addChange("AGENT_ADDED", name, "", name, "New agent added to network")
			continue
		}
		if prev.InstructionHash != cur.InstructionHash {
			addChange("INSTRUCTION_CHANGED", name, prev.InstructionHash, cur.InstructionHash, "Agent instructions modified")
		}
		if canonicalJSONHash(prev.FunctionSchemaJSON) != canonicalJSONHash(cur.FunctionSchemaJSON) {
			addChange("INPUT_SCHEMA_CHANGED", name, "changed", "updated", "Agent function/input schema changed")
		}
		prevMeta := parseMetaMap(prev.MetadataJSON)
		currMeta := parseMetaMap(cur.MetadataJSON)
		if canonicalObjHash(prevMeta["allow"]) != canonicalObjHash(currMeta["allow"]) {
			addChange("PRIVATE_CONTEXT_RULE_CHANGED", name, "changed", "updated", "Agent allow/sly_data rules changed")
		}
		if canonicalObjHash(prevMeta["constraints"]) != canonicalObjHash(currMeta["constraints"]) {
			addChange("EXECUTION_SETTING_CHANGED", name, "changed", "updated", "Agent execution constraints changed")
		}
		if prevMeta["class"] != currMeta["class"] {
			addChange("CODED_TOOL_CHANGED", name, str(prevMeta["class"]), str(currMeta["class"]), "Coded tool metadata changed")
		}
	}
	for name := range baseAg {
		if _, exists := currAg[name]; !exists {
			addChange("AGENT_REMOVED", name, name, "", "Agent removed from network")
		}
	}

	// 3. Tools & MCP endpoints
	baseTools := capMap(base.Caps)
	currTools := capMap(curr.Caps)
	for k, c := range currTools {
		if _, ok := baseTools[k]; !ok {
			if c.CapabilityType == "mcp" {
				addChange("MCP_ENDPOINT_CHANGED", c.AgentName, "", c.CapabilityName, "MCP endpoint added: "+c.CapabilityName)
			} else {
				addChange("TOOL_ADDED", c.AgentName, "", c.CapabilityName, "Capability added: "+c.CapabilityName)
			}
		}
	}
	for k, c := range baseTools {
		if _, ok := currTools[k]; !ok {
			if c.CapabilityType == "mcp" {
				addChange("MCP_ENDPOINT_CHANGED", c.AgentName, c.CapabilityName, "", "MCP endpoint removed: "+c.CapabilityName)
			} else {
				addChange("TOOL_REMOVED", c.AgentName, c.CapabilityName, "", "Capability removed: "+c.CapabilityName)
			}
		}
	}

	// 4. Peer origins
	basePeers := extOriginSet(base.Edges)
	currPeers := extOriginSet(curr.Edges)
	for o := range currPeers {
		if _, ok := basePeers[o]; !ok {
			addChange("PEER_ORIGIN_ADDED", o, "", o, "External peer origin added")
		}
	}
	for o := range basePeers {
		if _, ok := currPeers[o]; !ok {
			addChange("PEER_ORIGIN_REMOVED", o, o, "", "External peer origin removed")
		}
	}

	// 5. Findings delta
	baseF := make(map[string]model.Finding, len(base.Findings))
	currF := make(map[string]model.Finding, len(curr.Findings))
	for _, f := range base.Findings {
		baseF[f.DedupKey] = f
	}
	for _, f := range curr.Findings {
		currF[f.DedupKey] = f
		if _, ok := baseF[f.DedupKey]; !ok {
			res.NewFindings = append(res.NewFindings, f)
		}
	}
	for k, f := range baseF {
		if _, ok := currF[k]; !ok {
			res.ResolvedFindings = append(res.ResolvedFindings, f)
		}
	}

	sort.Slice(res.Changes, func(i, j int) bool {
		if res.Changes[i].ChangeType == res.Changes[j].ChangeType {
			return res.Changes[i].Resource < res.Changes[j].Resource
		}
		return res.Changes[i].ChangeType < res.Changes[j].ChangeType
	})
	sortFindings := func(list []model.Finding) {
		sort.Slice(list, func(i, j int) bool {
			if list[i].Points != list[j].Points {
				return list[i].Points > list[j].Points
			}
			if list[i].RuleID != list[j].RuleID {
				return list[i].RuleID < list[j].RuleID
			}
			return list[i].AffectedResource < list[j].AffectedResource
		})
	}
	sortFindings(res.NewFindings)
	sortFindings(res.ResolvedFindings)
	return res
}

func canonicalJSONHash(raw string) string {
	if raw == "" || raw == "null" {
		return ""
	}
	var v any
	if json.Unmarshal([]byte(raw), &v) != nil {
		return raw
	}
	return canonicalObjHash(v)
}

func canonicalObjHash(v any) string {
	if v == nil {
		return ""
	}
	// encoding/json sorts map keys deterministically in Go.
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

func parseMetaMap(raw string) map[string]any {
	var m map[string]any
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &m)
	}
	if m == nil {
		m = map[string]any{}
	}
	return m
}

func str(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func capMap(caps []model.Capability) map[string]model.Capability {
	m := make(map[string]model.Capability, len(caps))
	for _, c := range caps {
		m[c.AgentName+"|"+c.CapabilityType+"|"+c.CapabilityName] = c
	}
	return m
}

func extOriginSet(edges []model.GraphEdge) map[string]struct{} {
	s := make(map[string]struct{})
	for _, e := range edges {
		if e.IsExternal && e.TargetOrigin != "" {
			s[e.TargetOrigin] = struct{}{}
		}
	}
	return s
}
