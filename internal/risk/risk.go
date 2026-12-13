package risk

import (
	"math"
	"sort"
	"strings"

	"github.com/agenttrust/agenttrust/internal/model"
)

const FormulaVersion = "v2.0.0"

// SeverityPoints maps severity to hackathon trust penalty points (Critical -25, High -15, Medium -7, Low -3, Info 0).
func SeverityPoints(sev model.Severity) float64 {
	switch sev {
	case model.SevCritical:
		return 25
	case model.SevHigh:
		return 15
	case model.SevMedium:
		return 7
	case model.SevLow:
		return 3
	default:
		return 0
	}
}

// ConfidenceMultiplier maps confidence to multiplier so heuristic matches do not over-penalize.
func ConfidenceMultiplier(conf model.Confidence) float64 {
	switch conf {
	case model.ConfConfirmed:
		return 1.00
	case model.ConfLikely:
		return 0.75
	case model.ConfHeuristic:
		return 0.40
	default:
		return 0.00
	}
}

// TrustClassification returns the hackathon Trust Score classification label (100 -> 0).
func TrustClassification(score int, insufficient bool) string {
	if insufficient {
		return "Insufficient evidence"
	}
	switch {
	case score >= 90:
		return "High confidence"
	case score >= 75:
		return "Generally trusted"
	case score >= 50:
		return "Caution"
	case score >= 25:
		return "High risk"
	default:
		return "Critical risk"
	}
}

// RiskBand returns the display band for a 0-100 inverted risk index (100 - TrustScore).
func RiskBand(score int) string {
	switch {
	case score <= 10:
		return "Low observed static risk"
	case score <= 25:
		return "Guarded"
	case score <= 50:
		return "Elevated"
	case score <= 75:
		return "High"
	default:
		return "Very high"
	}
}

type categoryDef struct {
	key    string
	label  string
	weight int
}

var categoryDefs = []categoryDef{
	{key: "identity_provenance", label: "Identity & provenance", weight: 15},
	{key: "network_transparency", label: "Network transparency", weight: 15},
	{key: "capability_safety", label: "Capability safety", weight: 20},
	{key: "instruction_safety", label: "Instruction safety", weight: 20},
	{key: "data_privacy", label: "Data privacy", weight: 15},
	{key: "interaction_peer_safety", label: "Interaction & peer safety", weight: 15},
}

func mapFindingCategoryKey(f model.Finding) string {
	switch f.RuleID {
	case "AT-PUB-003", "AT-PUB-004", "AT-PUB-005":
		return "identity_provenance"
	}
	switch strings.ToUpper(f.Category) {
	case "PROVENANCE":
		return "identity_provenance"
	case "PUBLICATION", "INTEROPERABILITY":
		return "network_transparency"
	case "CAPABILITIES", "EXECUTION":
		return "capability_safety"
	case "INSTRUCTIONS":
		return "instruction_safety"
	case "DATA_CREDENTIALS":
		return "data_privacy"
	case "PEER_DELEGATION":
		return "interaction_peer_safety"
	default:
		return "network_transparency"
	}
}

// Evaluate computes per-finding points, deduplicated risk index, coverage %, and conformance status.
func Evaluate(
	findings []model.Finding,
	ruleResults []model.RuleResult,
	artifacts []model.Artifact,
	nets []model.AgentNetwork,
	graph model.NormalizedGraph,
	browserProbe *model.BrowserProbe,
	limitations []string,
	unassessed []string,
) ([]model.Finding, model.ScanSummary) {
	sum := model.ScanSummary{
		RiskFormulaVersion:     FormulaVersion,
		ArtifactsRetrieved:     len(artifacts),
		ArtifactsNotAssessed:   len(unassessed),
		Limitations:            limitations,
		UnassessedCapabilities: unassessed,
	}

	seenDedup := make(map[string]struct{}, len(findings))
	totalPoints := 0.0
	catPenalties := make(map[string]float64, len(categoryDefs))
	hasBlockingFailure := false
	hasMandatoryPubFailure := false

	for i := range findings {
		f := &findings[i]
		expMult := f.ExposureMultiplier
		if expMult <= 0 {
			expMult = 1.0
		}
		pts := SeverityPoints(f.Severity) * ConfidenceMultiplier(f.Confidence) * expMult
		f.Points = math.Round(pts*100) / 100

		switch f.Severity {
		case model.SevCritical:
			sum.CriticalFindings++
			if f.Confidence == model.ConfConfirmed {
				sum.CriticalPresent = true
			}
		case model.SevHigh:
			sum.HighFindings++
		case model.SevMedium:
			sum.MediumFindings++
		case model.SevLow:
			sum.LowFindings++
		case model.SevInfo:
			sum.InfoFindings++
		}

		if isMandatoryProfileFailure(f.RuleID) {
			hasMandatoryPubFailure = true
		}
		if f.RuleID == "AT-PUB-001" || f.RuleID == "AT-PUB-002" || f.RuleID == "AT-PUB-006" || f.RuleID == "AT-PUB-007" {
			hasBlockingFailure = true
		}

		if _, dup := seenDedup[f.DedupKey]; !dup {
			seenDedup[f.DedupKey] = struct{}{}
			totalPoints += pts
			catPenalties[mapFindingCategoryKey(*f)] += pts
		}
	}

	insufficient := len(nets) == 0
	sum.InsufficientEvidence = insufficient

	if insufficient {
		sum.TrustScore = 0
		sum.TrustClassification = TrustClassification(0, true)
		sum.RiskIndex = 100
		sum.RiskBand = "Insufficient evidence"
		for _, cd := range categoryDefs {
			sum.CategoryScores = append(sum.CategoryScores, model.CategoryScore{
				Key: cd.key, Label: cd.label, Weight: cd.weight, Score: 0, Penalty: cd.weight,
			})
		}
	} else {
		trust := 100 - int(math.Round(totalPoints))
		if trust < 0 {
			trust = 0
		}
		if trust > 100 {
			trust = 100
		}
		sum.TrustScore = trust
		sum.TrustClassification = TrustClassification(trust, false)
		sum.RiskIndex = 100 - trust
		sum.RiskBand = RiskBand(sum.RiskIndex)
		for _, cd := range categoryDefs {
			p := int(math.Round(catPenalties[cd.key]))
			if p > cd.weight {
				p = cd.weight
			}
			if p < 0 {
				p = 0
			}
			sum.CategoryScores = append(sum.CategoryScores, model.CategoryScore{
				Key: cd.key, Label: cd.label, Weight: cd.weight, Score: cd.weight - p, Penalty: p,
			})
		}
	}

	// Coverage: (PASS + FINDING) / (PASS + FINDING + NOT_ASSESSED + ERROR) * 100
	var assessed, denom int
	hasNotAssessedOrErr := false
	for _, rr := range ruleResults {
		switch rr.Outcome {
		case model.OutcomePass, model.OutcomeFinding:
			assessed++
			denom++
		case model.OutcomeNotAssessed, model.OutcomeError:
			denom++
			hasNotAssessedOrErr = true
		case model.OutcomeNotApplicable:
			// Excluded from denominator per PRD Section 8.4.
		}
	}
	if denom > 0 {
		sum.CoveragePercent = math.Round((float64(assessed)/float64(denom))*10000) / 100
	}

	// Inventory counts
	extOrigins := make(map[string]struct{})
	mcpCount := 0
	actionCount := 0
	for _, n := range nets {
		sum.AgentCount += len(n.Agents)
		actionCount += len(n.ActionTools)
		for _, c := range n.Capabilities {
			if c.CapabilityType == "mcp" {
				mcpCount++
			}
		}
	}
	for _, e := range graph.Edges {
		if e.IsExternal && e.TargetOrigin != "" && e.EdgeType != "data_forwarding" {
			extOrigins[e.TargetOrigin] = struct{}{}
		}
		if e.EdgeType == "unresolved_reference" || e.ResolvedStatus == "unresolved" {
			sum.UnresolvedRefCount++
		}
	}
	for o := range extOrigins {
		sum.ExternalPeerOrigins = append(sum.ExternalPeerOrigins, o)
	}
	sort.Strings(sum.ExternalPeerOrigins)
	sum.ExternalPeerOriginCount = len(sum.ExternalPeerOrigins)
	sum.MCPDescriptorCount = mcpCount
	sum.SiteActionCount = actionCount

	// Conformance status per PRD Section 8.5.
	corsFailed := false
	if browserProbe != nil {
		for _, r := range browserProbe.Results {
			if !r.Accessible {
				corsFailed = true
				break
			}
		}
	} else {
		for _, a := range artifacts {
			if a.HTTPStatus == 200 && a.CORSStatus == "missing" && (a.ArtifactType == "manifest" || a.ArtifactType == "network") {
				corsFailed = true
			}
		}
	}

	switch {
	case len(nets) == 0 && hasBlockingFailure:
		sum.ConformanceStatus = model.ConfNotProfiled
	case hasMandatoryPubFailure || corsFailed:
		sum.ConformanceStatus = model.ConfNonConformant
	case hasNotAssessedOrErr || len(unassessed) > 0:
		sum.ConformanceStatus = model.ConfPartial
	default:
		sum.ConformanceStatus = model.ConfConformant
	}

	return findings, sum
}

func isMandatoryProfileFailure(ruleID string) bool {
	switch ruleID {
	case "AT-PUB-001", "AT-PUB-002", "AT-PUB-003", "AT-PUB-004",
		"AT-PUB-005", "AT-PUB-006", "AT-PUB-007", "AT-PUB-008",
		"AT-PUB-009", "AT-PUB-010", "AT-PUB-011", "AT-PEER-003":
		return true
	default:
		return false
	}
}
