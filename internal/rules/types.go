package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/agenttrust/agenttrust/internal/manifest"
	"github.com/agenttrust/agenttrust/internal/model"
	"github.com/agenttrust/agenttrust/internal/network"
)

// RuleMeta captures all mandatory PRD Section 7.2 rule metadata fields.
type RuleMeta struct {
	RuleID                 string           `json:"rule_id"`
	RuleVersion            string           `json:"rule_version"`
	Title                  string           `json:"title"`
	Description            string           `json:"description"`
	Category               string           `json:"category"`
	DefaultSeverity        model.Severity   `json:"default_severity"`
	DefaultConfidence      model.Confidence `json:"default_confidence"`
	Applicability          string           `json:"applicability"`
	DetectionLogic         string           `json:"detection_logic"`
	EvidenceRequirements   string           `json:"evidence_requirements"`
	RemediationGuidance    string           `json:"remediation_guidance"`
	FalsePositiveNotes     string           `json:"false_positive_notes"`
	OWASPMappings          []string         `json:"owasp_mappings"`
	TestFixtureIDs         []string         `json:"test_fixture_ids"`
	DocumentationReference string           `json:"documentation_reference"`
}

// EvalContext provides deterministic, read-only parsed artifacts to each rule.
type EvalContext struct {
	ScanID             string
	ProfileVersion     string
	TargetURL          string
	TargetOrigin       string
	ManifestArtifact   *model.Artifact
	Manifest           *manifest.Manifest
	ManifestParseErr   error
	NetworkArtifacts   map[string]*model.Artifact // keyed by network name or source URL
	LinksArtifact      *model.Artifact
	Links              *manifest.LinksMap
	Networks           []model.AgentNetwork
	SchemaIssues       map[string][]network.ValidationIssue // keyed by network name
	Graph              model.NormalizedGraph
	Cycles             [][]string
	MaxDepth           int
	UnresolvedRefs     []string
	PreviousArtifacts  map[string]string // artifact_type+url -> previous SHA-256
	MaxSafeSteps       int
	MaxSafeExecSeconds int
	MaxSafeDepth       int
}

// Rule is an individually testable deterministic rule.
type Rule struct {
	Meta RuleMeta
	Eval func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string)
}

// Registry holds all registered deterministic rules.
type Registry struct {
	rules []Rule
	byID  map[string]Rule
}

// DefaultRegistry builds the full AgentTrust baseline rule catalogue (PRD Section 7.3).
func DefaultRegistry() *Registry {
	var all []Rule
	all = append(all, publicationRules()...)
	all = append(all, peerRules()...)
	all = append(all, capabilityRules()...)
	all = append(all, dataRules()...)
	all = append(all, instructionRules()...)
	all = append(all, executionRules()...)
	all = append(all, provenanceRules()...)

	byID := make(map[string]Rule, len(all))
	for _, r := range all {
		byID[r.Meta.RuleID] = r
	}
	return &Registry{rules: all, byID: byID}
}

func (r *Registry) ListMeta() []RuleMeta {
	out := make([]RuleMeta, 0, len(r.rules))
	for _, rule := range r.rules {
		out = append(out, rule.Meta)
	}
	return out
}

func (r *Registry) Get(ruleID string) (Rule, bool) {
	rule, ok := r.byID[strings.ToUpper(strings.TrimSpace(ruleID))]
	return rule, ok
}

// EvaluateAll executes every rule deterministically and deduplicates findings per PRD Section 8.2.
func (r *Registry) EvaluateAll(ctx *EvalContext) ([]model.Finding, []model.RuleResult) {
	if ctx.MaxSafeSteps <= 0 {
		ctx.MaxSafeSteps = 30
	}
	if ctx.MaxSafeExecSeconds <= 0 {
		ctx.MaxSafeExecSeconds = 300
	}
	if ctx.MaxSafeDepth <= 0 {
		ctx.MaxSafeDepth = 4
	}

	var findings []model.Finding
	results := make([]model.RuleResult, 0, len(r.rules))
	seenDedup := make(map[string]struct{})

	for _, rule := range r.rules {
		outcome, fList, reason := rule.Eval(ctx)
		results = append(results, model.RuleResult{
			ID:          fmt.Sprintf("%s:rr:%s", ctx.ScanID, rule.Meta.RuleID),
			ScanID:      ctx.ScanID,
			RuleID:      rule.Meta.RuleID,
			RuleVersion: rule.Meta.RuleVersion,
			Outcome:     outcome,
			Reason:      reason,
		})
		for _, f := range fList {
			if _, exists := seenDedup[f.DedupKey]; exists {
				continue
			}
			seenDedup[f.DedupKey] = struct{}{}
			findings = append(findings, f)
		}
	}
	return findings, results
}

func makeFinding(
	ctx *EvalContext,
	meta RuleMeta,
	sev model.Severity,
	conf model.Confidence,
	assessmentKind string,
	exposureMult float64,
	affectedResource string,
	art *model.Artifact,
	pointer string,
	evidence string,
	explanation string,
	impact string,
	preconditions string,
	remediation string,
) model.Finding {
	if sev == "" {
		sev = meta.DefaultSeverity
	}
	if conf == "" {
		conf = meta.DefaultConfidence
	}
	if remediation == "" {
		remediation = meta.RemediationGuidance
	}
	artID, artURL, artHash := "", "", ""
	if art != nil {
		artID = art.ID
		artURL = art.FinalURL
		if artURL == "" {
			artURL = art.SourceURL
		}
		artHash = art.ContentSHA256
	}
	dedupKey := fmt.Sprintf("%s|%s|%s", meta.RuleID, affectedResource, pointer)
	idSum := sha256.Sum256([]byte(ctx.ScanID + "|" + dedupKey))
	return model.Finding{
		ID:                 "fnd_" + hex.EncodeToString(idSum[:8]),
		ScanID:             ctx.ScanID,
		RuleID:             meta.RuleID,
		RuleVersion:        meta.RuleVersion,
		Category:           meta.Category,
		Title:              meta.Title,
		Severity:           sev,
		Confidence:         conf,
		Status:             "OPEN",
		AffectedResource:   affectedResource,
		SourceArtifactID:   artID,
		ArtifactURL:        artURL,
		ArtifactHash:       artHash,
		JSONPointer:        pointer,
		EvidenceRedacted:   evidence,
		Explanation:        explanation,
		PotentialImpact:    impact,
		Preconditions:      preconditions,
		Recommendation:     remediation,
		OWASPMappings:      meta.OWASPMappings,
		AssessmentKind:     assessmentKind,
		ExposureMultiplier: exposureMult,
		DedupKey:           dedupKey,
	}
}
