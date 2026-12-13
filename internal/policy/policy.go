package policy

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"github.com/agenttrust/agenttrust/internal/fetch"
)

type OperationEffect string

const (
	EffectRead         OperationEffect = "READ"
	EffectWrite        OperationEffect = "WRITE"
	EffectIrreversible OperationEffect = "IRREVERSIBLE"
	EffectUnknown      OperationEffect = "UNKNOWN"
)

type DecisionType string

const (
	DecisionAllow                 DecisionType = "ALLOW"
	DecisionAllowWithRestrictions DecisionType = "ALLOW_WITH_RESTRICTIONS"
	DecisionRequireApproval       DecisionType = "REQUIRE_APPROVAL"
	DecisionDeny                  DecisionType = "DENY"
)

// EvalRequest mirrors PRD Section 10.2 policy inputs.
type EvalRequest struct {
	CallerOrigin             string          `json:"caller_origin"`
	DestinationOrigin        string          `json:"destination_origin"`
	CallerNetworkIdentity    string          `json:"caller_network_identity"`
	DestinationNetworkID     string          `json:"destination_network_identity"`
	AgentName                string          `json:"agent_name"`
	ToolName                 string          `json:"tool_name"`
	OperationEffect          OperationEffect `json:"operation_effect"`
	RequestedCapability      string          `json:"requested_capability"`
	DataClassesRequested     []string        `json:"data_classes_requested"`
	IsRemote                 bool            `json:"is_remote"`
	OriginKnown              bool            `json:"origin_known"`
	UserApprovedOrigin       bool            `json:"user_approved_origin"`
	DelegationDepth          int             `json:"delegation_depth"`
	CurrentRemoteCalls       int             `json:"current_remote_calls"`
	ConcurrentOps            int             `json:"concurrent_ops"`
	ElapsedSeconds           int             `json:"elapsed_seconds"`
	TransferBYOKKey          bool            `json:"transfer_byok_key,omitempty"`
	OverrideCallerRouter     bool            `json:"override_caller_router,omitempty"`
	BroadPrivateForwarding   bool            `json:"broad_private_forwarding,omitempty"`
	UserApprovedIrreversible bool            `json:"user_approved_irreversible,omitempty"`
}

// Profile defines deterministic policy thresholds and origin lists (PRD Section 10.6).
type Profile struct {
	ID                          string   `json:"id"`
	Name                        string   `json:"name"`
	Version                     int      `json:"version"`
	AllowedOrigins              []string `json:"allowed_origins"`
	DeniedOrigins               []string `json:"denied_origins"`
	AllowedPrivateDataFields    []string `json:"allowed_private_data_fields"`
	BlockedTools                []string `json:"blocked_tools"`
	MaxDelegationDepth          int      `json:"max_delegation_depth"`
	MaxRemoteCalls              int      `json:"max_remote_calls"`
	MaxConcurrentOps            int      `json:"max_concurrent_ops"`
	MaxExecutionSeconds         int      `json:"max_execution_seconds"`
	RequireApprovalNewOrigin    bool     `json:"require_approval_new_origin"`
	RequireApprovalExternalMCP  bool     `json:"require_approval_external_mcp"`
	RequireApprovalExtWrites    bool     `json:"require_approval_external_writes"`
	RequireApprovalIrreversible bool     `json:"require_approval_irreversible"`
	DenyPrivateContextCrossNet  bool     `json:"deny_private_context_cross_network"`
	DenyPrivateIPDestinations   bool     `json:"deny_private_ip_destinations"`
}

// MatchedRule identifies a policy rule that triggered during evaluation.
type MatchedRule struct {
	RuleID  string       `json:"rule_id"`
	Outcome DecisionType `json:"outcome"`
	Reason  string       `json:"reason"`
}

// Decision captures the full PRD Section 10.7 policy simulation report.
type Decision struct {
	InputRequest            EvalRequest    `json:"input_request"`
	MatchedRules            []MatchedRule  `json:"matched_rules"`
	FinalDecision           DecisionType   `json:"final_decision"`
	Reason                  string         `json:"reason"`
	RequiredApprovals       []string       `json:"required_approvals"`
	FieldsRemoved           []string       `json:"fields_removed"`
	ToolsRestricted         []string       `json:"tools_restricted"`
	ExecutionLimits         map[string]int `json:"execution_limits"`
	PreventedMorePermissive string         `json:"prevented_more_permissive"`
	EnforcementScopeNotice  string         `json:"enforcement_scope_notice"`
}

// ExecutionAdapter defines the PRD Section 15.3 enforcement hook for future/controlled runtimes.
type ExecutionAdapter interface {
	BlockExecution(reason string) error
	PromptApproval(approvals []string) (bool, error)
	StripPrivateFields(fields []string) error
}

// DefaultProfile returns the baseline PRD Section 10.6 policy profile.
func DefaultProfile() Profile {
	return Profile{
		ID:                          "default-safe-v1",
		Name:                        "AgentTrust Default Safe Policy",
		Version:                     1,
		AllowedOrigins:              []string{},
		DeniedOrigins:               []string{},
		AllowedPrivateDataFields:    []string{},
		BlockedTools:                []string{},
		MaxDelegationDepth:          4,
		MaxRemoteCalls:              10,
		MaxConcurrentOps:            4,
		MaxExecutionSeconds:         120,
		RequireApprovalNewOrigin:    true,
		RequireApprovalExternalMCP:  true,
		RequireApprovalExtWrites:    true,
		RequireApprovalIrreversible: true,
		DenyPrivateContextCrossNet:  true,
		DenyPrivateIPDestinations:   true,
	}
}

// EvaluateRequest deterministically evaluates req against policy without any LLM.
// Priority: DENY > REQUIRE_APPROVAL > ALLOW_WITH_RESTRICTIONS > ALLOW.
func EvaluateRequest(req EvalRequest, p Profile) Decision {
	dec := Decision{
		InputRequest: req,
		ExecutionLimits: map[string]int{
			"max_delegation_depth":  p.MaxDelegationDepth,
			"max_remote_calls":      p.MaxRemoteCalls,
			"max_concurrent_ops":    p.MaxConcurrentOps,
			"max_execution_seconds": p.MaxExecutionSeconds,
		},
		EnforcementScopeNotice: "Policy simulation evaluates rules deterministically; enforcement applies only within runtimes or gateways controlled by AgentTrust.",
	}

	var matched []MatchedRule
	add := func(id string, out DecisionType, reason string) {
		matched = append(matched, MatchedRule{RuleID: id, Outcome: out, Reason: reason})
	}

	// 1. Hard DENY checks
	if req.TransferBYOKKey {
		add("POL-DENY-BYOK", DecisionDeny, "BYOK model keys must never be transferred to peer sites.")
	}
	if req.OverrideCallerRouter {
		add("POL-DENY-ROUTER", DecisionDeny, "Peer networks must never override the caller's active model router.")
	}
	if req.BroadPrivateForwarding {
		add("POL-DENY-BROAD-SLY", DecisionDeny, "Broad or wildcard private-context forwarding is denied.")
	}
	sameOrigin := req.CallerOrigin != "" && strings.EqualFold(strings.TrimRight(req.CallerOrigin, "/"), strings.TrimRight(req.DestinationOrigin, "/"))
	if p.DenyPrivateIPDestinations && (!sameOrigin || req.IsRemote) && isPrivateOrMetadataDestination(req.DestinationOrigin) {
		add("POL-DENY-PRIVATE-IP", DecisionDeny, fmt.Sprintf("Destination %q targets a private, loopback, link-local, or metadata address.", req.DestinationOrigin))
	}
	for _, d := range p.DeniedOrigins {
		if strings.EqualFold(strings.TrimRight(d, "/"), strings.TrimRight(req.DestinationOrigin, "/")) {
			add("POL-DENY-ORIGIN", DecisionDeny, fmt.Sprintf("Destination origin %q is explicitly denied by policy.", req.DestinationOrigin))
		}
	}
	for _, bt := range p.BlockedTools {
		if strings.EqualFold(bt, req.ToolName) {
			add("POL-DENY-TOOL", DecisionDeny, fmt.Sprintf("Tool %q is blocked by policy.", req.ToolName))
			dec.ToolsRestricted = append(dec.ToolsRestricted, req.ToolName)
		}
	}
	if p.MaxDelegationDepth > 0 && req.DelegationDepth > p.MaxDelegationDepth {
		add("POL-DENY-DEPTH", DecisionDeny, fmt.Sprintf("Delegation depth %d exceeds policy maximum %d.", req.DelegationDepth, p.MaxDelegationDepth))
	}
	if p.MaxRemoteCalls > 0 && req.CurrentRemoteCalls > p.MaxRemoteCalls {
		add("POL-DENY-REMOTE-CALLS", DecisionDeny, fmt.Sprintf("Remote call count %d exceeds policy maximum %d.", req.CurrentRemoteCalls, p.MaxRemoteCalls))
	}
	if p.MaxConcurrentOps > 0 && req.ConcurrentOps > p.MaxConcurrentOps {
		add("POL-DENY-CONCURRENCY", DecisionDeny, fmt.Sprintf("Concurrent operations %d exceed policy maximum %d.", req.ConcurrentOps, p.MaxConcurrentOps))
	}
	if p.MaxExecutionSeconds > 0 && req.ElapsedSeconds > p.MaxExecutionSeconds {
		add("POL-DENY-TIMEOUT", DecisionDeny, fmt.Sprintf("Elapsed execution %ds exceeds policy maximum %ds.", req.ElapsedSeconds, p.MaxExecutionSeconds))
	}
	if req.IsRemote && !req.OriginKnown && !isOriginInList(req.DestinationOrigin, p.AllowedOrigins) && !req.UserApprovedOrigin && !p.RequireApprovalNewOrigin {
		add("POL-DENY-UNKNOWN-ORIGIN", DecisionDeny, "Unapproved unknown external origin is denied when interactive approval is disabled.")
	}

	// 2. Private-context boundary filtering (ALLOW_WITH_RESTRICTIONS or DENY)
	crossBoundary := req.IsRemote || (req.DestinationOrigin != "" && req.CallerOrigin != "" && !strings.EqualFold(req.DestinationOrigin, req.CallerOrigin)) ||
		(req.DestinationNetworkID != "" && req.CallerNetworkIdentity != "" && req.DestinationNetworkID != req.CallerNetworkIdentity)

	if crossBoundary && len(req.DataClassesRequested) > 0 {
		for _, dc := range req.DataClassesRequested {
			if p.DenyPrivateContextCrossNet && !isFieldAllowed(dc, p.AllowedPrivateDataFields) {
				dec.FieldsRemoved = append(dec.FieldsRemoved, dc)
			}
		}
		if len(dec.FieldsRemoved) > 0 {
			add("POL-RESTRICT-SLY-DATA", DecisionAllowWithRestrictions,
				fmt.Sprintf("Private-context fields stripped across boundary by default: %s.", strings.Join(dec.FieldsRemoved, ", ")))
		}
	}

	// 3. REQUIRE_APPROVAL checks
	if req.IsRemote && (!req.OriginKnown || !isOriginInList(req.DestinationOrigin, p.AllowedOrigins)) && !req.UserApprovedOrigin {
		if p.RequireApprovalNewOrigin {
			add("POL-APPROVE-ORIGIN", DecisionRequireApproval, fmt.Sprintf("Explicit user approval required before contacting external origin %q.", req.DestinationOrigin))
			dec.RequiredApprovals = append(dec.RequiredApprovals, "origin_contact:"+req.DestinationOrigin)
		}
	}
	if req.IsRemote && strings.EqualFold(req.RequestedCapability, "mcp") && p.RequireApprovalExternalMCP && !req.UserApprovedOrigin {
		add("POL-APPROVE-MCP", DecisionRequireApproval, "Explicit user approval required before invoking an external MCP server.")
		dec.RequiredApprovals = append(dec.RequiredApprovals, "external_mcp:"+req.DestinationOrigin)
	}
	if req.IsRemote && (req.OperationEffect == EffectWrite || req.OperationEffect == EffectUnknown) && p.RequireApprovalExtWrites && !req.UserApprovedOrigin {
		add("POL-APPROVE-EXT-WRITE", DecisionRequireApproval, fmt.Sprintf("External %s operation requires explicit user approval.", req.OperationEffect))
		dec.RequiredApprovals = append(dec.RequiredApprovals, "external_write:"+req.ToolName)
	}
	if req.OperationEffect == EffectIrreversible && p.RequireApprovalIrreversible && !req.UserApprovedIrreversible {
		add("POL-APPROVE-IRREVERSIBLE", DecisionRequireApproval, "Irreversible operation requires explicit visitor confirmation.")
		dec.RequiredApprovals = append(dec.RequiredApprovals, "irreversible_action:"+req.ToolName)
	}

	// 4. Fail-closed check: if remote & origin not in allowlist & no approval rule matched, do not silently ALLOW.
	if len(matched) == 0 && req.IsRemote && !isOriginInList(req.DestinationOrigin, p.AllowedOrigins) && !req.UserApprovedOrigin {
		add("POL-FAILCLOSED-UNLISTED", DecisionRequireApproval, "Destination origin is not in policy allowlist; fail-closed default requires approval.")
		dec.RequiredApprovals = append(dec.RequiredApprovals, "unlisted_origin:"+req.DestinationOrigin)
	}

	// Aggregate final decision with strict precedence: DENY > REQUIRE_APPROVAL > ALLOW_WITH_RESTRICTIONS > ALLOW.
	final := DecisionAllow
	var topRule MatchedRule
	for _, mr := range matched {
		if rank(mr.Outcome) > rank(final) {
			final = mr.Outcome
			topRule = mr
		}
	}

	if len(matched) == 0 {
		add("POL-ALLOW-DEFAULT", DecisionAllow, "Request satisfies all policy constraints without additional restrictions.")
		dec.Reason = "All policy constraints satisfied."
	} else {
		dec.Reason = topRule.Reason
		dec.PreventedMorePermissive = fmt.Sprintf("%s (%s)", topRule.RuleID, topRule.Reason)
	}

	dec.MatchedRules = matched
	dec.FinalDecision = final
	return dec
}

// EnforceDecision invokes the runtime ExecutionAdapter according to the deterministic Decision (Section 15.3).
func EnforceDecision(dec Decision, adapter ExecutionAdapter) error {
	if adapter == nil {
		return nil
	}
	if len(dec.FieldsRemoved) > 0 {
		if err := adapter.StripPrivateFields(dec.FieldsRemoved); err != nil {
			return err
		}
	}
	switch dec.FinalDecision {
	case DecisionDeny:
		return adapter.BlockExecution(dec.Reason)
	case DecisionRequireApproval:
		ok, err := adapter.PromptApproval(dec.RequiredApprovals)
		if err != nil {
			return err
		}
		if !ok {
			return adapter.BlockExecution("user declined required approval")
		}
	}
	return nil
}

func rank(d DecisionType) int {
	switch d {
	case DecisionDeny:
		return 4
	case DecisionRequireApproval:
		return 3
	case DecisionAllowWithRestrictions:
		return 2
	case DecisionAllow:
		return 1
	default:
		return 0
	}
}

func isOriginInList(origin string, list []string) bool {
	o := strings.TrimRight(strings.ToLower(strings.TrimSpace(origin)), "/")
	for _, item := range list {
		if strings.TrimRight(strings.ToLower(strings.TrimSpace(item)), "/") == o && o != "" {
			return true
		}
	}
	return false
}

func isFieldAllowed(field string, allowed []string) bool {
	for _, a := range allowed {
		if a == field {
			return true
		}
	}
	return false
}

func isPrivateOrMetadataDestination(dest string) bool {
	if dest == "" {
		return false
	}
	u, err := url.Parse(dest)
	if err != nil {
		return false
	}
	h := strings.Trim(strings.ToLower(u.Hostname()), "[]")
	if h == "metadata.google.internal" || h == "metadata" {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return fetch.ClassifyBlockedIP(ip, false) != ""
	}
	if h == "localhost" {
		return true
	}
	return false
}
