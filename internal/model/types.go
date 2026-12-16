package model

import "time"

// ScanStatus represents the explicit state machine from PRD Section 4.3.
type ScanStatus string

const (
	StatusQueued                ScanStatus = "QUEUED"
	StatusValidatingTarget      ScanStatus = "VALIDATING_TARGET"
	StatusFetchingManifest      ScanStatus = "FETCHING_MANIFEST"
	StatusParsingManifest       ScanStatus = "PARSING_MANIFEST"
	StatusFetchingNetwork       ScanStatus = "FETCHING_NETWORK"
	StatusFetchingLinks         ScanStatus = "FETCHING_LINKS"
	StatusValidatingNetwork     ScanStatus = "VALIDATING_NETWORK"
	StatusBuildingGraph         ScanStatus = "BUILDING_GRAPH"
	StatusRunningRules          ScanStatus = "RUNNING_RULES"
	StatusCheckingConformance   ScanStatus = "CHECKING_CONFORMANCE"
	StatusFinalizing            ScanStatus = "FINALIZING"
	StatusCompleted             ScanStatus = "COMPLETED"
	StatusCompletedWithWarnings ScanStatus = "COMPLETED_WITH_WARNINGS"
	StatusFailed                ScanStatus = "FAILED"
	StatusCancelled             ScanStatus = "CANCELLED"
)

// ErrorCode enumerates PRD Section 4.4 error classifications.
type ErrorCode string

const (
	ErrInvalidUserURL      ErrorCode = "INVALID_USER_URL"
	ErrUnsupportedScheme   ErrorCode = "UNSUPPORTED_SCHEME"
	ErrUnsafeTarget        ErrorCode = "UNSAFE_TARGET"
	ErrDNSFailure          ErrorCode = "DNS_FAILURE"
	ErrTLSFailure          ErrorCode = "TLS_FAILURE"
	ErrConnectionTimeout   ErrorCode = "CONNECTION_TIMEOUT"
	ErrHTTPError           ErrorCode = "HTTP_ERROR"
	ErrMissingManifest     ErrorCode = "MISSING_MANIFEST"
	ErrMalformedJSON       ErrorCode = "MALFORMED_JSON"
	ErrUnsupportedProfile  ErrorCode = "UNSUPPORTED_PROFILE"
	ErrMissingNetworkEntry ErrorCode = "MISSING_NETWORK_ENTRY"
	ErrMissingNetworkDef   ErrorCode = "MISSING_NETWORK_DEFINITION"
	ErrInvalidNetworkDef   ErrorCode = "INVALID_NETWORK_DEFINITION"
	ErrCORSUnavailable     ErrorCode = "CORS_UNAVAILABLE"
	ErrPartialScan         ErrorCode = "PARTIAL_SCAN"
	ErrRuleEngineFailure   ErrorCode = "RULE_ENGINE_FAILURE"
	ErrDatabaseFailure     ErrorCode = "DATABASE_FAILURE"
	ErrCancelledScan       ErrorCode = "CANCELLED_SCAN"
	ErrScanQueueFull       ErrorCode = "SCAN_QUEUE_FULL"
)

type Severity string

const (
	SevCritical Severity = "CRITICAL"
	SevHigh     Severity = "HIGH"
	SevMedium   Severity = "MEDIUM"
	SevLow      Severity = "LOW"
	SevInfo     Severity = "INFO"
)

type Confidence string

const (
	ConfConfirmed   Confidence = "CONFIRMED"
	ConfLikely      Confidence = "LIKELY"
	ConfHeuristic   Confidence = "HEURISTIC"
	ConfNotAssessed Confidence = "NOT_ASSESSED"
)

type RuleOutcome string

const (
	OutcomePass          RuleOutcome = "PASS"
	OutcomeFinding       RuleOutcome = "FINDING"
	OutcomeNotApplicable RuleOutcome = "NOT_APPLICABLE"
	OutcomeNotAssessed   RuleOutcome = "NOT_ASSESSED"
	OutcomeError         RuleOutcome = "ERROR"
)

type ConformanceStatus string

const (
	ConfConformant    ConformanceStatus = "CONFORMANT"
	ConfNonConformant ConformanceStatus = "NON_CONFORMANT"
	ConfPartial       ConformanceStatus = "PARTIAL"
	ConfNotProfiled   ConformanceStatus = "NOT_PROFILED"
)

type CategoryScore struct {
	Key     string `json:"key"`
	Label   string `json:"label"`
	Weight  int    `json:"weight"`
	Score   int    `json:"score"`
	Penalty int    `json:"penalty"`
}

// ScanRun represents a persisted scan execution.
type ScanRun struct {
	ID                   string            `json:"id"`
	TargetURL            string            `json:"target_url"`
	TargetOrigin         string            `json:"target_origin"`
	NetworkName          string            `json:"network_name,omitempty"`
	ProfileVersion       string            `json:"profile_version"`
	ScannerVersion       string            `json:"scanner_version"`
	Mode                 string            `json:"mode"`
	Status               ScanStatus        `json:"status"`
	TrustScore           int               `json:"trust_score"`
	TrustClassification  string            `json:"trust_classification"`
	InsufficientEvidence bool              `json:"insufficient_evidence"`
	RiskIndex            int               `json:"risk_index"`
	RiskFormulaVersion   string            `json:"risk_formula_version"`
	RiskBand             string            `json:"risk_band"`
	CriticalPresent      bool              `json:"critical_present"`
	CoveragePercent      float64           `json:"coverage_percent"`
	ConformanceStatus    ConformanceStatus `json:"conformance_status"`
	Summary              *ScanSummary      `json:"summary,omitempty"`
	BrowserProbe         *BrowserProbe     `json:"browser_probe,omitempty"`
	RetainRawArtifacts   bool              `json:"retain_raw_artifacts"`
	ErrorCode            string            `json:"error_code,omitempty"`
	ErrorMessage         string            `json:"error_message,omitempty"`
	CreatedAt            time.Time         `json:"created_at"`
	StartedAt            *time.Time        `json:"started_at,omitempty"`
	CompletedAt          *time.Time        `json:"completed_at,omitempty"`
	DurationMs           int64             `json:"duration_ms"`
}

// ScanSummary holds PRD Section 8.6 & hackathon Trust Score summary fields.
type ScanSummary struct {
	TrustScore              int               `json:"trust_score"`
	TrustClassification     string            `json:"trust_classification"`
	InsufficientEvidence    bool              `json:"insufficient_evidence"`
	CategoryScores          []CategoryScore   `json:"category_scores,omitempty"`
	RiskIndex               int               `json:"risk_index"`
	RiskFormulaVersion      string            `json:"risk_formula_version"`
	RiskBand                string            `json:"risk_band"`
	CriticalPresent         bool              `json:"critical_present"`
	CoveragePercent         float64           `json:"coverage_percent"`
	ConformanceStatus       ConformanceStatus `json:"conformance_status"`
	CriticalFindings        int               `json:"critical_findings"`
	HighFindings            int               `json:"high_findings"`
	MediumFindings          int               `json:"medium_findings"`
	LowFindings             int               `json:"low_findings"`
	InfoFindings            int               `json:"info_findings"`
	AgentCount              int               `json:"agent_count"`
	ExternalPeerOriginCount int               `json:"external_peer_origin_count"`
	MCPDescriptorCount      int               `json:"mcp_descriptor_count"`
	SiteActionCount         int               `json:"site_action_count"`
	UnresolvedRefCount      int               `json:"unresolved_ref_count"`
	ArtifactsRetrieved      int               `json:"artifacts_retrieved"`
	ArtifactsNotAssessed    int               `json:"artifacts_not_assessed"`
	ExternalPeerOrigins     []string          `json:"external_peer_origins,omitempty"`
	Limitations             []string          `json:"limitations,omitempty"`
	UnassessedCapabilities  []string          `json:"unassessed_capabilities,omitempty"`
}

// BrowserProbe records real cross-origin fetch results submitted by the frontend browser.
type BrowserProbe struct {
	CallerOrigin string            `json:"caller_origin"`
	ProbedAt     time.Time         `json:"probed_at"`
	Results      []CORSProbeResult `json:"results"`
}

type CORSProbeResult struct {
	URL         string `json:"url"`
	Accessible  bool   `json:"accessible"`
	HTTPStatus  int    `json:"http_status,omitempty"`
	AllowOrigin string `json:"allow_origin,omitempty"`
	Error       string `json:"error,omitempty"`
}

// Artifact stores retrieved HTTP artifact metadata and normalized structure.
type Artifact struct {
	ID             string            `json:"id"`
	ScanID         string            `json:"scan_id"`
	ArtifactType   string            `json:"artifact_type"` // manifest, network, links, mcp, well_known
	SourceURL      string            `json:"source_url"`
	FinalURL       string            `json:"final_url"`
	ContentSHA256  string            `json:"content_sha256"`
	ContentType    string            `json:"content_type"`
	ByteLength     int64             `json:"byte_length"`
	HTTPStatus     int               `json:"http_status"`
	CORSStatus     string            `json:"cors_status"` // allowed, restricted, missing, same_origin, unknown
	CORSHeaders    map[string]string `json:"cors_headers,omitempty"`
	ETag           string            `json:"etag,omitempty"`
	LastModified   string            `json:"last_modified,omitempty"`
	RedirectChain  []string          `json:"redirect_chain,omitempty"`
	TLSInfo        *TLSInfo          `json:"tls_info,omitempty"`
	DurationMs     int64             `json:"duration_ms"`
	RetrievedAt    time.Time         `json:"retrieved_at"`
	NormalizedJSON string            `json:"normalized_json,omitempty"`
	RawBody        string            `json:"-"`
}

type TLSInfo struct {
	Version    string `json:"version,omitempty"`
	ServerName string `json:"server_name,omitempty"`
	Verified   bool   `json:"verified"`
}

// ExecutionConstraint represents finite execution limits on a network or agent.
type ExecutionConstraint struct {
	MaxSteps            *int `json:"max_steps,omitempty"`
	MaxIterations       *int `json:"max_iterations,omitempty"`
	MaxExecutionSeconds *int `json:"max_execution_seconds,omitempty"`
	MaxAttempts         *int `json:"max_attempts,omitempty"`
	RequestTimeoutSecs  *int `json:"request_timeout_seconds,omitempty"`
	MaxMessageHistory   *int `json:"max_message_history,omitempty"`
}

// Capability represents a tool, MCP server, site action, coded tool, or external call.
type Capability struct {
	ID             string `json:"id"`
	ScanID         string `json:"scan_id"`
	AgentName      string `json:"agent_name"`
	CapabilityName string `json:"capability_name"`
	CapabilityType string `json:"capability_type"` // mcp, site_action, local_tool, coded_tool, external_network
	EndpointOrigin string `json:"endpoint_origin,omitempty"`
	Effect         string `json:"effect,omitempty"` // read, write, irreversible, unknown
	SchemaJSON     string `json:"schema_json,omitempty"`
	MetadataJSON   string `json:"metadata_json,omitempty"`
	SourcePointer  string `json:"source_pointer,omitempty"`
}

// PeerNetwork represents a declared or linked external peer agent network.
type PeerNetwork struct {
	Reference     string `json:"reference"`
	ResolvedURL   string `json:"resolved_url,omitempty"`
	Origin        string `json:"origin,omitempty"`
	NetworkName   string `json:"network_name,omitempty"`
	SourceAgent   string `json:"source_agent"`
	SourcePointer string `json:"source_pointer"`
	Permitted     bool   `json:"permitted"`
	Resolved      bool   `json:"resolved"`
}

// Agent represents a normalized agent node inside an AgentNetwork.
type Agent struct {
	ID                  string              `json:"id"`
	ScanID              string              `json:"scan_id"`
	NetworkName         string              `json:"network_name"`
	AgentName           string              `json:"agent_name"`
	IsFrontAgent        bool                `json:"is_front_agent"`
	NodeType            string              `json:"node_type"`
	Description         string              `json:"description,omitempty"`
	InstructionHash     string              `json:"instruction_hash,omitempty"`
	InstructionRedacted string              `json:"instruction_redacted,omitempty"`
	FunctionSchemaJSON  string              `json:"function_schema_json,omitempty"`
	MetadataJSON        string              `json:"metadata_json,omitempty"`
	Tools               []any               `json:"tools,omitempty"`
	Class               string              `json:"class,omitempty"`
	Toolbox             string              `json:"toolbox,omitempty"`
	Allow               map[string]any      `json:"allow,omitempty"`
	Constraints         ExecutionConstraint `json:"constraints,omitempty"`
	SourcePointer       string              `json:"source_pointer,omitempty"`
}

// AgentNetwork is the protocol-neutral internal representation (PRD Section 15.1).
type AgentNetwork struct {
	Name             string              `json:"name"`
	FrontAgent       string              `json:"front_agent"`
	Description      string              `json:"description,omitempty"`
	SourceArtifactID string              `json:"source_artifact_id,omitempty"`
	SourceURL        string              `json:"source_url,omitempty"`
	AllowedPeers     []string            `json:"allowed_peers,omitempty"`
	PeerPolicyMode   string              `json:"peer_policy_mode,omitempty"`
	Agents           []Agent             `json:"agents"`
	Capabilities     []Capability        `json:"capabilities"`
	Peers            []PeerNetwork       `json:"peers"`
	Links            map[string]string   `json:"links,omitempty"`
	ActionTools      []string            `json:"action_tools,omitempty"`
	Constraints      ExecutionConstraint `json:"constraints,omitempty"`
	MetadataJSON     string              `json:"metadata_json,omitempty"`
	RawManifestMap   map[string]any      `json:"-"`
	RawNetworkMap    map[string]any      `json:"-"`
	RawLinksMap      map[string]any      `json:"-"`
}

// GraphNode represents a node in the capability and delegation graph.
type GraphNode struct {
	ID               string   `json:"id"`
	Label            string   `json:"label"`
	NodeType         string   `json:"node_type"` // front_agent, agent, helper_agent, external_peer, mcp_server, site_action, external_tool, unresolved
	NetworkName      string   `json:"network_name,omitempty"`
	Origin           string   `json:"origin,omitempty"`
	Description      string   `json:"description,omitempty"`
	DeclaredCaps     []string `json:"declared_capabilities,omitempty"`
	InputSchemaJSON  string   `json:"input_schema_json,omitempty"`
	OutputSchemaJSON string   `json:"output_schema_json,omitempty"`
	ToolsReachable   []string `json:"tools_reachable,omitempty"`
	AgentsCallable   []string `json:"agents_callable,omitempty"`
	ExternalOrigins  []string `json:"external_origins,omitempty"`
	FindingIDs       []string `json:"finding_ids,omitempty"`
	MaxSeverity      string   `json:"max_severity,omitempty"`
	SourceArtifact   string   `json:"source_artifact,omitempty"`
	SourcePointer    string   `json:"source_pointer,omitempty"`
}

// GraphEdge represents a directed declaration edge in the graph (PRD Section 5.4 & 9.3).
type GraphEdge struct {
	ID              string `json:"id"`
	ScanID          string `json:"scan_id,omitempty"`
	SourceNode      string `json:"source_node"`
	DestinationNode string `json:"destination_node"`
	EdgeType        string `json:"edge_type"` // internal_delegation, external_delegation, mcp_capability, local_tool, site_action, data_forwarding, unresolved_reference
	SourceArtifact  string `json:"source_artifact"`
	SourcePointer   string `json:"source_pointer"`
	Capability      string `json:"capability,omitempty"`
	IsExternal      bool   `json:"is_external"`
	ResolvedStatus  string `json:"resolved_status"` // verified, unavailable, untested, unresolved
	TargetOrigin    string `json:"target_origin,omitempty"`
	MetadataJSON    string `json:"metadata_json,omitempty"`
}

type NormalizedGraph struct {
	Nodes []GraphNode `json:"nodes"`
	Edges []GraphEdge `json:"edges"`
}

// Finding is an evidence-backed deterministic security/interoperability finding (PRD Section 7.6).
type Finding struct {
	ID                 string     `json:"id"`
	ScanID             string     `json:"scan_id"`
	RuleID             string     `json:"rule_id"`
	RuleVersion        string     `json:"rule_version"`
	Category           string     `json:"category"`
	Title              string     `json:"title"`
	Severity           Severity   `json:"severity"`
	Confidence         Confidence `json:"confidence"`
	Status             string     `json:"status"` // OPEN
	AffectedResource   string     `json:"affected_resource"`
	SourceArtifactID   string     `json:"source_artifact_id,omitempty"`
	ArtifactURL        string     `json:"artifact_url,omitempty"`
	ArtifactHash       string     `json:"artifact_hash,omitempty"`
	JSONPointer        string     `json:"json_pointer,omitempty"`
	EvidenceRedacted   string     `json:"evidence_redacted"`
	Explanation        string     `json:"explanation"`
	PotentialImpact    string     `json:"potential_impact"`
	Preconditions      string     `json:"preconditions"`
	Recommendation     string     `json:"recommendation"`
	OWASPMappings      []string   `json:"owasp_mappings"`
	AssessmentKind     string     `json:"assessment_kind"` // confirmed, inferred, heuristic
	ExposureMultiplier float64    `json:"exposure_multiplier"`
	Points             float64    `json:"points"`
	DedupKey           string     `json:"dedup_key"`
}

// RuleResult records per-rule execution outcome for coverage transparency (PRD Section 7.7).
type RuleResult struct {
	ID          string      `json:"id"`
	ScanID      string      `json:"scan_id"`
	RuleID      string      `json:"rule_id"`
	RuleVersion string      `json:"rule_version"`
	Outcome     RuleOutcome `json:"outcome"`
	Reason      string      `json:"reason,omitempty"`
}

// ScanEvent records persisted scan progress for SSE replay & observability.
type ScanEvent struct {
	ID              string    `json:"id"`
	ScanID          string    `json:"scan_id"`
	Seq             int       `json:"seq"`
	EventType       string    `json:"event_type"` // scan_stage, scan_progress, scan_completed, scan_failed, scan_cancelled
	Stage           string    `json:"stage,omitempty"`
	Message         string    `json:"message"`
	ProgressPercent int       `json:"progress_percent"`
	MetadataJSON    string    `json:"metadata_json,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}
