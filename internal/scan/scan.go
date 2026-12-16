package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/agenttrust/agenttrust/internal/config"
	"github.com/agenttrust/agenttrust/internal/events"
	"github.com/agenttrust/agenttrust/internal/fetch"
	"github.com/agenttrust/agenttrust/internal/graph"
	"github.com/agenttrust/agenttrust/internal/manifest"
	"github.com/agenttrust/agenttrust/internal/model"
	"github.com/agenttrust/agenttrust/internal/network"
	"github.com/agenttrust/agenttrust/internal/risk"
	"github.com/agenttrust/agenttrust/internal/rules"
	"github.com/agenttrust/agenttrust/internal/store"
	"github.com/google/uuid"
)

// ScanRequest defines inputs to start a new passive (or explicit) scan.
type ScanRequest struct {
	TargetURL string      `json:"target_url"`
	Mode      string      `json:"mode"` // "passive" (default)
	Options   ScanOptions `json:"options"`
}

type ScanOptions struct {
	CheckBrowserCORS   bool `json:"check_browser_cors"`
	FetchPeerNetworks  bool `json:"fetch_peer_networks"`
	ProbeMCP           bool `json:"probe_mcp"`
	AllowInsecureHTTP  bool `json:"allow_insecure_http"`
	RetainRawArtifacts bool `json:"retain_raw_artifacts"`
}

// StaticAnalysisResult is returned by AnalyzeStaticArtifacts (UC-08 and MCP).
type StaticAnalysisResult struct {
	Summary     model.ScanSummary     `json:"summary"`
	Networks    []model.AgentNetwork  `json:"networks"`
	Graph       model.NormalizedGraph `json:"graph"`
	Findings    []model.Finding       `json:"findings"`
	RuleResults []model.RuleResult    `json:"rule_results"`
}

// Orchestrator manages bounded scan execution, cancellation, and persistence.
type Orchestrator struct {
	cfg      config.Config
	store    *store.Store
	fetcher  *fetch.Client
	registry *rules.Registry
	hub      *events.Hub
	logger   *slog.Logger

	sem    chan struct{}
	mu     sync.Mutex
	active map[string]context.CancelFunc
	wg     sync.WaitGroup
}

func NewOrchestrator(cfg config.Config, st *store.Store, fc *fetch.Client, reg *rules.Registry, hub *events.Hub, logger *slog.Logger) *Orchestrator {
	return &Orchestrator{
		cfg:      cfg,
		store:    st,
		fetcher:  fc,
		registry: reg,
		hub:      hub,
		logger:   logger,
		sem:      make(chan struct{}, cfg.MaxConcurrentScans),
		active:   make(map[string]context.CancelFunc),
	}
}

// Shutdown cancels in-flight scans and waits up to ctx deadline for clean worker drain.
func (o *Orchestrator) Shutdown(ctx context.Context) {
	o.mu.Lock()
	for _, cancel := range o.active {
		cancel()
	}
	o.mu.Unlock()

	done := make(chan struct{})
	go func() {
		o.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// StartScan validates target syntax, persists QUEUED run, and schedules async execution.
func (o *Orchestrator) StartScan(ctx context.Context, req ScanRequest) (*model.ScanRun, error) {
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "passive"
	}
	if mode != "passive" {
		return nil, &fetch.FetchError{Code: model.ErrUnsupportedProfile, Message: fmt.Sprintf("mode %q is not supported in P0 (passive is required)", req.Mode)}
	}

	parsed, err := fetch.ValidateTargetURL(req.TargetURL, req.Options.AllowInsecureHTTP, o.cfg.AllowLoopback)
	if err != nil {
		return nil, err
	}
	res, err := manifest.ResolveTarget(parsed.String())
	if err != nil {
		return nil, &fetch.FetchError{Code: model.ErrInvalidUserURL, Message: err.Error(), Cause: err}
	}

	scanID := "scn_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	now := time.Now().UTC()
	retain := o.cfg.StoreRawArtifacts || req.Options.RetainRawArtifacts

	maxPending := o.cfg.MaxConcurrentScans * 4
	if maxPending < 8 {
		maxPending = 8
	}
	scanCtx, cancel := context.WithTimeout(context.Background(), o.cfg.TotalTimeout)

	o.mu.Lock()
	if len(o.active) >= maxPending {
		o.mu.Unlock()
		cancel()
		return nil, &fetch.FetchError{Code: model.ErrScanQueueFull, Message: "scanner queue is currently full; please retry shortly"}
	}
	o.active[scanID] = cancel
	o.mu.Unlock()

	run := model.ScanRun{
		ID:                   scanID,
		TargetURL:            parsed.String(),
		TargetOrigin:         res.TargetOrigin,
		NetworkName:          res.RequestedNetwork,
		ProfileVersion:       o.cfg.ProfileVersion,
		ScannerVersion:       config.ScannerVersion,
		Mode:                 mode,
		Status:               model.StatusQueued,
		TrustScore:           0,
		TrustClassification:  risk.TrustClassification(0, true),
		InsufficientEvidence: true,
		RiskFormulaVersion:   risk.FormulaVersion,
		RiskBand:             risk.RiskBand(0),
		ConformanceStatus:    model.ConfNotProfiled,
		RetainRawArtifacts:   retain,
		CreatedAt:            now,
	}

	if err := o.store.CreateScan(ctx, run); err != nil {
		o.mu.Lock()
		delete(o.active, scanID)
		o.mu.Unlock()
		cancel()
		return nil, fmt.Errorf("creating scan record: %w", err)
	}

	seq := 1
	o.emit(context.Background(), scanID, &seq, "scan_stage", string(model.StatusQueued), "Scan queued", 5, nil)

	o.wg.Add(1)
	go func() {
		defer o.wg.Done()
		defer func() {
			cancel()
			o.mu.Lock()
			delete(o.active, scanID)
			o.mu.Unlock()
		}()
		o.runScan(scanCtx, run, res, req.Options, &seq)
	}()

	return &run, nil
}

// CancelScan requests cancellation of an active scan.
func (o *Orchestrator) CancelScan(ctx context.Context, scanID string) (bool, error) {
	o.mu.Lock()
	cancel, ok := o.active[scanID]
	o.mu.Unlock()
	if ok {
		cancel()
		return true, nil
	}
	run, err := o.store.GetScan(ctx, scanID)
	if err != nil || run == nil {
		return false, err
	}
	return false, nil
}

func (o *Orchestrator) runScan(ctx context.Context, run model.ScanRun, res manifest.TargetResolution, opts ScanOptions, seq *int) {
	select {
	case o.sem <- struct{}{}:
		defer func() { <-o.sem }()
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.Canceled) {
			o.markTerminated(run, model.StatusCancelled, string(model.ErrCancelledScan), "Scan cancelled before start", seq)
		} else {
			o.markTerminated(run, model.StatusFailed, string(model.ErrConnectionTimeout), "Scan timed out before starting", seq)
		}
		return
	}

	started := time.Now().UTC()
	run.StartedAt = &started

	transition := func(status model.ScanStatus, pct int, msg string) bool {
		if errors.Is(ctx.Err(), context.Canceled) {
			o.markTerminated(run, model.StatusCancelled, string(model.ErrCancelledScan), "Scan cancelled", seq)
			return false
		}
		saveCtx, saveCancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = o.store.UpdateScanStatus(saveCtx, run.ID, status, "", "", run.StartedAt, nil, 0)
		o.emit(saveCtx, run.ID, seq, "scan_stage", string(status), msg, pct, nil)
		saveCancel()
		return true
	}

	if !transition(model.StatusValidatingTarget, 10, "Validating target URL and DNS resolution") {
		return
	}
	u, err := url.Parse(run.TargetURL)
	if err != nil {
		o.markTerminated(run, model.StatusFailed, string(model.ErrInvalidUserURL), err.Error(), seq)
		return
	}
	if _, err := fetch.ResolveAndValidate(ctx, nil, u.Hostname(), o.cfg.AllowLoopback); err != nil {
		var fe *fetch.FetchError
		code := string(model.ErrUnsafeTarget)
		if errors.As(err, &fe) {
			code = string(fe.Code)
		}
		o.markTerminated(run, model.StatusFailed, code, err.Error(), seq)
		return
	}

	if !transition(model.StatusFetchingManifest, 20, "Fetching "+res.ManifestURL) {
		return
	}
	fetchOpts := fetch.Options{
		AllowLoopback:     o.cfg.AllowLoopback,
		AllowInsecureHTTP: opts.AllowInsecureHTTP,
		MaxRedirects:      o.cfg.MaxRedirects,
		MaxBytes:          o.cfg.MaxResponseBytes,
		Timeout:           o.cfg.HTTPTimeout,
		OriginHeader:      "https://agenttrust.local",
	}

	var artifacts []model.Artifact
	var limitations, unassessed []string

	evalCtx := &rules.EvalContext{
		ScanID:           run.ID,
		ProfileVersion:   run.ProfileVersion,
		TargetURL:        run.TargetURL,
		TargetOrigin:     run.TargetOrigin,
		NetworkArtifacts: make(map[string]*model.Artifact),
		SchemaIssues:     make(map[string][]network.ValidationIssue),
	}

	// Lookup previous scan artifacts for drift rule AT-PROV-003.
	if prevScans, err := o.store.ListScans(ctx, store.ScanFilter{Origin: run.TargetOrigin, Limit: 5}); err == nil {
		for _, ps := range prevScans {
			if ps.ID != run.ID && (ps.Status == model.StatusCompleted || ps.Status == model.StatusCompletedWithWarnings) {
				if prevArts, err := o.store.ListArtifacts(ctx, ps.ID); err == nil {
					evalCtx.PreviousArtifacts = make(map[string]string, len(prevArts))
					for _, pa := range prevArts {
						evalCtx.PreviousArtifacts[pa.ArtifactType+"|"+pa.SourceURL] = pa.ContentSHA256
					}
				}
				break
			}
		}
	}

	manRes, manFetchErr := o.fetcher.Get(ctx, res.ManifestURL, fetchOpts)
	if manFetchErr != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			o.markTerminated(run, model.StatusCancelled, string(model.ErrCancelledScan), "Scan cancelled during manifest fetch", seq)
			return
		}
		var fe *fetch.FetchError
		errCode := string(model.ErrMissingManifest)
		if errors.As(manFetchErr, &fe) {
			errCode = string(fe.Code)
		}
		limitations = append(limitations, fmt.Sprintf("Manifest fetch failed: %s", manFetchErr.Error()))
		evalCtx.ManifestArtifact = &model.Artifact{
			ID: uuid.NewString(), ScanID: run.ID, ArtifactType: "manifest",
			SourceURL: res.ManifestURL, RetrievedAt: time.Now().UTC(),
		}
		artifacts = append(artifacts, *evalCtx.ManifestArtifact)
		o.finalizePartialOrFailed(ctx, run, errCode, manFetchErr.Error(), artifacts, nil, graph.BuildResult{}, evalCtx, limitations, unassessed, started, seq, true)
		return
	}

	manArt := toModelArtifact(run.ID, "manifest", manRes)
	artifacts = append(artifacts, manArt)
	evalCtx.ManifestArtifact = &manArt

	if manRes.HTTPStatus != 200 {
		limitations = append(limitations, fmt.Sprintf("agent-manifest.json returned HTTP %d", manRes.HTTPStatus))
		o.finalizePartialOrFailed(ctx, run, string(model.ErrMissingManifest), fmt.Sprintf("manifest returned HTTP %d", manRes.HTTPStatus), artifacts, nil, graph.BuildResult{}, evalCtx, limitations, unassessed, started, seq, true)
		return
	}

	if !transition(model.StatusParsingManifest, 35, "Parsing agent-manifest.json") {
		return
	}
	parsedMan, manParseErr := manifest.ParseManifest(manRes.Body)
	if manParseErr != nil {
		evalCtx.ManifestParseErr = manParseErr
		limitations = append(limitations, manParseErr.Error())
		o.finalizePartialOrFailed(ctx, run, string(model.ErrMalformedJSON), manParseErr.Error(), artifacts, nil, graph.BuildResult{}, evalCtx, limitations, unassessed, started, seq, false)
		return
	}
	manNorm, _ := json.Marshal(parsedMan.Raw)
	artifacts[0].NormalizedJSON = string(manNorm)
	evalCtx.Manifest = parsedMan

	selectedEntries, _, selErr := manifest.SelectNetworks(parsedMan, res.RequestedNetwork, res.RequestedNetwork == "")
	if selErr != nil {
		limitations = append(limitations, selErr.Error())
		o.finalizePartialOrFailed(ctx, run, string(model.ErrMissingNetworkEntry), selErr.Error(), artifacts, nil, graph.BuildResult{}, evalCtx, limitations, unassessed, started, seq, true)
		return
	}
	if len(selectedEntries) > o.cfg.MaxNetworksPerSite {
		limitations = append(limitations, fmt.Sprintf("Site lists %d networks; capped at configured limit %d", len(selectedEntries), o.cfg.MaxNetworksPerSite))
		selectedEntries = selectedEntries[:o.cfg.MaxNetworksPerSite]
	}
	if run.NetworkName == "" && len(selectedEntries) == 1 {
		run.NetworkName = selectedEntries[0].Name
	}

	if !transition(model.StatusFetchingLinks, 45, "Checking optional links.json") {
		return
	}
	var linksMap *manifest.LinksMap
	if linksRes, err := o.fetcher.Get(ctx, res.LinksURL, fetchOpts); err == nil && linksRes.HTTPStatus == 200 {
		lArt := toModelArtifact(run.ID, "links", linksRes)
		if lm, perr := manifest.ParseLinks(linksRes.Body); perr == nil {
			linksMap = lm
			evalCtx.Links = lm
			b, _ := json.Marshal(lm.Raw)
			lArt.NormalizedJSON = string(b)
		}
		artifacts = append(artifacts, lArt)
		evalCtx.LinksArtifact = &lArt
	}

	if !transition(model.StatusFetchingNetwork, 55, "Fetching resolved network definitions") {
		return
	}
	var parsedNets []model.AgentNetwork
	var netFetchErrStr string

	for _, entry := range selectedEntries {
		if errors.Is(ctx.Err(), context.Canceled) {
			o.markTerminated(run, model.StatusCancelled, string(model.ErrCancelledScan), "Scan cancelled", seq)
			return
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			limitations = append(limitations, "Scan total timeout exceeded before completing remaining network fetches")
			break
		}
		netURL, rerr := manifest.ResolveRef(res.SiteBaseURL, entry.Hocon)
		if rerr != nil {
			limitations = append(limitations, fmt.Sprintf("network %q invalid hocon reference %q: %v", entry.Name, entry.Hocon, rerr))
			continue
		}
		nRes, nerr := o.fetcher.Get(ctx, netURL, fetchOpts)
		if nerr != nil {
			netFetchErrStr = nerr.Error()
			limitations = append(limitations, fmt.Sprintf("network %q fetch failed: %v", entry.Name, nerr))
			nArt := model.Artifact{ID: uuid.NewString(), ScanID: run.ID, ArtifactType: "network", SourceURL: netURL, RetrievedAt: time.Now().UTC()}
			artifacts = append(artifacts, nArt)
			evalCtx.NetworkArtifacts[entry.Name] = &artifacts[len(artifacts)-1]
			continue
		}
		nArt := toModelArtifact(run.ID, "network", nRes)
		var rawObj map[string]any
		if json.Unmarshal(nRes.Body, &rawObj) == nil && rawObj != nil {
			b, _ := json.Marshal(rawObj)
			nArt.NormalizedJSON = string(b)
		}
		artifacts = append(artifacts, nArt)
		artPtr := &artifacts[len(artifacts)-1]
		evalCtx.NetworkArtifacts[entry.Name] = artPtr

		if nRes.HTTPStatus != 200 {
			netFetchErrStr = fmt.Sprintf("network %q returned HTTP %d", entry.Name, nRes.HTTPStatus)
			limitations = append(limitations, netFetchErrStr)
			continue
		}
		if nArt.NormalizedJSON == "" {
			netFetchErrStr = fmt.Sprintf("network %q is not valid JSON", entry.Name)
			limitations = append(limitations, netFetchErrStr)
			continue
		}

		if !transition(model.StatusValidatingNetwork, 68, "Validating "+entry.Name+" against Neuro SAN schema") {
			return
		}
		issues, verr := network.ValidateAgainstSchema(nRes.Body)
		if verr != nil {
			limitations = append(limitations, verr.Error())
		} else if len(issues) > 0 {
			evalCtx.SchemaIssues[entry.Name] = issues
		}

		an, perr := network.ParseAndNormalize(run.ID, entry, parsedMan, linksMap, res.SiteBaseURL, run.TargetOrigin, nArt.ID, nRes.FinalURL, nRes.Body)
		if perr != nil {
			limitations = append(limitations, perr.Error())
			continue
		}
		parsedNets = append(parsedNets, *an)
	}
	evalCtx.Networks = parsedNets

	if !transition(model.StatusBuildingGraph, 78, "Constructing agent capability graph") {
		return
	}
	gb := graph.Build(run.ID, parsedNets, parsedMan, run.TargetOrigin, o.cfg.MaxAgentsPerNetwork, o.cfg.MaxGraphEdges)
	if gb.LimitExceeded {
		limitations = append(limitations, gb.LimitReason)
	}
	evalCtx.Graph = gb.Graph
	evalCtx.Cycles = gb.Cycles
	evalCtx.MaxDepth = gb.MaxDepth
	evalCtx.UnresolvedRefs = gb.UnresolvedRefs

	if opts.ProbeMCP {
		unassessed = append(unassessed, "Active MCP handshake not enabled in passive scan mode")
	}
	for _, n := range parsedNets {
		for _, p := range n.Peers {
			if !opts.FetchPeerNetworks && p.Origin != run.TargetOrigin {
				unassessed = append(unassessed, fmt.Sprintf("External peer %s (not fetched without explicit peer expansion consent)", p.ResolvedURL))
			}
		}
	}

	if !transition(model.StatusRunningRules, 88, "Evaluating deterministic security rules") {
		return
	}
	if !transition(model.StatusCheckingConformance, 94, "Calculating risk, coverage, and conformance") {
		return
	}
	o.finalizePartialOrFailed(ctx, run, "", netFetchErrStr, artifacts, parsedNets, gb, evalCtx, limitations, unassessed, started, seq, false)
}

func (o *Orchestrator) finalizePartialOrFailed(
	ctx context.Context,
	run model.ScanRun,
	errCode string,
	errMsg string,
	artifacts []model.Artifact,
	nets []model.AgentNetwork,
	gb graph.BuildResult,
	evalCtx *rules.EvalContext,
	limitations []string,
	unassessed []string,
	started time.Time,
	seq *int,
	hardFail bool,
) {
	if errors.Is(ctx.Err(), context.Canceled) {
		o.markTerminated(run, model.StatusCancelled, string(model.ErrCancelledScan), "Scan cancelled", seq)
		return
	}
	dbCtx, dbCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dbCancel()

	_ = o.store.UpdateScanStatus(dbCtx, run.ID, model.StatusFinalizing, "", "", run.StartedAt, nil, 0)
	o.emit(dbCtx, run.ID, seq, "scan_stage", string(model.StatusFinalizing), "Finalizing report", 98, nil)

	findings, ruleResults := o.registry.EvaluateAll(evalCtx)
	scoredFindings, summary := risk.Evaluate(findings, ruleResults, artifacts, nets, gb.Graph, run.BrowserProbe, limitations, unassessed)

	completed := time.Now().UTC()
	run.CompletedAt = &completed
	run.DurationMs = completed.Sub(started).Milliseconds()
	run.TrustScore = summary.TrustScore
	run.TrustClassification = summary.TrustClassification
	run.InsufficientEvidence = summary.InsufficientEvidence
	run.RiskIndex = summary.RiskIndex
	run.RiskFormulaVersion = summary.RiskFormulaVersion
	run.RiskBand = summary.RiskBand
	run.CriticalPresent = summary.CriticalPresent
	run.CoveragePercent = summary.CoveragePercent
	run.ConformanceStatus = summary.ConformanceStatus
	run.Summary = &summary

	if hardFail && len(nets) == 0 {
		run.Status = model.StatusFailed
		run.ErrorCode = errCode
		run.ErrorMessage = errMsg
	} else if len(limitations) > 0 || gb.LimitExceeded || errCode != "" {
		run.Status = model.StatusCompletedWithWarnings
		run.ErrorCode = errCode
		run.ErrorMessage = errMsg
	} else {
		run.Status = model.StatusCompleted
	}

	if err := o.store.SaveScanResults(dbCtx, run, artifacts, nets, gb.Graph, scoredFindings, ruleResults); err != nil {
		o.logger.Error("failed to persist scan results", "scan_id", run.ID, "err", err)
		o.markTerminated(run, model.StatusFailed, string(model.ErrDatabaseFailure), err.Error(), seq)
		return
	}

	evType := "scan_completed"
	if run.Status == model.StatusFailed {
		evType = "scan_failed"
	}
	o.emit(dbCtx, run.ID, seq, evType, string(run.Status), "Scan "+string(run.Status), 100, map[string]any{
		"scan_id":               run.ID,
		"status":                run.Status,
		"trust_score":           run.TrustScore,
		"trust_classification":  run.TrustClassification,
		"insufficient_evidence": run.InsufficientEvidence,
		"risk_index":            run.RiskIndex,
		"coverage_percent":      run.CoveragePercent,
		"conformance_status":    run.ConformanceStatus,
	})
}

func (o *Orchestrator) markTerminated(run model.ScanRun, status model.ScanStatus, errCode, errMsg string, seq *int) {
	now := time.Now().UTC()
	dur := int64(0)
	if run.StartedAt != nil {
		dur = now.Sub(*run.StartedAt).Milliseconds()
	}
	_ = o.store.UpdateScanStatus(context.Background(), run.ID, status, errCode, errMsg, run.StartedAt, &now, dur)
	evType := "scan_failed"
	if status == model.StatusCancelled {
		evType = "scan_cancelled"
	}
	o.emit(context.Background(), run.ID, seq, evType, string(status), errMsg, 100, map[string]any{
		"scan_id": run.ID, "status": status, "error_code": errCode, "error_message": errMsg,
	})
}

func (o *Orchestrator) emit(ctx context.Context, scanID string, seq *int, evType, stage, msg string, pct int, meta map[string]any) {
	*seq++
	metaJ := ""
	if meta != nil {
		if b, err := json.Marshal(meta); err == nil {
			metaJ = string(b)
		}
	}
	ev := model.ScanEvent{
		ID:              uuid.NewString(),
		ScanID:          scanID,
		Seq:             *seq,
		EventType:       evType,
		Stage:           stage,
		Message:         msg,
		ProgressPercent: pct,
		MetadataJSON:    metaJ,
		CreatedAt:       time.Now().UTC(),
	}
	_ = o.store.AppendScanEvent(ctx, ev)
	o.hub.Publish(ev)
}

// RecordBrowserProbe saves browser-originated CORS probe results and updates conformance.
func (o *Orchestrator) RecordBrowserProbe(ctx context.Context, scanID string, probe model.BrowserProbe) (*model.ScanRun, error) {
	run, err := o.store.GetScan(ctx, scanID)
	if err != nil || run == nil {
		return nil, err
	}
	if probe.ProbedAt.IsZero() {
		probe.ProbedAt = time.Now().UTC()
	}
	sum := model.ScanSummary{}
	if run.Summary != nil {
		sum = *run.Summary
	}
	corsOK := true
	for _, r := range probe.Results {
		if !r.Accessible {
			corsOK = false
			break
		}
	}
	if !corsOK {
		sum.ConformanceStatus = model.ConfNonConformant
	} else if sum.ConformanceStatus == model.ConfNonConformant && sum.CriticalFindings == 0 && sum.UnresolvedRefCount == 0 {
		// Re-check if only CORS failed previously.
		findings, _ := o.store.ListFindings(ctx, scanID, "", "", "")
		otherFailure := false
		for _, f := range findings {
			if f.RuleID != "AT-PUB-011" && (strings.HasPrefix(f.RuleID, "AT-PUB-") || f.RuleID == "AT-PEER-003") {
				otherFailure = true
				break
			}
		}
		if !otherFailure {
			sum.ConformanceStatus = model.ConfConformant
		}
	}
	if err := o.store.SaveBrowserProbe(ctx, scanID, probe, &sum, sum.ConformanceStatus); err != nil {
		return nil, err
	}
	return o.store.GetScan(ctx, scanID)
}

// ExpandPeerRequest captures explicit user consent to inspect a single external peer network.
type ExpandPeerRequest struct {
	PeerURL           string `json:"peer_url"`
	AllowInsecureHTTP bool   `json:"allow_insecure_http"`
	ConsentConfirmed  bool   `json:"consent_confirmed"`
}

// ExpandPeer retrieves a user-approved external peer manifest & network, validates schema/rules,
// and merges its nodes, edges, artifacts, and findings into the existing scan (PRD §5.5).
func (o *Orchestrator) ExpandPeer(ctx context.Context, scanID string, req ExpandPeerRequest) (*model.ScanRun, error) {
	if !req.ConsentConfirmed {
		return nil, &fetch.FetchError{Code: model.ErrUnsafeTarget, Message: "explicit user consent_confirmed=true is required before contacting a peer origin"}
	}
	run, err := o.store.GetScan(ctx, scanID)
	if err != nil || run == nil {
		return nil, fmt.Errorf("scan %q not found", scanID)
	}
	rawPeerURL := strings.TrimSpace(req.PeerURL)
	if !strings.HasPrefix(strings.ToLower(rawPeerURL), "http://") && !strings.HasPrefix(strings.ToLower(rawPeerURL), "https://") {
		if parentRes, perr := manifest.ResolveTarget(run.TargetURL); perr == nil {
			if abs, rerr := manifest.ResolveRef(parentRes.SiteBaseURL, rawPeerURL); rerr == nil {
				rawPeerURL = abs
			}
		}
	}
	parsed, err := fetch.ValidateTargetURL(rawPeerURL, req.AllowInsecureHTTP, o.cfg.AllowLoopback)
	if err != nil {
		return nil, err
	}
	res, err := manifest.ResolveTarget(parsed.String())
	if err != nil {
		return nil, &fetch.FetchError{Code: model.ErrInvalidUserURL, Message: err.Error(), Cause: err}
	}

	existingArts, _ := o.store.ListArtifacts(ctx, scanID)
	if len(existingArts) >= o.cfg.MaxNetworksPerSite*2+2 {
		return nil, &fetch.FetchError{Code: model.ErrPartialScan, Message: "maximum peer traversal limit reached for this scan"}
	}

	fetchOpts := fetch.Options{
		AllowLoopback:     o.cfg.AllowLoopback,
		AllowInsecureHTTP: req.AllowInsecureHTTP,
		MaxRedirects:      o.cfg.MaxRedirects,
		MaxBytes:          o.cfg.MaxResponseBytes,
		Timeout:           o.cfg.HTTPTimeout,
		OriginHeader:      "https://agenttrust.local",
	}

	manRes, err := o.fetcher.Get(ctx, res.ManifestURL, fetchOpts)
	if err != nil {
		return nil, err
	}
	peerManArt := toModelArtifact(scanID, "peer_manifest", manRes)
	if manRes.HTTPStatus != 200 {
		return nil, &fetch.FetchError{Code: model.ErrMissingManifest, Message: fmt.Sprintf("peer manifest returned HTTP %d", manRes.HTTPStatus)}
	}
	parsedMan, err := manifest.ParseManifest(manRes.Body)
	if err != nil {
		return nil, &fetch.FetchError{Code: model.ErrMalformedJSON, Message: err.Error(), Cause: err}
	}
	b, _ := json.Marshal(parsedMan.Raw)
	peerManArt.NormalizedJSON = string(b)

	selected, _, err := manifest.SelectNetworks(parsedMan, res.RequestedNetwork, res.RequestedNetwork == "")
	if err != nil {
		return nil, &fetch.FetchError{Code: model.ErrMissingNetworkEntry, Message: err.Error(), Cause: err}
	}

	evalCtx := &rules.EvalContext{
		ScanID:           scanID,
		ProfileVersion:   run.ProfileVersion,
		TargetURL:        parsed.String(),
		TargetOrigin:     res.TargetOrigin,
		ManifestArtifact: &peerManArt,
		Manifest:         parsedMan,
		NetworkArtifacts: make(map[string]*model.Artifact),
		SchemaIssues:     make(map[string][]network.ValidationIssue),
	}

	var peerArts []model.Artifact
	peerArts = append(peerArts, peerManArt)
	var peerNets []model.AgentNetwork

	for _, entry := range selected {
		netURL, rerr := manifest.ResolveRef(res.SiteBaseURL, entry.Hocon)
		if rerr != nil {
			continue
		}
		nRes, nerr := o.fetcher.Get(ctx, netURL, fetchOpts)
		if nerr != nil || nRes.HTTPStatus != 200 {
			continue
		}
		nArt := toModelArtifact(scanID, "peer_network", nRes)
		var rawObj map[string]any
		if json.Unmarshal(nRes.Body, &rawObj) == nil && rawObj != nil {
			nb, _ := json.Marshal(rawObj)
			nArt.NormalizedJSON = string(nb)
		}
		peerArts = append(peerArts, nArt)
		evalCtx.NetworkArtifacts[entry.Name] = &peerArts[len(peerArts)-1]
		if issues, verr := network.ValidateAgainstSchema(nRes.Body); verr == nil && len(issues) > 0 {
			evalCtx.SchemaIssues[entry.Name] = issues
		}
		if an, perr := network.ParseAndNormalize(scanID, entry, parsedMan, nil, res.SiteBaseURL, res.TargetOrigin, nArt.ID, nRes.FinalURL, nRes.Body); perr == nil {
			peerNets = append(peerNets, *an)
		}
	}
	evalCtx.Networks = peerNets

	gb := graph.Build(scanID, peerNets, parsedMan, res.TargetOrigin, o.cfg.MaxAgentsPerNetwork, o.cfg.MaxGraphEdges)
	evalCtx.Graph = gb.Graph
	evalCtx.Cycles = gb.Cycles
	evalCtx.MaxDepth = gb.MaxDepth
	evalCtx.UnresolvedRefs = gb.UnresolvedRefs

	peerFindings, peerRRs := o.registry.EvaluateAll(evalCtx)

	// Merge with existing persisted scan records, preserving original network names and node IDs.
	existingEdges, err := o.store.ListEdges(ctx, scanID)
	if err != nil {
		return nil, fmt.Errorf("failed to load existing edges: %w", err)
	}
	existingNets, err := o.store.ListNetworks(ctx, scanID)
	if err != nil {
		return nil, fmt.Errorf("failed to load existing networks: %w", err)
	}
	existingAgents, err := o.store.ListAgents(ctx, scanID)
	if err != nil {
		return nil, fmt.Errorf("failed to load existing agents: %w", err)
	}
	existingCaps, err := o.store.ListCapabilities(ctx, scanID)
	if err != nil {
		return nil, fmt.Errorf("failed to load existing capabilities: %w", err)
	}
	existingFindings, err := o.store.ListFindings(ctx, scanID, "", "", "")
	if err != nil {
		return nil, fmt.Errorf("failed to load existing findings: %w", err)
	}
	existingRRs, err := o.store.ListRuleResults(ctx, scanID)
	if err != nil {
		return nil, fmt.Errorf("failed to load existing rule results: %w", err)
	}

	peerSourceNode := "peer:" + req.PeerURL
	for i := range existingEdges {
		if existingEdges[i].EdgeType == "external_delegation" &&
			(existingEdges[i].DestinationNode == "peer:"+req.PeerURL ||
				strings.Contains(existingEdges[i].DestinationNode, req.PeerURL) ||
				existingEdges[i].TargetOrigin == res.TargetOrigin) {
			existingEdges[i].ResolvedStatus = "verified"
			peerSourceNode = existingEdges[i].DestinationNode
		}
	}
	// Connect original external_peer node to the expanded peer front agent if not already bridged.
	for _, pn := range peerNets {
		if pn.FrontAgent == "" {
			continue
		}
		dst := "agent:" + pn.Name + ":" + pn.FrontAgent
		already := false
		for _, ee := range existingEdges {
			if ee.SourceNode == peerSourceNode && ee.DestinationNode == dst {
				already = true
				break
			}
		}
		if !already {
			existingEdges = append(existingEdges, model.GraphEdge{
				ID:              fmt.Sprintf("%s:peer:%s", scanID, uuid.NewString()[:8]),
				ScanID:          scanID,
				SourceNode:      peerSourceNode,
				DestinationNode: dst,
				EdgeType:        "external_delegation",
				SourceArtifact:  peerManArt.FinalURL,
				SourcePointer:   "/networks/0/front_man",
				Capability:      pn.Name,
				IsExternal:      res.TargetOrigin != run.TargetOrigin,
				ResolvedStatus:  "verified",
				TargetOrigin:    res.TargetOrigin,
			})
		}
	}

	for i := range gb.Graph.Edges {
		gb.Graph.Edges[i].ID = fmt.Sprintf("%s:pe%d:%s", scanID, i+1, uuid.NewString()[:6])
	}
	allArts := append(existingArts, peerArts...)
	allEdges := append(existingEdges, gb.Graph.Edges...)

	// Deduplicate findings across primary + expanded peer.
	seen := make(map[string]struct{}, len(existingFindings)+len(peerFindings))
	var mergedFindings []model.Finding
	for _, f := range append(existingFindings, peerFindings...) {
		if _, ok := seen[f.DedupKey]; ok {
			continue
		}
		seen[f.DedupKey] = struct{}{}
		mergedFindings = append(mergedFindings, f)
	}

	// Preserve existing network partitions and their agents/capabilities deterministically without collapsing network_name.
	netByName := make(map[string]*model.AgentNetwork, len(existingNets)+len(peerNets))
	orderedNets := make([]*model.AgentNetwork, 0, len(existingNets)+4)
	for _, en := range existingNets {
		cp := en
		netByName[cp.Name] = &cp
		orderedNets = append(orderedNets, &cp)
	}
	agentNet := make(map[string]string, len(existingAgents))
	for _, ag := range existingAgents {
		netPtr, ok := netByName[ag.NetworkName]
		if !ok {
			tmp := model.AgentNetwork{Name: ag.NetworkName}
			netPtr = &tmp
			netByName[ag.NetworkName] = netPtr
			orderedNets = append(orderedNets, netPtr)
		}
		netPtr.Agents = append(netPtr.Agents, ag)
		agentNet[ag.AgentName] = ag.NetworkName
	}
	for _, capItem := range existingCaps {
		if targetNet, ok := agentNet[capItem.AgentName]; ok {
			if np, exists := netByName[targetNet]; exists {
				np.Capabilities = append(np.Capabilities, capItem)
				continue
			}
		}
		if len(orderedNets) > 0 {
			orderedNets[0].Capabilities = append(orderedNets[0].Capabilities, capItem)
		}
	}
	allNets := make([]model.AgentNetwork, 0, len(orderedNets)+len(peerNets))
	for _, np := range orderedNets {
		allNets = append(allNets, *np)
	}
	for i := range peerNets {
		for j := range peerNets[i].Agents {
			peerNets[i].Agents[j].ID = fmt.Sprintf("%s:peer:%s:%s:%d", scanID, peerNets[i].Name, peerNets[i].Agents[j].AgentName, j)
		}
		for j := range peerNets[i].Capabilities {
			peerNets[i].Capabilities[j].ID = fmt.Sprintf("%s:peer:%s:cap:%d", scanID, peerNets[i].Name, j)
		}
		if _, dup := netByName[peerNets[i].Name]; !dup {
			allNets = append(allNets, peerNets[i])
		}
	}

	rrMap := make(map[string]model.RuleResult, len(existingRRs))
	for _, rr := range existingRRs {
		rrMap[rr.RuleID] = rr
	}
	for _, rr := range peerRRs {
		prev, ok := rrMap[rr.RuleID]
		if !ok || rr.Outcome == model.OutcomeFinding || prev.Outcome == model.OutcomeNotApplicable {
			rrMap[rr.RuleID] = rr
		}
	}
	allRRs := make([]model.RuleResult, 0, len(rrMap))
	for _, rr := range rrMap {
		allRRs = append(allRRs, rr)
	}

	var limitations, unassessed []string
	if run.Summary != nil {
		limitations = run.Summary.Limitations
		for _, u := range run.Summary.UnassessedCapabilities {
			if !strings.Contains(u, req.PeerURL) {
				unassessed = append(unassessed, u)
			}
		}
	}
	scored, summary := risk.Evaluate(mergedFindings, allRRs, allArts, allNets, model.NormalizedGraph{Edges: allEdges}, run.BrowserProbe, limitations, unassessed)
	run.TrustScore = summary.TrustScore
	run.TrustClassification = summary.TrustClassification
	run.InsufficientEvidence = summary.InsufficientEvidence
	run.RiskIndex = summary.RiskIndex
	run.RiskBand = summary.RiskBand
	run.CriticalPresent = summary.CriticalPresent
	run.CoveragePercent = summary.CoveragePercent
	run.ConformanceStatus = summary.ConformanceStatus
	run.Summary = &summary

	if err := o.store.SaveScanResults(ctx, *run, allArts, allNets, model.NormalizedGraph{Edges: allEdges}, scored, allRRs); err != nil {
		return nil, err
	}
	return o.store.GetScan(ctx, scanID)
}

// AnalyzeStaticArtifacts evaluates user-supplied or MCP-supplied artifacts purely in memory (zero outbound fetches, zero DB writes).
func (o *Orchestrator) AnalyzeStaticArtifacts(manifestJSON, networkJSON, linksJSON string, sourceOrigin string) (StaticAnalysisResult, error) {
	if sourceOrigin == "" {
		sourceOrigin = "https://supplied-artifact.local"
	}
	scanID := "static_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]

	manSum := sha256.Sum256([]byte(manifestJSON))
	manArt := model.Artifact{
		ID:            scanID + ":man",
		ScanID:        scanID,
		ArtifactType:  "manifest",
		SourceURL:     sourceOrigin + "/agent-manifest.json",
		FinalURL:      sourceOrigin + "/agent-manifest.json",
		ContentSHA256: hex.EncodeToString(manSum[:]),
		HTTPStatus:    200,
		CORSStatus:    "allowed",
		ByteLength:    int64(len(manifestJSON)),
		RetrievedAt:   time.Now().UTC(),
		RawBody:       manifestJSON,
	}

	evalCtx := &rules.EvalContext{
		ScanID:           scanID,
		ProfileVersion:   o.cfg.ProfileVersion,
		TargetURL:        sourceOrigin,
		TargetOrigin:     sourceOrigin,
		ManifestArtifact: &manArt,
		NetworkArtifacts: make(map[string]*model.Artifact),
		SchemaIssues:     make(map[string][]network.ValidationIssue),
	}

	parsedMan, manErr := manifest.ParseManifest([]byte(manifestJSON))
	if manErr != nil {
		evalCtx.ManifestParseErr = manErr
	} else {
		evalCtx.Manifest = parsedMan
	}

	var linksMap *manifest.LinksMap
	if strings.TrimSpace(linksJSON) != "" {
		if lm, err := manifest.ParseLinks([]byte(linksJSON)); err == nil {
			linksMap = lm
			evalCtx.Links = lm
		}
	}

	netSum := sha256.Sum256([]byte(networkJSON))
	netName := "supplied_network"
	var entry manifest.NetworkEntry
	if parsedMan != nil && len(parsedMan.Networks) > 0 {
		entry = parsedMan.Networks[0]
		if entry.Name != "" {
			netName = entry.Name
		}
	} else {
		entry = manifest.NetworkEntry{Name: netName, Hocon: "./" + netName + ".network.json"}
	}

	netArt := model.Artifact{
		ID:            scanID + ":net",
		ScanID:        scanID,
		ArtifactType:  "network",
		SourceURL:     sourceOrigin + "/" + netName + ".network.json",
		FinalURL:      sourceOrigin + "/" + netName + ".network.json",
		ContentSHA256: hex.EncodeToString(netSum[:]),
		HTTPStatus:    200,
		CORSStatus:    "allowed",
		ByteLength:    int64(len(networkJSON)),
		RetrievedAt:   time.Now().UTC(),
		RawBody:       networkJSON,
	}
	var rawObj map[string]any
	if json.Unmarshal([]byte(networkJSON), &rawObj) == nil && rawObj != nil {
		b, _ := json.Marshal(rawObj)
		netArt.NormalizedJSON = string(b)
	}
	evalCtx.NetworkArtifacts[netName] = &netArt

	var nets []model.AgentNetwork
	if netArt.NormalizedJSON != "" {
		if issues, verr := network.ValidateAgainstSchema([]byte(networkJSON)); verr == nil && len(issues) > 0 {
			evalCtx.SchemaIssues[netName] = issues
		}
		if an, perr := network.ParseAndNormalize(scanID, entry, parsedMan, linksMap, sourceOrigin, sourceOrigin, netArt.ID, netArt.SourceURL, []byte(networkJSON)); perr == nil {
			nets = append(nets, *an)
		}
	}
	evalCtx.Networks = nets

	gb := graph.Build(scanID, nets, parsedMan, sourceOrigin, o.cfg.MaxAgentsPerNetwork, o.cfg.MaxGraphEdges)
	evalCtx.Graph = gb.Graph
	evalCtx.Cycles = gb.Cycles
	evalCtx.MaxDepth = gb.MaxDepth
	evalCtx.UnresolvedRefs = gb.UnresolvedRefs

	findings, ruleResults := o.registry.EvaluateAll(evalCtx)
	artifacts := []model.Artifact{manArt, netArt}
	scored, summary := risk.Evaluate(findings, ruleResults, artifacts, nets, gb.Graph, nil, nil, nil)

	return StaticAnalysisResult{
		Summary:     summary,
		Networks:    nets,
		Graph:       gb.Graph,
		Findings:    scored,
		RuleResults: ruleResults,
	}, nil
}

func toModelArtifact(scanID, artType string, r *fetch.Result) model.Artifact {
	a := model.Artifact{
		ID:            uuid.NewString(),
		ScanID:        scanID,
		ArtifactType:  artType,
		SourceURL:     r.SourceURL,
		FinalURL:      r.FinalURL,
		ContentSHA256: r.SHA256,
		ContentType:   r.ContentType,
		ByteLength:    r.ByteLength,
		HTTPStatus:    r.HTTPStatus,
		CORSStatus:    r.CORSStatus,
		CORSHeaders:   r.CORSHeaders,
		ETag:          r.ETag,
		LastModified:  r.LastModified,
		RedirectChain: r.RedirectChain,
		TLSInfo:       r.TLSInfo,
		DurationMs:    r.DurationMs,
		RetrievedAt:   time.Now().UTC(),
	}
	// Pass RawBody transiently in memory for AT-DATA-004 credential scanning;
	// Store.SaveScanResults only persists raw_body when run.RetainRawArtifacts is true.
	a.RawBody = string(r.Body)
	return a
}
