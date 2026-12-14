package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/agenttrust/agenttrust/internal/model"
	"github.com/agenttrust/agenttrust/migrations"
	_ "modernc.org/sqlite"
)

// Store wraps SQLite persistence with WAL mode, foreign keys, and explicit transactions.
type Store struct {
	db *sql.DB
}

// Open initializes the SQLite database in dataDir and applies embedded migrations.
func Open(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return nil, fmt.Errorf("creating data dir %q: %w", dataDir, err)
	}
	dbPath := filepath.Join(dataDir, "agenttrust.db")
	dsn := fmt.Sprintf("file:%s?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)", filepath.ToSlash(dbPath))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("opening sqlite: %w", err)
	}
	// SQLite serializes writes; keep connection pool restrained per PRD Section 17.2.
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)

	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("pinging sqlite: %w", err)
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func (s *Store) migrate() error {
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("creating schema_migrations: %w", err)
	}
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		return fmt.Errorf("reading embedded migrations: %w", err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	for _, name := range names {
		var count int
		if err := s.db.QueryRow(`SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, name).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			continue
		}
		sqlBytes, err := fs.ReadFile(migrations.FS, name)
		if err != nil {
			return err
		}
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(string(sqlBytes)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("executing migration %s: %w", name, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, name, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// CreateScan inserts an initial scan_runs row.
func (s *Store) CreateScan(ctx context.Context, run model.ScanRun) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO scan_runs (
			id, target_url, target_origin, network_name, profile_version, scanner_version,
			mode, status, trust_score, trust_classification, insufficient_evidence,
			retain_raw_artifacts, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		run.ID, run.TargetURL, run.TargetOrigin, run.NetworkName, run.ProfileVersion, run.ScannerVersion,
		run.Mode, string(run.Status), run.TrustScore, run.TrustClassification, boolInt(run.InsufficientEvidence),
		boolInt(run.RetainRawArtifacts), run.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

// UpdateScanStatus persists a scan status transition and optional error/timestamps.
func (s *Store) UpdateScanStatus(ctx context.Context, scanID string, status model.ScanStatus, errCode, errMsg string, startedAt, completedAt *time.Time, durationMs int64) error {
	var startStr, compStr any
	if startedAt != nil {
		startStr = startedAt.UTC().Format(time.RFC3339Nano)
	}
	if completedAt != nil {
		compStr = completedAt.UTC().Format(time.RFC3339Nano)
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE scan_runs
		SET status = ?,
		    error_code = CASE WHEN ? <> '' THEN ? ELSE error_code END,
		    error_message = CASE WHEN ? <> '' THEN ? ELSE error_message END,
		    started_at = COALESCE(?, started_at),
		    completed_at = COALESCE(?, completed_at),
		    duration_ms = CASE WHEN ? > 0 THEN ? ELSE duration_ms END
		WHERE id = ?`,
		string(status), errCode, errCode, errMsg, errMsg, startStr, compStr, durationMs, durationMs, scanID,
	)
	return err
}

// SaveScanResults atomically persists artifacts, networks, agents, edges, capabilities, findings, rule results, and summary.
func (s *Store) SaveScanResults(
	ctx context.Context,
	run model.ScanRun,
	artifacts []model.Artifact,
	nets []model.AgentNetwork,
	graph model.NormalizedGraph,
	findings []model.Finding,
	ruleResults []model.RuleResult,
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	summaryBytes, err := json.Marshal(run.Summary)
	if err != nil {
		return err
	}
	var startStr, compStr any
	if run.StartedAt != nil {
		startStr = run.StartedAt.UTC().Format(time.RFC3339Nano)
	}
	if run.CompletedAt != nil {
		compStr = run.CompletedAt.UTC().Format(time.RFC3339Nano)
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE scan_runs
		SET network_name = ?, status = ?, trust_score = ?, trust_classification = ?, insufficient_evidence = ?,
		    risk_index = ?, risk_formula_version = ?, risk_band = ?,
		    critical_present = ?, coverage_percent = ?, conformance_status = ?, summary_json = ?,
		    error_code = ?, error_message = ?, started_at = COALESCE(?, started_at),
		    completed_at = COALESCE(?, completed_at), duration_ms = ?
		WHERE id = ?`,
		run.NetworkName, string(run.Status), run.TrustScore, run.TrustClassification, boolInt(run.InsufficientEvidence),
		run.RiskIndex, run.RiskFormulaVersion, run.RiskBand,
		boolInt(run.CriticalPresent), run.CoveragePercent, string(run.ConformanceStatus), string(summaryBytes),
		run.ErrorCode, run.ErrorMessage, startStr, compStr, run.DurationMs, run.ID,
	); err != nil {
		return err
	}

	// Replace child records cleanly in case of re-finalization.
	for _, tbl := range []string{"scan_artifacts", "scan_networks", "scan_agents", "scan_edges", "scan_capabilities", "scan_findings", "scan_rule_results"} {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+tbl+" WHERE scan_id = ?", run.ID); err != nil {
			return err
		}
	}

	if len(artifacts) > 0 {
		artStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO scan_artifacts (
				id, scan_id, artifact_type, source_url, final_url, content_sha256, content_type,
				byte_length, http_status, cors_status, cors_headers_json, etag, last_modified,
				redirect_chain_json, tls_info_json, duration_ms, retrieved_at, normalized_json, raw_body
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer artStmt.Close()
		for _, a := range artifacts {
			corsJSON, _ := json.Marshal(a.CORSHeaders)
			chainJSON, _ := json.Marshal(a.RedirectChain)
			tlsJSON, _ := json.Marshal(a.TLSInfo)
			rawBody := ""
			if run.RetainRawArtifacts {
				rawBody = a.RawBody
			}
			if _, err := artStmt.ExecContext(ctx,
				a.ID, run.ID, a.ArtifactType, a.SourceURL, a.FinalURL, a.ContentSHA256, a.ContentType,
				a.ByteLength, a.HTTPStatus, a.CORSStatus, string(corsJSON), a.ETag, a.LastModified,
				string(chainJSON), string(tlsJSON), a.DurationMs, a.RetrievedAt.UTC().Format(time.RFC3339Nano),
				a.NormalizedJSON, rawBody,
			); err != nil {
				return err
			}
		}
	}

	if len(nets) > 0 {
		netStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO scan_networks (id, scan_id, network_name, front_agent, source_artifact_id, metadata_json)
			VALUES (?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer netStmt.Close()
		agStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO scan_agents (
				id, scan_id, network_name, agent_name, is_front_agent, node_type, description,
				instruction_hash, instruction_redacted, function_schema_json, metadata_json
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer agStmt.Close()
		capStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO scan_capabilities (
				id, scan_id, agent_name, capability_name, capability_type, endpoint_origin, effect, schema_json, metadata_json
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer capStmt.Close()

		for _, n := range nets {
			if _, err := netStmt.ExecContext(ctx,
				run.ID+":"+n.Name, run.ID, n.Name, n.FrontAgent, n.SourceArtifactID, n.MetadataJSON,
			); err != nil {
				return err
			}
			for _, ag := range n.Agents {
				if _, err := agStmt.ExecContext(ctx,
					ag.ID, run.ID, n.Name, ag.AgentName, boolInt(ag.IsFrontAgent), ag.NodeType, ag.Description,
					ag.InstructionHash, ag.InstructionRedacted, ag.FunctionSchemaJSON, ag.MetadataJSON,
				); err != nil {
					return err
				}
			}
			for _, capItem := range n.Capabilities {
				if _, err := capStmt.ExecContext(ctx,
					capItem.ID, run.ID, capItem.AgentName, capItem.CapabilityName, capItem.CapabilityType,
					capItem.EndpointOrigin, capItem.Effect, capItem.SchemaJSON, capItem.MetadataJSON,
				); err != nil {
					return err
				}
			}
		}
	}

	if len(graph.Edges) > 0 {
		edgeStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO scan_edges (
				id, scan_id, source_node, destination_node, edge_type, source_artifact, source_pointer,
				capability, is_external, resolved_status, target_origin, metadata_json
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer edgeStmt.Close()
		for _, e := range graph.Edges {
			metaJSON := e.MetadataJSON
			if metaJSON == "" {
				b, _ := json.Marshal(map[string]any{"source_artifact": e.SourceArtifact, "capability": e.Capability, "is_external": e.IsExternal, "target_origin": e.TargetOrigin})
				metaJSON = string(b)
			}
			if _, err := edgeStmt.ExecContext(ctx,
				e.ID, run.ID, e.SourceNode, e.DestinationNode, e.EdgeType, e.SourceArtifact, e.SourcePointer,
				e.Capability, boolInt(e.IsExternal), e.ResolvedStatus, e.TargetOrigin, metaJSON,
			); err != nil {
				return err
			}
		}
	}

	if len(findings) > 0 {
		fStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO scan_findings (
				id, scan_id, rule_id, rule_version, category, title, severity, confidence, status,
				affected_resource, source_artifact_id, artifact_url, artifact_hash, json_pointer,
				evidence_redacted, explanation, potential_impact, preconditions, recommendation,
				owasp_mappings_json, assessment_kind, exposure_multiplier, points, dedup_key
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer fStmt.Close()
		for _, f := range findings {
			owaspJSON, _ := json.Marshal(f.OWASPMappings)
			if _, err := fStmt.ExecContext(ctx,
				f.ID, run.ID, f.RuleID, f.RuleVersion, f.Category, f.Title, string(f.Severity), string(f.Confidence), f.Status,
				f.AffectedResource, f.SourceArtifactID, f.ArtifactURL, f.ArtifactHash, f.JSONPointer,
				f.EvidenceRedacted, f.Explanation, f.PotentialImpact, f.Preconditions, f.Recommendation,
				string(owaspJSON), f.AssessmentKind, f.ExposureMultiplier, f.Points, f.DedupKey,
			); err != nil {
				return err
			}
		}
	}

	if len(ruleResults) > 0 {
		rrStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO scan_rule_results (id, scan_id, rule_id, rule_version, outcome, reason)
			VALUES (?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer rrStmt.Close()
		for _, rr := range ruleResults {
			if _, err := rrStmt.ExecContext(ctx,
				rr.ID, run.ID, rr.RuleID, rr.RuleVersion, string(rr.Outcome), rr.Reason,
			); err != nil {
				return err
			}
		}
	}

	return tx.Commit()
}

// AppendScanEvent persists a progress/stage event for SSE replay.
func (s *Store) AppendScanEvent(ctx context.Context, ev model.ScanEvent) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO scan_events (id, scan_id, seq, event_type, stage, message, progress_percent, metadata_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.ID, ev.ScanID, ev.Seq, ev.EventType, ev.Stage, ev.Message, ev.ProgressPercent,
		ev.MetadataJSON, ev.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (s *Store) ListScanEvents(ctx context.Context, scanID string, afterSeq int) ([]model.ScanEvent, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, scan_id, seq, event_type, COALESCE(stage,''), COALESCE(message,''), progress_percent, COALESCE(metadata_json,''), created_at
		FROM scan_events WHERE scan_id = ? AND seq > ? ORDER BY seq ASC`, scanID, afterSeq)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.ScanEvent
	for rows.Next() {
		var ev model.ScanEvent
		var ts string
		if err := rows.Scan(&ev.ID, &ev.ScanID, &ev.Seq, &ev.EventType, &ev.Stage, &ev.Message, &ev.ProgressPercent, &ev.MetadataJSON, &ts); err != nil {
			return nil, err
		}
		ev.CreatedAt, _ = time.Parse(time.RFC3339Nano, ts)
		out = append(out, ev)
	}
	return out, rows.Err()
}

// GetScan returns a single ScanRun by ID.
func (s *Store) GetScan(ctx context.Context, scanID string) (*model.ScanRun, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, target_url, target_origin, COALESCE(network_name,''), COALESCE(profile_version,''), scanner_version,
		       mode, status, COALESCE(trust_score,0), COALESCE(trust_classification,'Insufficient evidence'), COALESCE(insufficient_evidence,0),
		       COALESCE(risk_index,0), COALESCE(risk_formula_version,'v2.0.0'), COALESCE(risk_band,'Low observed static risk'),
		       critical_present, COALESCE(coverage_percent,0), COALESCE(conformance_status,'NOT_PROFILED'),
		       COALESCE(summary_json,''), COALESCE(browser_probe_json,''), retain_raw_artifacts,
		       COALESCE(error_code,''), COALESCE(error_message,''), created_at, started_at, completed_at, COALESCE(duration_ms,0)
		FROM scan_runs WHERE id = ?`, scanID)
	run, err := scanRunRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return run, err
}

type ScanFilter struct {
	Origin      string
	RiskBand    string
	Conformance string
	FromDate    string
	ToDate      string
	Limit       int
	Offset      int
}

func (s *Store) ListScans(ctx context.Context, f ScanFilter) ([]model.ScanRun, error) {
	var where []string
	var args []any
	if f.Origin != "" {
		where = append(where, "target_origin LIKE ?")
		args = append(args, "%"+f.Origin+"%")
	}
	if f.RiskBand != "" {
		where = append(where, "risk_band = ?")
		args = append(args, f.RiskBand)
	}
	if f.Conformance != "" {
		where = append(where, "conformance_status = ?")
		args = append(args, f.Conformance)
	}
	if f.FromDate != "" {
		where = append(where, "created_at >= ?")
		args = append(args, f.FromDate)
	}
	if f.ToDate != "" {
		where = append(where, "created_at <= ?")
		args = append(args, f.ToDate)
	}
	q := `
		SELECT id, target_url, target_origin, COALESCE(network_name,''), COALESCE(profile_version,''), scanner_version,
		       mode, status, COALESCE(trust_score,0), COALESCE(trust_classification,'Insufficient evidence'), COALESCE(insufficient_evidence,0),
		       COALESCE(risk_index,0), COALESCE(risk_formula_version,'v2.0.0'), COALESCE(risk_band,'Low observed static risk'),
		       critical_present, COALESCE(coverage_percent,0), COALESCE(conformance_status,'NOT_PROFILED'),
		       COALESCE(summary_json,''), COALESCE(browser_probe_json,''), retain_raw_artifacts,
		       COALESCE(error_code,''), COALESCE(error_message,''), created_at, started_at, completed_at, COALESCE(duration_ms,0)
		FROM scan_runs`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	limit := f.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	q += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.ScanRun
	for rows.Next() {
		run, err := scanRunRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *run)
	}
	return out, rows.Err()
}

func (s *Store) DeleteScan(ctx context.Context, scanID string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM scan_runs WHERE id = ?`, scanID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) SaveBrowserProbe(ctx context.Context, scanID string, probe model.BrowserProbe, updatedSummary *model.ScanSummary, conf model.ConformanceStatus) error {
	probeBytes, _ := json.Marshal(probe)
	sumBytes, _ := json.Marshal(updatedSummary)
	_, err := s.db.ExecContext(ctx, `
		UPDATE scan_runs SET browser_probe_json = ?, summary_json = ?, conformance_status = ? WHERE id = ?`,
		string(probeBytes), string(sumBytes), string(conf), scanID,
	)
	return err
}

func (s *Store) ListArtifacts(ctx context.Context, scanID string) ([]model.Artifact, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, scan_id, artifact_type, source_url, COALESCE(final_url,''), COALESCE(content_sha256,''),
		       COALESCE(content_type,''), COALESCE(byte_length,0), COALESCE(http_status,0), COALESCE(cors_status,''),
		       COALESCE(cors_headers_json,''), COALESCE(etag,''), COALESCE(last_modified,''),
		       COALESCE(redirect_chain_json,''), COALESCE(tls_info_json,''), COALESCE(duration_ms,0),
		       COALESCE(retrieved_at,''), COALESCE(normalized_json,'')
		FROM scan_artifacts WHERE scan_id = ?`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Artifact
	for rows.Next() {
		var a model.Artifact
		var corsJ, chainJ, tlsJ, retTS string
		if err := rows.Scan(&a.ID, &a.ScanID, &a.ArtifactType, &a.SourceURL, &a.FinalURL, &a.ContentSHA256,
			&a.ContentType, &a.ByteLength, &a.HTTPStatus, &a.CORSStatus, &corsJ, &a.ETag, &a.LastModified,
			&chainJ, &tlsJ, &a.DurationMs, &retTS, &a.NormalizedJSON); err != nil {
			return nil, err
		}
		if corsJ != "" {
			_ = json.Unmarshal([]byte(corsJ), &a.CORSHeaders)
		}
		if chainJ != "" {
			_ = json.Unmarshal([]byte(chainJ), &a.RedirectChain)
		}
		if tlsJ != "" && tlsJ != "null" {
			var ti model.TLSInfo
			if json.Unmarshal([]byte(tlsJ), &ti) == nil {
				a.TLSInfo = &ti
			}
		}
		a.RetrievedAt, _ = time.Parse(time.RFC3339Nano, retTS)
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) ListFindings(ctx context.Context, scanID, severity, category, search string) ([]model.Finding, error) {
	q := `
		SELECT id, scan_id, rule_id, rule_version, category, title, severity, confidence, status,
		       COALESCE(affected_resource,''), COALESCE(source_artifact_id,''), COALESCE(artifact_url,''),
		       COALESCE(artifact_hash,''), COALESCE(json_pointer,''), COALESCE(evidence_redacted,''),
		       COALESCE(explanation,''), COALESCE(potential_impact,''), COALESCE(preconditions,''),
		       COALESCE(recommendation,''), COALESCE(owasp_mappings_json,'[]'), assessment_kind,
		       exposure_multiplier, points, dedup_key
		FROM scan_findings WHERE scan_id = ?`
	args := []any{scanID}
	if severity != "" {
		q += " AND severity = ?"
		args = append(args, strings.ToUpper(severity))
	}
	if category != "" {
		q += " AND category = ?"
		args = append(args, category)
	}
	if search != "" {
		q += " AND (rule_id LIKE ? OR title LIKE ? OR affected_resource LIKE ? OR explanation LIKE ?)"
		p := "%" + search + "%"
		args = append(args, p, p, p, p)
	}
	q += " ORDER BY points DESC, rule_id ASC"
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Finding
	for rows.Next() {
		var f model.Finding
		var owaspJ string
		if err := rows.Scan(&f.ID, &f.ScanID, &f.RuleID, &f.RuleVersion, &f.Category, &f.Title,
			&f.Severity, &f.Confidence, &f.Status, &f.AffectedResource, &f.SourceArtifactID,
			&f.ArtifactURL, &f.ArtifactHash, &f.JSONPointer, &f.EvidenceRedacted, &f.Explanation,
			&f.PotentialImpact, &f.Preconditions, &f.Recommendation, &owaspJ, &f.AssessmentKind,
			&f.ExposureMultiplier, &f.Points, &f.DedupKey); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(owaspJ), &f.OWASPMappings)
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) ListNetworks(ctx context.Context, scanID string) ([]model.AgentNetwork, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT network_name, COALESCE(front_agent,''), COALESCE(source_artifact_id,''), COALESCE(metadata_json,'')
		FROM scan_networks WHERE scan_id = ?`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.AgentNetwork
	for rows.Next() {
		var n model.AgentNetwork
		if err := rows.Scan(&n.Name, &n.FrontAgent, &n.SourceArtifactID, &n.MetadataJSON); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) ListAgents(ctx context.Context, scanID string) ([]model.Agent, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, scan_id, network_name, agent_name, is_front_agent, node_type, COALESCE(description,''),
		       COALESCE(instruction_hash,''), COALESCE(instruction_redacted,''), COALESCE(function_schema_json,''), COALESCE(metadata_json,'')
		FROM scan_agents WHERE scan_id = ?`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Agent
	for rows.Next() {
		var ag model.Agent
		var frontInt int
		if err := rows.Scan(&ag.ID, &ag.ScanID, &ag.NetworkName, &ag.AgentName, &frontInt, &ag.NodeType,
			&ag.Description, &ag.InstructionHash, &ag.InstructionRedacted, &ag.FunctionSchemaJSON, &ag.MetadataJSON); err != nil {
			return nil, err
		}
		ag.IsFrontAgent = frontInt == 1
		out = append(out, ag)
	}
	return out, rows.Err()
}

func (s *Store) ListEdges(ctx context.Context, scanID string) ([]model.GraphEdge, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, scan_id, source_node, destination_node, edge_type, COALESCE(source_artifact,''),
		       COALESCE(source_pointer,''), COALESCE(capability,''), is_external, resolved_status,
		       COALESCE(target_origin,''), COALESCE(metadata_json,'')
		FROM scan_edges WHERE scan_id = ?`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.GraphEdge
	for rows.Next() {
		var e model.GraphEdge
		var extInt int
		if err := rows.Scan(&e.ID, &e.ScanID, &e.SourceNode, &e.DestinationNode, &e.EdgeType,
			&e.SourceArtifact, &e.SourcePointer, &e.Capability, &extInt, &e.ResolvedStatus,
			&e.TargetOrigin, &e.MetadataJSON); err != nil {
			return nil, err
		}
		e.IsExternal = extInt == 1
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) ListCapabilities(ctx context.Context, scanID string) ([]model.Capability, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, scan_id, COALESCE(agent_name,''), COALESCE(capability_name,''), COALESCE(capability_type,''),
		       COALESCE(endpoint_origin,''), COALESCE(effect,''), COALESCE(schema_json,''), COALESCE(metadata_json,'')
		FROM scan_capabilities WHERE scan_id = ?`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Capability
	for rows.Next() {
		var c model.Capability
		if err := rows.Scan(&c.ID, &c.ScanID, &c.AgentName, &c.CapabilityName, &c.CapabilityType,
			&c.EndpointOrigin, &c.Effect, &c.SchemaJSON, &c.MetadataJSON); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) ListRuleResults(ctx context.Context, scanID string) ([]model.RuleResult, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, scan_id, rule_id, rule_version, outcome, COALESCE(reason,'')
		FROM scan_rule_results WHERE scan_id = ? ORDER BY rule_id`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.RuleResult
	for rows.Next() {
		var rr model.RuleResult
		if err := rows.Scan(&rr.ID, &rr.ScanID, &rr.RuleID, &rr.RuleVersion, &rr.Outcome, &rr.Reason); err != nil {
			return nil, err
		}
		out = append(out, rr)
	}
	return out, rows.Err()
}

// PolicyProfileRow stores a persisted policy profile.
type PolicyProfileRow struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Version    int       `json:"version"`
	IsDefault  bool      `json:"is_default"`
	PolicyJSON string    `json:"policy_json"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func (s *Store) UpsertPolicyProfile(ctx context.Context, p PolicyProfileRow) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO policy_profiles (id, name, version, is_default, policy_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			version = excluded.version,
			is_default = excluded.is_default,
			policy_json = excluded.policy_json,
			updated_at = excluded.updated_at`,
		p.ID, p.Name, p.Version, boolInt(p.IsDefault), p.PolicyJSON,
		p.CreatedAt.UTC().Format(time.RFC3339Nano), p.UpdatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (s *Store) ListPolicyProfiles(ctx context.Context) ([]PolicyProfileRow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, version, is_default, policy_json, created_at, updated_at
		FROM policy_profiles ORDER BY is_default DESC, updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PolicyProfileRow
	for rows.Next() {
		var p PolicyProfileRow
		var defInt int
		var cTS, uTS string
		if err := rows.Scan(&p.ID, &p.Name, &p.Version, &defInt, &p.PolicyJSON, &cTS, &uTS); err != nil {
			return nil, err
		}
		p.IsDefault = defInt == 1
		p.CreatedAt, _ = time.Parse(time.RFC3339Nano, cTS)
		p.UpdatedAt, _ = time.Parse(time.RFC3339Nano, uTS)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) GetPolicyProfile(ctx context.Context, id string) (*PolicyProfileRow, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, version, is_default, policy_json, created_at, updated_at
		FROM policy_profiles WHERE id = ?`, id)
	var p PolicyProfileRow
	var defInt int
	var cTS, uTS string
	err := row.Scan(&p.ID, &p.Name, &p.Version, &defInt, &p.PolicyJSON, &cTS, &uTS)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p.IsDefault = defInt == 1
	p.CreatedAt, _ = time.Parse(time.RFC3339Nano, cTS)
	p.UpdatedAt, _ = time.Parse(time.RFC3339Nano, uTS)
	return &p, nil
}

func (s *Store) SavePolicySimulation(ctx context.Context, id, scanID, profileID, reqJSON, decision, reasonsJSON, obligationsJSON string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO policy_simulations (id, scan_id, policy_profile_id, request_json, decision, reasons_json, obligations_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id, nullableStr(scanID), nullableStr(profileID), reqJSON, decision, reasonsJSON, obligationsJSON, time.Now().UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (s *Store) ListPolicySimulations(ctx context.Context, scanID string) ([]map[string]any, error) {
	q := `SELECT id, COALESCE(scan_id,''), COALESCE(policy_profile_id,''), request_json, decision, reasons_json, COALESCE(obligations_json,'{}'), created_at
	      FROM policy_simulations`
	var args []any
	if scanID != "" {
		q += " WHERE scan_id = ?"
		args = append(args, scanID)
	}
	q += " ORDER BY created_at DESC LIMIT 50"
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var id, sid, pid, reqJ, dec, reaJ, oblJ, ts string
		if err := rows.Scan(&id, &sid, &pid, &reqJ, &dec, &reaJ, &oblJ, &ts); err != nil {
			return nil, err
		}
		var reqObj, reaObj, oblObj any
		_ = json.Unmarshal([]byte(reqJ), &reqObj)
		_ = json.Unmarshal([]byte(reaJ), &reaObj)
		_ = json.Unmarshal([]byte(oblJ), &oblObj)
		out = append(out, map[string]any{
			"id": id, "scan_id": sid, "policy_profile_id": pid,
			"request": reqObj, "decision": dec, "reasons": reaObj, "obligations": oblObj, "created_at": ts,
		})
	}
	return out, rows.Err()
}

type scanner interface {
	Scan(dest ...any) error
}

func scanRunRow(row scanner) (*model.ScanRun, error) {
	var r model.ScanRun
	var insuffInt, critInt, retInt int
	var sumJ, probeJ, createdTS string
	var startTS, compTS sql.NullString
	if err := row.Scan(
		&r.ID, &r.TargetURL, &r.TargetOrigin, &r.NetworkName, &r.ProfileVersion, &r.ScannerVersion,
		&r.Mode, &r.Status, &r.TrustScore, &r.TrustClassification, &insuffInt,
		&r.RiskIndex, &r.RiskFormulaVersion, &r.RiskBand,
		&critInt, &r.CoveragePercent, &r.ConformanceStatus,
		&sumJ, &probeJ, &retInt, &r.ErrorCode, &r.ErrorMessage,
		&createdTS, &startTS, &compTS, &r.DurationMs,
	); err != nil {
		return nil, err
	}
	r.InsufficientEvidence = insuffInt == 1
	r.CriticalPresent = critInt == 1
	r.RetainRawArtifacts = retInt == 1
	if sumJ != "" && sumJ != "null" {
		var s model.ScanSummary
		if json.Unmarshal([]byte(sumJ), &s) == nil {
			r.Summary = &s
			if r.TrustClassification == "" || (r.TrustScore == 0 && s.TrustScore > 0) {
				r.TrustScore = s.TrustScore
				r.TrustClassification = s.TrustClassification
				r.InsufficientEvidence = s.InsufficientEvidence
			}
		}
	}
	if probeJ != "" && probeJ != "null" {
		var bp model.BrowserProbe
		if json.Unmarshal([]byte(probeJ), &bp) == nil {
			r.BrowserProbe = &bp
		}
	}
	r.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdTS)
	if startTS.Valid {
		t, _ := time.Parse(time.RFC3339Nano, startTS.String)
		r.StartedAt = &t
	}
	if compTS.Valid {
		t, _ := time.Parse(time.RFC3339Nano, compTS.String)
		r.CompletedAt = &t
	}
	return &r, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nullableStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}
