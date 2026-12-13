-- 002_trust_score.sql: Align persisted scan_runs with hackathon Trust Score (100 -> 0) and insufficient evidence state.
ALTER TABLE scan_runs ADD COLUMN trust_score INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scan_runs ADD COLUMN trust_classification TEXT NOT NULL DEFAULT 'Insufficient evidence';
ALTER TABLE scan_runs ADD COLUMN insufficient_evidence INTEGER NOT NULL DEFAULT 0;
