-- Migration 001: Rakshak incremental report schema
-- Safe to run repeatedly on PostgreSQL / Supabase without deleting existing data.

ALTER TABLE IF EXISTS safety_events
  ADD COLUMN IF NOT EXISTS remediation_json TEXT NOT NULL DEFAULT '[]',
  ADD COLUMN IF NOT EXISTS target_summary VARCHAR(255),
  ADD COLUMN IF NOT EXISTS limitations TEXT,
  ADD COLUMN IF NOT EXISTS analysis_mode VARCHAR(160),
  ADD COLUMN IF NOT EXISTS metadata_json TEXT NOT NULL DEFAULT '{}';

CREATE INDEX IF NOT EXISTS ix_safety_events_owner_created
  ON safety_events (owner_id, created_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS uq_safety_event_source_per_owner
  ON safety_events (owner_id, source_event_id);

-- These application tables are accessed only through FastAPI, which authenticates its
-- own short-lived Rakshak session and scopes every query by owner_id/participant ID.
-- Do not enable auth.uid()-based RLS here: the FastAPI database connection does not
-- carry the caller's Supabase JWT, so auth.uid() would be NULL and valid API queries
-- would fail closed. If direct browser access is introduced later, add a separate
-- RLS migration and pass the caller JWT to Postgres (or use a dedicated, tested role).
