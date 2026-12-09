-- Migration 001: Foundation bootstrap table for schema version verification
CREATE TABLE IF NOT EXISTS watchtower_foundation_check (
  id INTEGER PRIMARY KEY,
  initialized_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
