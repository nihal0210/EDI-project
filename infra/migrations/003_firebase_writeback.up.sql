-- Migration 003: Encrypted per-project Firebase Admin credentials for optional write-back

ALTER TABLE projects
  ADD COLUMN IF NOT EXISTS firebase_credentials_encrypted TEXT;
