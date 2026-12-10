-- Revert Migration 003

ALTER TABLE projects
  DROP COLUMN IF EXISTS firebase_credentials_encrypted;
