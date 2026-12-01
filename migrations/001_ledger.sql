-- Action ledger for the Chrome debug agent.
--
-- Run once as the database owner:  psql "$ADMIN_DATABASE_URL" -f migrations/001_ledger.sql
-- Then create login users and grant them a group role (see the bottom).
--
-- Tamper protection:
--   * Each record is stored as the exact JSON line that was hashed (column
--     "line", TEXT not JSONB, so the bytes never change). Records chain per
--     session through prev_hash.
--   * The agent's role (ledger_writer) may only INSERT and SELECT.
--   * Triggers refuse UPDATE, and refuse DELETE and TRUNCATE to everyone
--     except members of ledger_retention, even the table owner.
--   * A unique (session_id, prev_hash) index makes a second writer fail
--     instead of forking a session's chain.
--   * Chain heads are copied to ledger_anchors, which nobody can change. A
--     rewritten chain no longer contains the anchored hashes.
-- A superuser can still disable triggers; keep superuser credentials away
-- from the agent and, for stronger separation, put the anchors in another
-- database (ANCHOR_DATABASE_URL).

BEGIN;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ledger_writer') THEN
    CREATE ROLE ledger_writer NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ledger_retention') THEN
    CREATE ROLE ledger_retention NOLOGIN;
  END IF;
END $$;

CREATE SEQUENCE IF NOT EXISTS ledger_seq;

CREATE TABLE IF NOT EXISTS ledger_records (
  seq        BIGINT PRIMARY KEY,
  time       TIMESTAMPTZ NOT NULL,
  session_id TEXT NOT NULL,
  action_id  TEXT NOT NULL DEFAULT '',
  phase      TEXT NOT NULL,
  prev_hash  TEXT NOT NULL,
  hash       TEXT NOT NULL,
  line       TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ledger_records_chain ON ledger_records (session_id, prev_hash);
CREATE INDEX IF NOT EXISTS ledger_records_session ON ledger_records (session_id, seq);
CREATE INDEX IF NOT EXISTS ledger_records_time ON ledger_records (time);

-- Chain heads copied out periodically and when sessions end.
CREATE TABLE IF NOT EXISTS ledger_anchors (
  id          BIGSERIAL PRIMARY KEY,
  time        TIMESTAMPTZ NOT NULL DEFAULT now(),
  through_seq BIGINT NOT NULL,
  heads       TEXT NOT NULL -- JSON: [{"session_id","hash","seq"}]
);

-- One row per session removed by retention, so verification still accounts
-- for anchors that point at it.
CREATE TABLE IF NOT EXISTS ledger_checkpoints (
  session_id TEXT PRIMARY KEY,
  last_seq   BIGINT NOT NULL,
  last_hash  TEXT NOT NULL,
  records    INTEGER NOT NULL,
  deleted_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION ledger_refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    RAISE EXCEPTION 'ledger records cannot be changed';
  END IF;
  -- Explicit, direct membership only: pg_has_role() is true for every
  -- superuser, which would let the table owner delete records.
  IF TG_TABLE_NAME = 'ledger_records' AND EXISTS (
       SELECT 1 FROM pg_auth_members m
       JOIN pg_roles r ON r.oid = m.roleid
       JOIN pg_roles u ON u.oid = m.member
       WHERE r.rolname = 'ledger_retention' AND u.rolname = current_user) THEN
    IF TG_OP = 'TRUNCATE' THEN
      RAISE EXCEPTION 'ledger records cannot be truncated; retention deletes whole sessions';
    END IF;
    RETURN OLD;
  END IF;
  RAISE EXCEPTION '% on % is not allowed', TG_OP, TG_TABLE_NAME;
END $$;

DROP TRIGGER IF EXISTS ledger_records_no_change ON ledger_records;
CREATE TRIGGER ledger_records_no_change BEFORE UPDATE OR DELETE ON ledger_records
  FOR EACH ROW EXECUTE FUNCTION ledger_refuse_change();
DROP TRIGGER IF EXISTS ledger_records_no_truncate ON ledger_records;
CREATE TRIGGER ledger_records_no_truncate BEFORE TRUNCATE ON ledger_records
  FOR EACH STATEMENT EXECUTE FUNCTION ledger_refuse_change();

DROP TRIGGER IF EXISTS ledger_anchors_no_change ON ledger_anchors;
CREATE TRIGGER ledger_anchors_no_change BEFORE UPDATE OR DELETE ON ledger_anchors
  FOR EACH ROW EXECUTE FUNCTION ledger_refuse_change();
DROP TRIGGER IF EXISTS ledger_anchors_no_truncate ON ledger_anchors;
CREATE TRIGGER ledger_anchors_no_truncate BEFORE TRUNCATE ON ledger_anchors
  FOR EACH STATEMENT EXECUTE FUNCTION ledger_refuse_change();

DROP TRIGGER IF EXISTS ledger_checkpoints_no_change ON ledger_checkpoints;
CREATE TRIGGER ledger_checkpoints_no_change BEFORE UPDATE OR DELETE ON ledger_checkpoints
  FOR EACH ROW EXECUTE FUNCTION ledger_refuse_change();

REVOKE ALL ON ledger_records, ledger_anchors, ledger_checkpoints FROM PUBLIC;
REVOKE ALL ON SEQUENCE ledger_seq FROM PUBLIC;

GRANT SELECT, INSERT ON ledger_records, ledger_anchors TO ledger_writer;
GRANT SELECT ON ledger_checkpoints TO ledger_writer;
GRANT USAGE ON SEQUENCE ledger_seq TO ledger_writer;
GRANT USAGE ON SEQUENCE ledger_anchors_id_seq TO ledger_writer;

GRANT SELECT, DELETE ON ledger_records TO ledger_retention;
GRANT SELECT, INSERT ON ledger_checkpoints TO ledger_retention;
GRANT SELECT ON ledger_anchors TO ledger_retention;

COMMIT;

-- Login users (run as an administrator, with your own passwords):
--   CREATE ROLE chrome_agent LOGIN PASSWORD '...' IN ROLE ledger_writer;
--   CREATE ROLE chrome_agent_retention LOGIN PASSWORD '...' IN ROLE ledger_retention;
