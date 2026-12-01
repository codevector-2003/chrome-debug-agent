-- Evidence screenshots for the Chrome debug agent, stored next to the ledger.
--
-- Run after 001_ledger.sql:  psql "$ADMIN_DATABASE_URL" -f migrations/002_evidence.sql
--
-- Same protections as the ledger: the agent (ledger_writer) may only insert
-- and read; triggers refuse updates, and refuse deletes and truncation to
-- anyone without explicit ledger_retention membership. ledger-retention
-- removes evidence older than EVIDENCE_RETENTION (7 days by default). Each
-- image's sha256 is also in the ledger record of its action, and
-- ledger-verify checks that they still match.

BEGIN;

CREATE TABLE IF NOT EXISTS ledger_evidence (
  session_id TEXT NOT NULL,
  action_id  TEXT NOT NULL,
  kind       TEXT NOT NULL,          -- before | after | approval
  mime       TEXT NOT NULL,
  sha256     TEXT NOT NULL,
  bytes      INTEGER NOT NULL,
  time       TIMESTAMPTZ NOT NULL DEFAULT now(),
  data       BYTEA NOT NULL,
  PRIMARY KEY (session_id, action_id, kind)
);
CREATE INDEX IF NOT EXISTS ledger_evidence_time ON ledger_evidence (time);

-- Extend the shared trigger function so retention may delete evidence too.
CREATE OR REPLACE FUNCTION ledger_refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    RAISE EXCEPTION 'ledger records cannot be changed';
  END IF;
  -- Explicit, direct membership only: pg_has_role() is true for every
  -- superuser, which would let the table owner delete records.
  IF TG_TABLE_NAME IN ('ledger_records', 'ledger_evidence') AND EXISTS (
       SELECT 1 FROM pg_auth_members m
       JOIN pg_roles r ON r.oid = m.roleid
       JOIN pg_roles u ON u.oid = m.member
       WHERE r.rolname = 'ledger_retention' AND u.rolname = current_user) THEN
    IF TG_OP = 'TRUNCATE' THEN
      RAISE EXCEPTION '% cannot be truncated; retention deletes by age', TG_TABLE_NAME;
    END IF;
    RETURN OLD;
  END IF;
  RAISE EXCEPTION '% on % is not allowed', TG_OP, TG_TABLE_NAME;
END $$;

DROP TRIGGER IF EXISTS ledger_evidence_no_change ON ledger_evidence;
CREATE TRIGGER ledger_evidence_no_change BEFORE UPDATE OR DELETE ON ledger_evidence
  FOR EACH ROW EXECUTE FUNCTION ledger_refuse_change();
DROP TRIGGER IF EXISTS ledger_evidence_no_truncate ON ledger_evidence;
CREATE TRIGGER ledger_evidence_no_truncate BEFORE TRUNCATE ON ledger_evidence
  FOR EACH STATEMENT EXECUTE FUNCTION ledger_refuse_change();

REVOKE ALL ON ledger_evidence FROM PUBLIC;
GRANT SELECT, INSERT ON ledger_evidence TO ledger_writer;
GRANT SELECT, DELETE ON ledger_evidence TO ledger_retention;

COMMIT;
