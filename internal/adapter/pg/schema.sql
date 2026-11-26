CREATE TABLE IF NOT EXISTS doorward_journal (
    seq  bigint PRIMARY KEY,
    kind text   NOT NULL,
    hash text   NOT NULL,
    line text   NOT NULL
);

CREATE INDEX IF NOT EXISTS doorward_journal_kind ON doorward_journal (kind, seq);

CREATE OR REPLACE FUNCTION doorward_journal_refuse() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'doorward_journal is append-only';
END;
$$;

DROP TRIGGER IF EXISTS doorward_journal_no_change ON doorward_journal;
CREATE TRIGGER doorward_journal_no_change
    BEFORE UPDATE OR DELETE ON doorward_journal
    FOR EACH ROW EXECUTE FUNCTION doorward_journal_refuse();

DROP TRIGGER IF EXISTS doorward_journal_no_truncate ON doorward_journal;
CREATE TRIGGER doorward_journal_no_truncate
    BEFORE TRUNCATE ON doorward_journal
    FOR EACH STATEMENT EXECUTE FUNCTION doorward_journal_refuse();

CREATE TABLE IF NOT EXISTS doorward_proposals (
    digest   text        PRIMARY KEY,
    created  timestamptz NOT NULL,
    payload  text        NOT NULL,
    proposer text        NOT NULL,
    status   text        NOT NULL,
    problems text        NOT NULL
);
