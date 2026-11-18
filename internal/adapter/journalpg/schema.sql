-- The journal: one row per record, in the order of the chain. line holds
-- the record exactly as it was hashed; everything else derives from it.
CREATE TABLE doorward_journal (
    seq  bigint PRIMARY KEY CHECK (seq >= 0),
    hash text   NOT NULL UNIQUE,
    line text   NOT NULL,
    -- jsonb refuses the escape of U+0000, which a name an agent chose can
    -- hold. Reading the kind through U+FFFD instead keeps every record
    -- insertable; line itself is stored unchanged.
    kind text   GENERATED ALWAYS AS ((replace(line, '\u0000', '\uFFFD')::jsonb) ->> 'kind') STORED
);

CREATE INDEX doorward_journal_kind_seq ON doorward_journal (kind, seq);

-- The database refuses what the journal must never see, whoever asks.
CREATE FUNCTION doorward_journal_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'doorward_journal is append-only: % is refused', TG_OP;
END $$;

CREATE TRIGGER doorward_journal_no_change
    BEFORE UPDATE OR DELETE ON doorward_journal
    FOR EACH ROW EXECUTE FUNCTION doorward_journal_append_only();

CREATE TRIGGER doorward_journal_no_truncate
    BEFORE TRUNCATE ON doorward_journal
    FOR EACH STATEMENT EXECUTE FUNCTION doorward_journal_append_only();

CREATE FUNCTION doorward_journal_next_seq() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.seq <> COALESCE((SELECT max(seq) FROM doorward_journal), -1) + 1 THEN
        RAISE EXCEPTION 'doorward_journal: seq % does not follow the last record', NEW.seq;
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER doorward_journal_dense
    BEFORE INSERT ON doorward_journal
    FOR EACH ROW EXECUTE FUNCTION doorward_journal_next_seq();
