-- 0026_peer_audit — keep enrolled peer identity after the peer is gone.
--
-- wg_peers holds an enrolled peer only while it is live; cleanup deletes
-- the row. enrolled_peer_history keeps one row per enrollment session
-- (register to deregister, reap or replacement), so a request row can
-- still be attributed after the peer is reaped and its IP is reused.
--
-- actions.peer_session links a request to the session that sent it.
-- peer_subject and peer_name are copies, so the row stays readable when
-- the history row is pruned.

CREATE TABLE enrolled_peer_history (
  session_id      TEXT PRIMARY KEY,   -- UUIDv7, one per registration
  peer_ip         TEXT NOT NULL,
  pubkey          TEXT NOT NULL,
  subject_key     TEXT NOT NULL,
  replacement_key TEXT,
  display_name    TEXT,
  owner           TEXT,
  profile         TEXT,
  authorizer_type TEXT,
  authorizer_name TEXT,
  metadata_json   TEXT NOT NULL DEFAULT '{}',
  started_ns      INTEGER NOT NULL,
  ended_ns        INTEGER,            -- NULL while the session is open
  end_reason      TEXT                -- reaped | deregistered | replaced | reregistered | removed | missing
);

CREATE INDEX enrolled_peer_history_ip      ON enrolled_peer_history(peer_ip, started_ns DESC);
CREATE INDEX enrolled_peer_history_subject ON enrolled_peer_history(subject_key, started_ns DESC);
CREATE INDEX enrolled_peer_history_started ON enrolled_peer_history(started_ns DESC);

ALTER TABLE actions ADD COLUMN peer_session TEXT;
ALTER TABLE actions ADD COLUMN peer_subject TEXT;
ALTER TABLE actions ADD COLUMN peer_name    TEXT;

CREATE INDEX actions_peer_session_idx ON actions(peer_session, ts_ns DESC);
