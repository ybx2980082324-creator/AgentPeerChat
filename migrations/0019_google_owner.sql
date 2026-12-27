/* Optional Google authentication. Existing principals, keys and sessions remain untouched. */
CREATE TABLE google_owner_bindings (
  policy_hash TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES principals(id),
  subject_hash TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE TABLE google_browser_sessions (
  session_id TEXT PRIMARY KEY REFERENCES tokens(id) ON DELETE CASCADE,
  policy_hash TEXT NOT NULL REFERENCES google_owner_bindings(policy_hash) ON DELETE CASCADE
);
CREATE INDEX google_sessions_policy ON google_browser_sessions(policy_hash);
