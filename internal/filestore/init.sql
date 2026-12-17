CREATE TABLE users (
    login TEXT PRIMARY KEY,
    record BLOB NOT NULL
);

CREATE TABLE sessions (
    id INTEGER PRIMARY KEY,
    login TEXT REFERENCES users(login),
    access BLOB UNIQUE,
    expires INTEGER,
    deadline INTEGER,
    revoked INTEGER DEFAULT 0
);

CREATE TABLE refresh_tokens (
    hash BLOB PRIMARY KEY,
    sid INTEGER REFERENCES sessions(id),
    generation INTEGER,
    until_ns INTEGER,
    pair BLOB,
    UNIQUE (sid, generation)
);

CREATE TABLE operations (
    login TEXT REFERENCES users(login),
    id TEXT,
    name TEXT,
    digest TEXT,
    status TEXT,
    size INTEGER DEFAULT 0,
    kind TEXT NOT NULL DEFAULT 'upload' CHECK (kind IN ('upload', 'download')),
    source TEXT NOT NULL DEFAULT '',
    claim TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (login, id)
);

CREATE TABLE protection (
    checksum BLOB
);

CREATE UNIQUE INDEX current_refresh ON refresh_tokens(sid)
    WHERE until_ns IS NULL;
CREATE INDEX pending_names ON operations(login, name)
    WHERE status = 'pending';
CREATE INDEX pending_expiry ON operations(updated_at)
    WHERE status = 'pending' AND claim = '';

PRAGMA user_version = 4;
