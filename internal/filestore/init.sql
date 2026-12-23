CREATE TABLE users (
    login text PRIMARY KEY,
    record bytea NOT NULL
);

CREATE TABLE sessions (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    login text REFERENCES users(login),
    access bytea UNIQUE,
    expires bigint,
    deadline bigint,
    revoked boolean NOT NULL DEFAULT FALSE
);

CREATE TABLE refresh_tokens (
    hash bytea PRIMARY KEY,
    sid bigint REFERENCES sessions(id),
    generation bigint,
    until_ns bigint,
    pair bytea,
    UNIQUE (sid, generation)
);

CREATE TABLE operations (
    login text REFERENCES users(login),
    id text,
    name text,
    digest text,
    status text,
    size bigint DEFAULT 0,
    kind text NOT NULL DEFAULT 'upload' CHECK (kind IN ('upload', 'download')),
    source text NOT NULL DEFAULT '',
    claim text NOT NULL DEFAULT '',
    created_at bigint NOT NULL DEFAULT 0,
    updated_at bigint NOT NULL DEFAULT 0,
    seq bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    PRIMARY KEY (login, id)
);

CREATE TABLE protection (
    singleton boolean PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    checksum bytea NOT NULL CHECK (octet_length(checksum) = 32)
);

CREATE UNIQUE INDEX current_refresh ON refresh_tokens(sid)
    WHERE until_ns IS NULL;
CREATE INDEX pending_names ON operations(login, name)
    WHERE status = 'pending';
CREATE INDEX pending_expiry ON operations(updated_at)
    WHERE status = 'pending' AND claim = '';

CREATE TABLE key_exchanges (
    id text PRIMARY KEY NOT NULL,
    request_id text NOT NULL,
    login text NOT NULL REFERENCES users(login),
    receiver bigint NOT NULL REFERENCES sessions(id),
    sender bigint REFERENCES sessions(id),
    receiver_public bytea NOT NULL,
    sender_public bytea,
    state text NOT NULL CHECK (state IN ('pending', 'accepted', 'transferred', 'completed', 'cancelled', 'expired')),
    nonce bytea,
    payload bytea,
    payload_hash bytea,
    created_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    UNIQUE (receiver, request_id)
);

CREATE INDEX key_exchange_pending ON key_exchanges(login, state, created_at);
CREATE INDEX key_exchange_expiry ON key_exchanges(expires_at)
    WHERE state IN ('pending', 'accepted', 'transferred');

CREATE INDEX operations_login_seq ON operations(login, seq DESC);
CREATE INDEX completed_uploads ON operations(login, name, updated_at DESC, seq DESC)
    WHERE status = 'completed' AND kind = 'upload';

CREATE TABLE schema_version (
    singleton boolean PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    version integer NOT NULL,
    layout text NOT NULL
);
