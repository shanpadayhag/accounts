CREATE SCHEMA IF NOT EXISTS accounts;

CREATE TYPE accounts.email_token_purpose AS ENUM ('verify_email', 'password_reset', 'change_email');
CREATE TYPE accounts.auth_challenge_purpose AS ENUM ('mfa_verify', 'mfa_setup', 'mfa_replace');
CREATE TYPE accounts.session_token_kind AS ENUM ('access', 'refresh');
CREATE TYPE accounts.app_message_kind AS ENUM ('logout', 'erase');
CREATE TYPE accounts.security_event_type AS ENUM (
    'sign_up',
    'email_verified',
    'sign_in_succeeded',
    'sign_in_failed',
    'mfa_set_up',
    'recovery_code_used',
    'recovery_codes_regenerated',
    'password_changed',
    'password_reset_requested',
    'password_reset_completed',
    'email_changed',
    'session_revoked',
    'signed_out_everywhere',
    'refresh_token_reuse_detected',
    'invite_used',
    'account_deleted',
    'sign_in_alert_sent',
    'sign_in_alert_failed',
    'email_cap_reached',
    'client_registered',
    'client_changed',
    'client_retired',
    'code_issued',
    'code_reuse_detected',
    'id_token_issued',
    'app_told_to_sign_out',
    'app_told_to_erase',
    'app_message_failed'
);

CREATE TABLE accounts.clients (
    id text PRIMARY KEY CHECK (id ~ '^[a-z][a-z0-9-]{1,39}$'),
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 60),
    brand_light text NOT NULL CHECK (brand_light ~ '^#[0-9a-f]{6}$'),
    brand_ink_light text NOT NULL CHECK (brand_ink_light ~ '^#[0-9a-f]{6}$'),
    brand_text_light text NOT NULL CHECK (brand_text_light ~ '^#[0-9a-f]{6}$'),
    brand_dark text NOT NULL CHECK (brand_dark ~ '^#[0-9a-f]{6}$'),
    brand_ink_dark text NOT NULL CHECK (brand_ink_dark ~ '^#[0-9a-f]{6}$'),
    brand_text_dark text NOT NULL CHECK (brand_text_dark ~ '^#[0-9a-f]{6}$'),
    logo text NOT NULL CHECK (logo ~ '^[a-z0-9-]+\.svg$'),
    secret_hash bytea NOT NULL CHECK (octet_length(secret_hash) = 32),
    previous_secret_hash bytea CHECK (octet_length(previous_secret_hash) = 32),
    previous_secret_expires_at timestamptz,
    redirect_uris text[] NOT NULL,
    redirect_uri_patterns text[] NOT NULL DEFAULT '{}',
    post_sign_out_uris text[] NOT NULL DEFAULT '{}',
    backchannel_uri text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    retired_at timestamptz,
    CHECK ((previous_secret_hash IS NULL) = (previous_secret_expires_at IS NULL))
);

CREATE TABLE accounts.users (
    id uuid PRIMARY KEY,
    security_ref uuid NOT NULL UNIQUE,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    email text NOT NULL UNIQUE CHECK (char_length(email) BETWEEN 3 AND 254 AND email = lower(email)),
    email_verified_at timestamptz,
    password_hash text NOT NULL,
    totp_secret_encrypted bytea,
    totp_last_used_step bigint,
    mfa_enabled_at timestamptz,
    terms_version text NOT NULL,
    terms_presented_at timestamptz NOT NULL,
    signed_up_via_client_id text REFERENCES accounts.clients (id),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE accounts.invites (
    id uuid PRIMARY KEY,
    code_hash bytea NOT NULL UNIQUE CHECK (octet_length(code_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    used_by_user_id uuid REFERENCES accounts.users (id) ON DELETE SET NULL
);

CREATE TABLE accounts.email_tokens (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES accounts.users (id) ON DELETE CASCADE,
    purpose accounts.email_token_purpose NOT NULL,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    new_email text CHECK (new_email = lower(new_email)),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    CHECK ((purpose = 'change_email') = (new_email IS NOT NULL))
);
CREATE INDEX email_tokens_user_id_purpose_index ON accounts.email_tokens (user_id, purpose);

CREATE TABLE accounts.authorization_requests (
    id uuid PRIMARY KEY,
    client_id text NOT NULL REFERENCES accounts.clients (id),
    redirect_uri text NOT NULL,
    state text NOT NULL CHECK (char_length(state) BETWEEN 1 AND 512),
    nonce text NOT NULL CHECK (char_length(nonce) BETWEEN 1 AND 512),
    code_challenge text NOT NULL CHECK (code_challenge ~ '^[A-Za-z0-9_-]{43}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
CREATE INDEX authorization_requests_expires_at_index ON accounts.authorization_requests (expires_at);

CREATE TABLE accounts.auth_challenges (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES accounts.users (id) ON DELETE CASCADE,
    purpose accounts.auth_challenge_purpose NOT NULL,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    pending_totp_secret bytea,
    attempts smallint NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    authorization_request_id uuid REFERENCES accounts.authorization_requests (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
CREATE INDEX auth_challenges_user_id_index ON accounts.auth_challenges (user_id);

CREATE TABLE accounts.accounts_sessions (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES accounts.users (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    revoked_reason text,
    ip inet,
    user_agent text
);
CREATE INDEX accounts_sessions_user_id_index ON accounts.accounts_sessions (user_id);

CREATE TABLE accounts.accounts_session_tokens (
    id uuid PRIMARY KEY,
    accounts_session_id uuid NOT NULL REFERENCES accounts.accounts_sessions (id) ON DELETE CASCADE,
    kind accounts.session_token_kind NOT NULL,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    issued_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    replaced_at timestamptz,
    grace_used_at timestamptz
);
CREATE INDEX accounts_session_tokens_session_id_index ON accounts.accounts_session_tokens (accounts_session_id);

CREATE TABLE accounts.remembered_devices (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES accounts.users (id) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    last_used_at timestamptz,
    revoked_at timestamptz,
    user_agent text
);
CREATE INDEX remembered_devices_user_id_index ON accounts.remembered_devices (user_id);

CREATE TABLE accounts.recovery_codes (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES accounts.users (id) ON DELETE CASCADE,
    salt bytea,
    code_hash bytea,
    code_phc text,
    used_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT recovery_codes_hash_present
        CHECK (code_phc IS NOT NULL OR (salt IS NOT NULL AND code_hash IS NOT NULL))
);
CREATE INDEX recovery_codes_user_id_index ON accounts.recovery_codes (user_id);

CREATE TABLE accounts.auth_throttles (
    key text PRIMARY KEY,
    failures integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
    window_started_at timestamptz NOT NULL DEFAULT now(),
    blocked_until timestamptz
);

CREATE TABLE accounts.security_events (
    id uuid PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    event_type accounts.security_event_type NOT NULL,
    subject_ref uuid,
    ip inet,
    user_agent text,
    details jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX security_events_occurred_at_index ON accounts.security_events (occurred_at);
CREATE INDEX security_events_subject_ref_index ON accounts.security_events (subject_ref);

CREATE TABLE accounts.known_browsers (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES accounts.users (id) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
CREATE INDEX known_browsers_user_id_index ON accounts.known_browsers (user_id);

CREATE TABLE accounts.pending_sign_in_alerts (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES accounts.users (id) ON DELETE CASCADE,
    signed_in_at timestamptz NOT NULL,
    user_agent text,
    sign_in_method text NOT NULL CHECK (sign_in_method IN ('authenticator', 'recovery_code')),
    next_attempt_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX pending_sign_in_alerts_due_index ON accounts.pending_sign_in_alerts (next_attempt_at);
CREATE INDEX pending_sign_in_alerts_user_id_index ON accounts.pending_sign_in_alerts (user_id);

CREATE TABLE accounts.authorization_codes (
    id uuid PRIMARY KEY,
    code_hash bytea NOT NULL UNIQUE CHECK (octet_length(code_hash) = 32),
    client_id text NOT NULL REFERENCES accounts.clients (id),
    user_id uuid NOT NULL REFERENCES accounts.users (id) ON DELETE CASCADE,
    accounts_session_id uuid NOT NULL REFERENCES accounts.accounts_sessions (id) ON DELETE CASCADE,
    redirect_uri text NOT NULL,
    code_challenge text NOT NULL,
    nonce text NOT NULL,
    auth_time timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at timestamptz
);
CREATE INDEX authorization_codes_user_id_index ON accounts.authorization_codes (user_id);
CREATE INDEX authorization_codes_session_id_index ON accounts.authorization_codes (accounts_session_id);

CREATE TABLE accounts.client_grants (
    user_id uuid NOT NULL REFERENCES accounts.users (id) ON DELETE CASCADE,
    client_id text NOT NULL REFERENCES accounts.clients (id),
    first_used_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, client_id)
);

CREATE TABLE accounts.app_messages (
    id uuid PRIMARY KEY,
    client_id text NOT NULL REFERENCES accounts.clients (id),
    kind accounts.app_message_kind NOT NULL,
    subject uuid NOT NULL,
    sid uuid,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_response_status smallint,
    created_at timestamptz NOT NULL DEFAULT now(),
    delivered_at timestamptz,
    failed_at timestamptz,
    CHECK (kind = 'logout' OR sid IS NULL),
    CHECK (delivered_at IS NULL OR failed_at IS NULL)
);
CREATE INDEX app_messages_due_index ON accounts.app_messages (next_attempt_at)
    WHERE delivered_at IS NULL AND failed_at IS NULL;
CREATE INDEX app_messages_subject_index ON accounts.app_messages (subject);
