-- The one-time move of DaiBX's sign-in data into Accounts (design.md, "The one-time move", step 2).
-- Run once per environment as the Supabase owner role, after Accounts' migrations:
--   psql "<owner address>" -v ON_ERROR_STOP=1 -f ops/move-daibx-accounts.sql
-- To rehearse without keeping anything, run it with ROLLBACK in place of the final COMMIT.
--
-- Copies users, recovery codes, known browsers and the sign-in security events with the same ids,
-- so DaiBX's user ids become the Accounts `sub` and sealed TOTP secrets still open with the shared
-- TOTP_KEYS. Remembered devices, sessions, invites and short-lived tokens are not moved.
-- Rows already in Accounts are left alone, so a second run copies nothing.
-- The `daibx` client is registered with the operator tool, which prints its secret.

BEGIN;

INSERT INTO accounts.users (
    id, security_ref, name, email, email_verified_at, password_hash,
    totp_secret_encrypted, totp_last_used_step, mfa_enabled_at,
    terms_version, terms_presented_at, signed_up_via_client_id, created_at, updated_at
)
SELECT
    id, security_ref, name, lower(email::text), email_verified_at, password_hash,
    totp_secret_encrypted, totp_last_used_step, mfa_enabled_at,
    terms_version, terms_presented_at, 'daibx', created_at, updated_at
FROM public.users
WHERE password_hash IS NOT NULL
ON CONFLICT (id) DO NOTHING;

INSERT INTO accounts.recovery_codes (id, user_id, salt, code_hash, code_phc, used_at, created_at)
SELECT id, user_id, salt, code_hash, code_phc, used_at, created_at
FROM public.recovery_codes
ON CONFLICT (id) DO NOTHING;

INSERT INTO accounts.known_browsers (id, user_id, token_hash, created_at, last_seen_at, expires_at)
SELECT id, user_id, token_hash, created_at, last_seen_at, expires_at
FROM public.known_browsers
ON CONFLICT (id) DO NOTHING;

-- Sign-in events are the ones whose type Accounts also has; DaiBX keeps its push-device events.
INSERT INTO accounts.security_events (id, occurred_at, event_type, subject_ref, ip, user_agent, details)
SELECT id, occurred_at, event_type::text::accounts.security_event_type, subject_ref, ip, user_agent, details
FROM public.security_events
WHERE event_type::text IN (SELECT unnest(enum_range(NULL::accounts.security_event_type))::text)
ON CONFLICT (id) DO NOTHING;

-- Refuse to commit unless every source row is now in Accounts.
DO $$
DECLARE
    users_missing bigint;
    recovery_codes_missing bigint;
    known_browsers_missing bigint;
    security_events_missing bigint;
BEGIN
    SELECT count(*) INTO users_missing
    FROM public.users source_row
    WHERE NOT EXISTS (SELECT 1 FROM accounts.users moved_row WHERE moved_row.id = source_row.id);

    SELECT count(*) INTO recovery_codes_missing
    FROM public.recovery_codes source_row
    WHERE NOT EXISTS (SELECT 1 FROM accounts.recovery_codes moved_row WHERE moved_row.id = source_row.id);

    SELECT count(*) INTO known_browsers_missing
    FROM public.known_browsers source_row
    WHERE NOT EXISTS (SELECT 1 FROM accounts.known_browsers moved_row WHERE moved_row.id = source_row.id);

    SELECT count(*) INTO security_events_missing
    FROM public.security_events source_row
    WHERE source_row.event_type::text IN (SELECT unnest(enum_range(NULL::accounts.security_event_type))::text)
      AND NOT EXISTS (SELECT 1 FROM accounts.security_events moved_row WHERE moved_row.id = source_row.id);

    IF users_missing + recovery_codes_missing + known_browsers_missing + security_events_missing > 0 THEN
        RAISE EXCEPTION 'move incomplete: % users, % recovery codes, % known browsers, % security events missing',
            users_missing, recovery_codes_missing, known_browsers_missing, security_events_missing;
    END IF;

    RAISE NOTICE 'moved: % users, % recovery codes, % known browsers, % security events',
        (SELECT count(*) FROM accounts.users),
        (SELECT count(*) FROM accounts.recovery_codes),
        (SELECT count(*) FROM accounts.known_browsers),
        (SELECT count(*) FROM accounts.security_events);
END
$$;

COMMIT;
