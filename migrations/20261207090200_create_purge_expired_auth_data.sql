CREATE FUNCTION accounts.purge_expired_auth_data() RETURNS void
LANGUAGE sql
SECURITY INVOKER
SET search_path = accounts
AS $$
    DELETE FROM accounts.security_events WHERE occurred_at < now() - interval '12 months';

    DELETE FROM accounts.accounts_sessions
    WHERE revoked_at IS NOT NULL
       OR last_seen_at < now() - interval '7 days'
       OR created_at < now() - interval '30 days';

    DELETE FROM accounts.accounts_session_tokens WHERE expires_at < now();

    DELETE FROM accounts.auth_challenges WHERE expires_at < now();

    DELETE FROM accounts.email_tokens WHERE expires_at < now();

    DELETE FROM accounts.remembered_devices WHERE expires_at < now() OR revoked_at IS NOT NULL;

    DELETE FROM accounts.known_browsers WHERE expires_at < now();

    DELETE FROM accounts.invites WHERE expires_at < now() AND used_at IS NULL;

    DELETE FROM accounts.auth_throttles
    WHERE window_started_at < now() - interval '1 day'
      AND (blocked_until IS NULL OR blocked_until < now() - interval '1 day');

    DELETE FROM accounts.authorization_codes WHERE expires_at < now();

    DELETE FROM accounts.authorization_requests WHERE expires_at < now();

    DELETE FROM accounts.app_messages WHERE delivered_at < now() - interval '30 days';
$$;

REVOKE ALL ON FUNCTION accounts.purge_expired_auth_data() FROM PUBLIC;
