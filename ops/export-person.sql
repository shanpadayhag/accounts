SELECT jsonb_pretty(jsonb_build_object(
    'exportedAt', now(),
    'person', to_jsonb(person)
        - ARRAY['password_hash', 'totp_secret_encrypted', 'totp_last_used_step'],
    'client_grants', (
        SELECT coalesce(jsonb_agg(to_jsonb(client_grant) ORDER BY client_grant.first_used_at, client_grant.client_id), '[]')
        FROM accounts.client_grants AS client_grant
        WHERE client_grant.user_id = person.id
    ),
    'accounts_sessions', (
        SELECT coalesce(jsonb_agg(
            to_jsonb(person_session) || jsonb_build_object('tokens', (
                SELECT coalesce(
                    jsonb_agg(to_jsonb(session_token) - 'token_hash' ORDER BY session_token.issued_at, session_token.id),
                    '[]'
                )
                FROM accounts.accounts_session_tokens AS session_token
                WHERE session_token.accounts_session_id = person_session.id
            ))
            ORDER BY person_session.created_at, person_session.id
        ), '[]')
        FROM accounts.accounts_sessions AS person_session
        WHERE person_session.user_id = person.id
    ),
    'authorization_codes', (
        SELECT coalesce(jsonb_agg(
            to_jsonb(authorization_code) - ARRAY['code_hash', 'code_challenge', 'nonce']
            ORDER BY authorization_code.created_at, authorization_code.id
        ), '[]')
        FROM accounts.authorization_codes AS authorization_code
        WHERE authorization_code.user_id = person.id
    ),
    'auth_challenges', (
        SELECT coalesce(jsonb_agg(
            to_jsonb(auth_challenge) - ARRAY['token_hash', 'pending_totp_secret']
            ORDER BY auth_challenge.created_at, auth_challenge.id
        ), '[]')
        FROM accounts.auth_challenges AS auth_challenge
        WHERE auth_challenge.user_id = person.id
    ),
    'email_tokens', (
        SELECT coalesce(jsonb_agg(to_jsonb(email_token) - 'token_hash' ORDER BY email_token.created_at, email_token.id), '[]')
        FROM accounts.email_tokens AS email_token
        WHERE email_token.user_id = person.id
    ),
    'remembered_devices', (
        SELECT coalesce(
            jsonb_agg(to_jsonb(remembered_device) - 'token_hash' ORDER BY remembered_device.created_at, remembered_device.id),
            '[]'
        )
        FROM accounts.remembered_devices AS remembered_device
        WHERE remembered_device.user_id = person.id
    ),
    'known_browsers', (
        SELECT coalesce(jsonb_agg(to_jsonb(known_browser) - 'token_hash' ORDER BY known_browser.created_at, known_browser.id), '[]')
        FROM accounts.known_browsers AS known_browser
        WHERE known_browser.user_id = person.id
    ),
    'pending_sign_in_alerts', (
        SELECT coalesce(jsonb_agg(to_jsonb(sign_in_alert) ORDER BY sign_in_alert.signed_in_at, sign_in_alert.id), '[]')
        FROM accounts.pending_sign_in_alerts AS sign_in_alert
        WHERE sign_in_alert.user_id = person.id
    ),
    'recovery_codes', (
        SELECT coalesce(jsonb_agg(
            to_jsonb(recovery_code) - ARRAY['salt', 'code_hash', 'code_phc']
            ORDER BY recovery_code.created_at, recovery_code.id
        ), '[]')
        FROM accounts.recovery_codes AS recovery_code
        WHERE recovery_code.user_id = person.id
    ),
    'invites', (
        SELECT coalesce(jsonb_agg(to_jsonb(used_invite) - 'code_hash' ORDER BY used_invite.used_at, used_invite.id), '[]')
        FROM accounts.invites AS used_invite
        WHERE used_invite.used_by_user_id = person.id
    ),
    'app_messages', (
        SELECT coalesce(jsonb_agg(to_jsonb(app_message) ORDER BY app_message.created_at, app_message.id), '[]')
        FROM accounts.app_messages AS app_message
        WHERE app_message.subject = person.id
    ),
    'auth_throttles', (
        SELECT coalesce(jsonb_agg(to_jsonb(attempt_counter) ORDER BY attempt_counter.key), '[]')
        FROM accounts.auth_throttles AS attempt_counter
        WHERE string_to_array(attempt_counter.key, ':')
            && ARRAY[person.id::text, encode(sha256(convert_to(person.email, 'UTF8')), 'hex')]
    ),
    'security_events', (
        SELECT coalesce(jsonb_agg(to_jsonb(security_event) ORDER BY security_event.occurred_at, security_event.id), '[]')
        FROM accounts.security_events AS security_event
        WHERE security_event.subject_ref = person.security_ref
    )
))
FROM accounts.users AS person
WHERE person.email = lower(:'account_email');
