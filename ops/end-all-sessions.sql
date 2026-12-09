BEGIN;

UPDATE accounts.accounts_sessions
SET revoked_at = now(), revoked_reason = 'ended_by_operator'
WHERE revoked_at IS NULL;

INSERT INTO accounts.app_messages (id, client_id, kind, subject)
SELECT gen_random_uuid(), client_grants.client_id, 'logout', client_grants.user_id
FROM accounts.client_grants
JOIN accounts.clients ON clients.id = client_grants.client_id
WHERE clients.retired_at IS NULL;

COMMIT;
