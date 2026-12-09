BEGIN;

WITH ended_account AS (
    SELECT id FROM accounts.users WHERE email = lower(:'account_email')
), ended_sessions AS (
    UPDATE accounts.accounts_sessions
    SET revoked_at = now(), revoked_reason = 'ended_by_operator'
    WHERE revoked_at IS NULL
      AND user_id = (SELECT id FROM ended_account)
)
INSERT INTO accounts.app_messages (id, client_id, kind, subject)
SELECT gen_random_uuid(), client_grants.client_id, 'logout', client_grants.user_id
FROM accounts.client_grants
JOIN accounts.clients ON clients.id = client_grants.client_id
WHERE client_grants.user_id = (SELECT id FROM ended_account)
  AND clients.retired_at IS NULL;

COMMIT;
