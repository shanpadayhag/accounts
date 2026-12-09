CREATE EXTENSION IF NOT EXISTS pg_cron;

SELECT cron.unschedule(jobid)
FROM cron.job
WHERE jobname = 'accounts-purge-expired-auth-data';

SELECT cron.schedule(
    'accounts-purge-expired-auth-data',
    '23 3 * * *',
    'SELECT accounts.purge_expired_auth_data()'
);

SELECT jobid, jobname, schedule, command, active
FROM cron.job
WHERE jobname = 'accounts-purge-expired-auth-data';
