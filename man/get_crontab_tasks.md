# get_crontab_tasks

`get_crontab_tasks()`

Collects the crontab of the LOGIN USER (crontab -l) from a remote Linux host via SSH.

For the cron jobs of all users and of the system (/etc/crontab, /etc/cron.d) use
get_cron_jobs.

The first line says whether a cron daemon is running ('# cron daemon: running: cron
(pid 612)'): if it is NOT RUNNING, no cron job on the host is executed.

A user without a crontab gets '# no crontab for the login user (\<user>)', not an error.

Values that look like secrets are replaced by `<redacted>`: see [Redaction](README.md#redaction).
