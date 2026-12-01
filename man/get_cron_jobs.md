# get_cron_jobs

`get_cron_jobs()`

Lists ALL cron jobs of a remote Linux host via SSH: /etc/crontab, /etc/anacrontab,
/etc/cron.d/\*, the crontab of every user (/var/spool/cron/crontabs, /var/spool/cron or
/etc/crontabs, depending on the distribution) and the scripts in the run-parts
directories (/etc/cron.daily, ..., /etc/periodic/\* on Alpine; names only).

USE THIS TOOL to find what runs on a schedule, e.g. a job that fills the disk, loads the
CPU at night or should run but does not. For the login user's crontab alone use
get_crontab_tasks; systemd timers are get_systemd_list_timers.

The first line says whether a cron daemon is running: if it is NOT RUNNING, none of the
jobs listed is executed. Each file starts with a '# \<path>' or '# user crontab: \<user>'
line; comments and blank lines are left out, at most 200 lines per file.

User crontabs are readable by root only, so the listing runs through sudo -n / doas -n
when the login user is not root; if that is not allowed, it runs as the login user after
a '# not run as root' line and shows only what that user can read.

Values that look like secrets are replaced by `<redacted>`: see [Redaction](README.md#redaction).
