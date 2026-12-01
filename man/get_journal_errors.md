# get_journal_errors

`get_journal_errors(lines=200, current_boot_only=False, since=None)`

Gets recent journald entries of priority warning and above (warning, err, crit, alert, emerg)
from ALL units and the kernel. USE THIS TOOL FIRST when you don't know which service is at fault.

With current_boot_only=True only entries since the last boot are returned.

Optional since limits them to a time window: '30 min ago', '2 hours ago', 'today',
'yesterday' or 'YYYY-MM-DD HH:MM:SS' (the last `lines` entries within it are returned).

Log lines can hold secrets.

Values that look like secrets are replaced by `<redacted>`: see [Redaction](README.md#redaction).
