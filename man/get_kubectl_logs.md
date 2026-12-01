# get_kubectl_logs

`get_kubectl_logs(pod, namespace='default', container=None, previous=False, lines=200, since=None)`

Gets the last `lines` log lines of a SPECIFIC kubernetes pod (kubectl logs) by running
kubectl on a remote Linux host via SSH. kubectl must be configured for the SSH user there.

container selects a container in a multi-container pod.

previous=True returns logs of the previous, crashed instance - use it for CrashLoopBackOff.

Optional since limits them to a time window: '30 min ago', '2 hours ago', '30m', '1h30m'
or an absolute UTC time 'YYYY-MM-DDTHH:MM:SSZ'.

Log lines can hold secrets.

Values that look like secrets are replaced by `<redacted>`: see [Redaction](README.md#redaction).
