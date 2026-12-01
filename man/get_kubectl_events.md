# get_kubectl_events

`get_kubectl_events(namespace=None, warnings_only=False, lines=200)`

Gets the most recent `lines` kubernetes events (kubectl get events), oldest first, below the
column header, by running
kubectl on a remote Linux host via SSH. kubectl must be configured for the SSH user there.

USE THIS TOOL FIRST when you don't know what is wrong in a cluster.

Events of ALL namespaces are returned unless namespace is given.

warnings_only=True keeps only events of type Warning (FailedScheduling, BackOff, Unhealthy...).

Event messages can hold secrets (the output of a failed probe, an image URL).

Values that look like secrets are replaced by `<redacted>`: see [Redaction](README.md#redaction).
