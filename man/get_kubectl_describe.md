# get_kubectl_describe

`get_kubectl_describe(resource_type, name, namespace='default')`

Describes a SPECIFIC kubernetes resource (kubectl describe) by running kubectl on a remote
Linux host via SSH: status, conditions, containers and its recent events.

kubectl must be configured for the SSH user there.

resource_type is one of: pod, node, namespace, deployment, statefulset, daemonset, replicaset,
job, cronjob, service, endpoints, ingress, networkpolicy, persistentvolumeclaim, persistentvolume,
storageclass, horizontalpodautoscaler, poddisruptionbudget (plural and short names like
'po', 'deploy', 'svc' work too). Secrets and configmaps are NOT available.

namespace is ignored for cluster-scoped resources (node, namespace, persistentvolume, storageclass).

Every literal environment value (Environment: blocks of pods and pod templates) is
replaced by '\<redacted>', the variable names are kept; references to a secret, config map
or field are shown as they are, since they hold no value. In the rest of the output (Command,
Args) values that look like secrets are replaced the same way; that part is pattern-based:
a secret in an unusual form may still be shown, and a harmless value may be hidden.

The "redaction" field of the result says how many values were replaced.
