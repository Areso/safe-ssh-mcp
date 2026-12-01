# get_crictl_inspect_image

`get_crictl_inspect_image(image)`

Inspects a SPECIFIC image (crictl inspecti, JSON) in the CRI runtime of a kubernetes node
from a remote Linux host via SSH: repo tags and digests, size, user, entrypoint/cmd, layers.

image is an image name ('registry.k8s.io/pause:3.9') or an image ID from get_crictl_images.

Usually requires root.

Values of environment variables are replaced by '\<redacted>'; their names are kept.
