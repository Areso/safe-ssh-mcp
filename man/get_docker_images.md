# get_docker_images

`get_docker_images()`

Collects docker images --digests output (repository, tag, digest, image ID, age, size) from a remote Linux host via SSH
When the login user cannot reach the docker daemon (not root, not in the docker group),
the command is run through passwordless sudo or doas (sudo -n / doas -n).
