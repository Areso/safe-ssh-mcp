# get_is_installed

`get_is_installed(binary='ls')`

Checks whether a binary/command is installed and callable on a remote Linux host via SSH
(command -v, in the PATH of the SSH session). binary is a program name, not a path:
ASCII letters, digits and . _ + - , starting with a letter or digit (e.g. nginx, g++).
