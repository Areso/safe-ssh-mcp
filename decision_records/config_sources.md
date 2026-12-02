# Config sources: /etc, the git clone, ~/.config, the built-in defaults

Since 0.4.0 the server takes its settings from the first of these:

1. `/etc/safe-ssh-mcp/config.ini`, checked like `tools.d`
2. `mcp_config.ini` next to `mcp_ssh.py` (the tracked file of a git clone)
3. `~/.config/safe-ssh-mcp/config.ini`, created at start when none of the files above exists
4. the built-in defaults, `CONFIG_DEFAULTS` in `mcp_ssh.py`, when that file cannot be created

Only one file is read (`find_config_file`), and a setting it does not set takes its value
from `CONFIG_DEFAULTS` too. `--transport`, `--host` and `--port` override both.
`safe-ssh-mcp --help` lists the three files and says which one is read.

## 1. Why: an install from PyPI could not be configured

Before, the server read only `mcp_config.ini` next to `mcp_ssh.py`. The wheel ships none,
so a pip or uvx install always ran on the built-in defaults. `transport`, `host` and `port`
have command-line options; `ssh_key_passphrase_method` and `allow_password_env` do not, so
such an install could not use `KEYCHAIN` and could not turn password login off, while the
README told users to set both in a file they did not have.

## 2. One file, in this order

The first file that exists is the only one read; no setting comes from two files. When an
admin has written the file in `/etc`, the files the user can write are not read at all, so
an agent that runs as the user cannot change a setting by writing one of them. No setting
needs a rule of its own, and a new setting cannot land in the wrong place.

The clone's `mcp_config.ini` comes before `~/.config`: running from a clone uses the
clone's settings, and a file someone put next to `mcp_ssh.py` in site-packages by hand
(the only way to configure a pip install before) keeps working.

A file that exists is used, or the server stops: one that cannot be read, does not parse
or holds a value the server does not accept stops it, whichever of the three it is, with a
message naming the file and the reason. Falling back to the next source would drop what
the file set (`allow_password_env=false`, `KEYCHAIN`) without anyone noticing; the cost is
that a broken file in `~/.config` keeps the server down until someone fixes it. Only a file
that does not exist, or one that cannot be created (section 4), leads to the next source.

Rejected: reading every file, a later one overriding the earlier (`configparser.read([...])`),
with each setting marked as the user's (`transport`, `ssh_key_passphrase_method`) or
root-only (`allow_password_env`). It would let a user choose their own passphrase method on
a machine with an `/etc` file, at the cost of a tier for every setting. On such a machine
the admin sets that too.

Consequences: in a git clone `~/.config` is not read, and editing the tracked
`mcp_config.ini` still conflicts on pull (open).

## 3. The file in /etc is checked like tools.d

It must be owned by root and writable by no one else, and so must every directory above it,
and it cannot be a symbolic link (`untrusted_path_error`, `read_trusted_file`, as for
`tools.d`; see [custom_tools.md](custom_tools.md)). A file that fails a check stops the
server like a broken one.

Why stop instead of skip: skipping an untrusted `tools.d` is safe, as it only means fewer
tools; skipping this file would fall through to the next one, where `allow_password_env` is
whatever the user's file, or the default `true`, says. A broken symlink at the path counts
as the file for the same reason. Where files have no owners (Windows), `/etc` is not looked
at.

## 4. The created file is in ~/.config, with the defaults commented out

Why `~/.config`: it is the one place every install method leaves alone. Tested on
2026-12-02 with a file put next to `mcp_ssh.py` by hand:

| Install or update | The file next to `mcp_ssh.py` |
|---|---|
| `uv pip install --upgrade`, `pip install --force-reinstall` | kept: only the files the wheel installed are removed (an uninstall leaves it too) |
| `uv tool install safe-ssh-mcp==<newer>` | kept |
| `uv tool install --force` | lost: the environment is rebuilt |
| `uv tool install --python 3.12` | lost: a new environment |
| `uvx safe-ssh-mcp` | lost with every release: each version runs from its own cache directory, which `uv cache clean` deletes |

Rejected: creating the file next to `mcp_ssh.py`. It survives pip, but uvx is how the
README and the MCP directories run the server.

Why commented out: a file of values would freeze the defaults of the version that wrote
it, and a default changed by a later release would never reach users who did not edit the
file. As in `sshd_config`, each setting is a comment with its default (`#port=4747`) under a
line on what it does, and the header lists the three files (`config_template`).

The file is created when the server starts, never on `--help` or `--man`, with
`open(path, "x")`, so that two servers starting at once do not clash. If it cannot be
created (no home directory, a read-only one, a `~/.config` that is not a directory), the
server logs a warning and runs on the built-in defaults (source 4). The path is `~/.config`
as written; `$XDG_CONFIG_HOME` is not read.

## 5. One list of defaults, and every value checked

`CONFIG_DEFAULTS` is the only place the defaults are written: `load_config` starts from it,
`main()` falls back to it, `config_template` writes it, and the module-level
`ssh_key_passphrase_method` and `allow_password_env` take their values from it until
`main()` sets them. `tests/test_config.py` checks that the tracked `mcp_config.ini` sets the
same values, that the created file comments out each of them, and that `main()` without a
file leaves the module-level values as they were.

Why: the defaults had drifted apart. The built-in port was 8000 in `load_config`, while
`mcp_config.ini` and a fallback in `main()` that never ran said 4747, so with `--transport
sse` or `streamable-http` a pip install listened on 8000 and a git clone on 4747. It is 4747
everywhere now: the file and `check_health_sse.py` already used it, and 8000 is the port of
many development servers.

Every setting is checked, and a value the server does not accept stops it, naming the file:

- `transport`: `stdio`, `sse` or `streamable-http`. Before, anything else (`http`, which a
  comment listed as valid, or a typo such as `streamable_http`) silently ran stdio.
- `port`: 1 to 65535. Before, a value that is not a number crashed the start.
- `ssh_key_passphrase_method`: `ENV_VAR` or `KEYCHAIN`; `allow_password_env`: `true` or
  `false` (both were already checked; see [password_env.md](password_env.md)).

Spaces around a value and its case do not matter.

## Not built

- `--config PATH`: a file named in the client's arguments. The three files cover pip, uvx,
  `uv tool` and clones; add it when someone needs two configs side by side.
- Rejecting unknown settings: they are ignored, so a misspelled name
  (`allow_pasword_env=false`) leaves the default in place without a word.
