# input_validation: every tool argument is checked before the server connects

Date: 2026-11-28
Status: accepted

## Decision

Every argument a tool puts into its remote command is checked in the tool, before
`run_ssh_command` opens the connection. A value that fails gets `{"ok": False, "error": ...}`
with the validator's error text, and nothing is sent to the host. A value that passes still
reaches the shell through `shlex.quote` (or as a positional argument of a fixed script),
never as code.

- **Closed lists over patterns.** Where the set of values is small (`scheme`, `record_type`,
  `state`, `resource_type`, `command`), the value must be in a list, and the list's own
  spelling is what goes into the command. `scheme`, `record_type`, `state` and `command` are
  also enums in the tool schema, in any case (2026-11-30,
  [case_insensitive_enums.md](case_insensitive_enums.md)).
- **Patterns are full matches** (`re.fullmatch`) with a length limit, and start with a letter
  or digit (or `/` for paths), so a value can never be read as an option (`-rf`, `--help`).
- **Numbers are `int`, not `bool`**: `isinstance(x, bool)` is excluded everywhere, since
  `True` is an `int` in Python. **Booleans are `bool`**: every bool argument is checked with
  `isinstance(x, bool)`. Through MCP, FastMCP has already converted the value from the type
  hint (`"false"`, `"no"`, `0` to False; `"true"`, `"yes"`, `1` to True; anything else is a
  validation error), so these checks are the second layer, for direct calls (tests, scripts)
  and for a FastMCP that converts differently.
- **One shared validator per kind of value**, so that a fix applies to every tool that takes
  that kind. When a shared validator or its constants change, every tool in its row below
  must be checked (AGENTS.md: `ab_test.py commands` and `fleet`).

### Naming: `is_valid_*`, `normalize_*`, `*_error`

The name says what the validator returns:

| Name | Returns | Example |
|---|---|---|
| `is_valid_<thing>` | `True` / `False`; the tool returns one fixed message | `is_valid_lines`: "Invalid value of lines, should be Integer from 1 to 1000" |
| `normalize_<thing>` | the canonical value to put in the command, or `None` | `normalize_since("2 hours ago")` gives `-2h` |
| `<thing>_error` | the reason the value is wrong, or `None` when it is valid | `systemd_unit_name_error("-H")`: "it starts with '-'" |

Rule of thumb (a soft rule, for new validators):

- a simple range or a short list goes in `is_valid_...`;
- a name with several rules goes in `..._error`, so that the model is told which rule it
  broke (empty, too long, bad first character, which characters) and can fix its call.

A `*_error` function is never named `is_valid_*`: it returns `None` for a valid value and a
non-empty string for an invalid one, so `if is_valid_x(value):` would read the wrong way
round.

The SSH connection arguments (`host`, `user`, `port`, `key_path`, `accept_new_hostkey`) go
to paramiko, not to a shell, and are not checked here. Two exceptions, checked in
`run_ssh_command` for every tool: `timeout` reaches the remote `timeout` wrapper
(`is_valid_timeout`, 1-360), and `password_env` must be an environment variable name that starts
with `SAFE_SSH_PWD` (`PASSWORD_ENV_NAME_PATTERN`; see [password_env.md](password_env.md)).

## Validators

As of 2026-11-28, all in `mcp_ssh.py`.

| Validator | Accepts | Constants |
|---|---|---|
| `is_valid_timeout` | int 1-360 | `TIMEOUT_MIN_S`, `TIMEOUT_MAX_S` |
| `is_valid_lines` | int 1-1000 | `LINES_MAX` |
| `is_valid_pid` | int 1-4194304 | `PID_MAX` |
| `is_valid_tcp_port` | int 1-65535 | |
| `is_valid_hostname` | ASCII DNS name, labels of letters, digits, `-`, `_`, at most 253 | `HOSTNAME_LABEL`, `HOSTNAME_PATTERN`, `HOSTNAME_MAX_LENGTH` |
| `is_valid_ip_address` | IPv4 / IPv6, no zone ID, no netmask | |
| `normalize_dns_record_type` | `A AAAA CNAME MX NS TXT SOA PTR SRV CAA`, any case | `DNS_RECORD_TYPES` |
| `is_valid_http_path` | `/` then letters, digits, `. _ ~ / -`, at most 512, no `..` segment | `HTTP_PATH_PATTERN`, `HTTP_PATH_MAX_LENGTH` |
| `normalize_since` | `now`, `today`, `yesterday`, `N unit [ago]`, `YYYY-MM-DD[ HH:MM[:SS]]`; returns the canonical form | `SINCE_KEYWORDS`, `SINCE_UNITS`, `SINCE_RELATIVE_PATTERN`, `SINCE_ABSOLUTE_FORMATS` |
| `normalize_since_docker` | `normalize_since`, then converted to docker's `--since` (`1h30m`, `YYYY-MM-DDTHH:MM:SS[Z]`) | `DOCKER_SINCE_*`, `SINCE_KEYWORDS` |
| `normalize_since_kubernetes` | a Go duration (`is_go_duration`) or a `Z` timestamp, from `normalize_since_docker` | `DOCKER_SINCE_DURATION_PATTERN` |
| `is_valid_container_name` / `_id` / `_ref` | docker name, or 12-64 hex; `_ref` is either | `CONTAINER_NAME_PATTERN`, `CONTAINER_ID_PATTERN` |
| `is_valid_image_id` / `_name` / `_ref` | `[sha256:]` 12-64 hex, or `registry[:port]/path:tag@sha256:...` (at most 512); `_ref` is either | `IMAGE_ID_PATTERN`, `IMAGE_NAME_PATTERN`, `IMAGE_NAME_MAX_LENGTH` |
| `is_valid_dns_label` | Kubernetes RFC 1123 label (namespace, container), at most 63 | `DNS_LABEL_PATTERN` |
| `is_valid_dns_subdomain` | Kubernetes RFC 1123 subdomain (pod, object name), at most 253 | `DNS_SUBDOMAIN_PATTERN` |
| `normalize_k8s_resource_type` | a closed list of resource types and their aliases | `K8S_DESCRIBE_RESOURCE_TYPES`, `K8S_RESOURCE_TYPE_ALIASES` |
| `systemd_unit_name_error` | letters, digits, `. - _ @ :`, starts alphanumeric, at most 255; `what` names the argument in the message (`daemon` by default, `service`) | `SYSTEMD_UNIT_NAME_PATTERN`, `SYSTEMD_UNIT_NAME_MAX`, `SYSTEMD_UNIT_NAME_RULES` |
| `binary_name_error` | letters, digits, `. _ + -`, starts alphanumeric, at most 255, no `/` (a program name, not a path) | `BINARY_NAME_PATTERN`, `BINARY_NAME_MAX`, `BINARY_NAME_RULES` |
| `process_name_error` | at most 15 of letters, digits, `. _ @ : + / ( ) -`, spaces only inside | `PROCESS_NAME_CHARS`, `PROCESS_NAME_PATTERN`, `PROCESS_NAME_MAX`, `PROCESS_NAME_RULES` |
| `is_valid_coredump_command` | `list`, `info` (`get_coredumps` lower-cases first) | `COREDUMP_COMMANDS`, from `CoredumpCommand` |
| `lowercase_enum_value` | a string lower-cased, anything else unchanged: the normalization of a lower-case enum parameter, run before its check (and by FastMCP, see [case_insensitive_enums.md](case_insensitive_enums.md)) | `HttpScheme`, `CoredumpCommand`, `TcpState` |
| `FORBIDDEN_CHARS` (a pattern, used with `re.search`) | rejects any of `` \|&;<>()$`{} `` | (itself) |
| `sampling_error` | `samples` 1-30, `interval` 1-10, and `samples x interval` + margin within `timeout` | `SAMPLES_MAX`, `INTERVAL_MAX`, `SAMPLING_TIMEOUT_MARGIN_S` |

## Which tools use which validator

Tools not listed take no argument besides the SSH ones, so `is_valid_timeout` is their only
check.

| Area | Tool | Argument | Validator |
|---|---|---|---|
| network | `check_tcp_connect` | `target_host` | `is_valid_ip_address` or `is_valid_hostname` |
| | | `target_port` | `is_valid_tcp_port` |
| network | `check_http` | `target_host` | `is_valid_ip_address` or `is_valid_hostname` |
| | | `scheme` | closed list `HTTP_SCHEMES`, after `lowercase_enum_value` (inline) |
| | | `target_port` | `is_valid_tcp_port` (or None) |
| | | `path` | `is_valid_http_path` |
| network | `get_dns_lookup` | `name` | `is_valid_ip_address` or `is_valid_hostname` |
| | | `record_type` | `normalize_dns_record_type` |
| | | `server` | `is_valid_ip_address` or `is_valid_hostname` (or None) |
| | | `use_dig` | bool (inline) |
| network | `get_tcp_connections` | `state` | closed list `TCP_STATES`, or `all`, any case (inline) |
| | | `tcp_port` | `is_valid_tcp_port` (or None) |
| | | `lines` | `is_valid_lines` |
| network | `get_socket_summary` | `top` | int 1-200, `SOCKET_SUMMARY_TOP_MAX` (inline) |
| network | `get_ip_neigh` | `details` | bool (inline) |
| logs | `get_journal_errors` | `lines` | `is_valid_lines` |
| | | `since` | `normalize_since` |
| | | `current_boot_only` | bool (inline) |
| logs | `get_service_logs_from_journalctl` | `service` | `systemd_unit_name_error` (`what="service"`) |
| | | `lines` | `is_valid_lines` |
| | | `since` | `normalize_since` |
| logs | `get_dmesg` | `since` | `normalize_since` |
| logins | `get_last_logins`, `get_failed_logins` | `lines` | `is_valid_lines` (in `_run_login_history`) |
| | | `since` | `normalize_since` (in `_run_login_history`) |
| crashes | `get_coredumps` | `command` | `is_valid_coredump_command`, after `lowercase_enum_value` |
| | | `pid` | `is_valid_pid` (or None) |
| | | `lines` | `is_valid_lines` |
| | | `since` | `normalize_since` |
| systemd | `get_systemd_status`, `get_systemd_unit_definition` | `daemon` | `systemd_unit_name_error` |
| processes | `get_process_info` | `pid` | `is_valid_pid` (or None) |
| | | `name` | `process_name_error` (or None) |
| processes | `get_open_files` | `pid` | `is_valid_pid` (or None) |
| | | `name` | `process_name_error` (or None) |
| | | `path` | string, absolute after `posixpath.normpath`, no `FORBIDDEN_CHARS` (inline; or None) |
| | | `deleted_only` | bool (inline) |
| | | `lines` | `is_valid_lines` |
| CPU, disk | `get_iostat`, `get_mpstat` | `samples`, `interval` | `sampling_error` |
| CPU | `get_cpu_info` | `include_flags` | bool (inline) |
| docker | `get_docker_logs` | `container` | `is_valid_container_ref` |
| | | `lines` | `is_valid_lines` |
| | | `since` | `normalize_since_docker` |
| docker | `get_docker_inspect` | `container` | `is_valid_container_ref` |
| crictl | `get_crictl_inspect` | `container_id` | `is_valid_container_id` |
| crictl | `get_crictl_inspect_image` | `image` | `is_valid_image_ref` |
| crictl | `get_crictl_logs` | `container_id` | `is_valid_container_id` |
| | | `lines` | `is_valid_lines` |
| | | `since` | `normalize_since_kubernetes` |
| kubectl | `get_kubectl_describe` | `resource_type` | `normalize_k8s_resource_type` |
| | | `name` | `is_valid_dns_subdomain` |
| | | `namespace` | `is_valid_dns_label` |
| kubectl | `get_kubectl_logs` | `pod` | `is_valid_dns_subdomain` |
| | | `namespace`, `container` | `is_valid_dns_label` (`container` or None) |
| | | `lines` | `is_valid_lines` |
| | | `since` | `normalize_since_kubernetes` |
| | | `previous` | bool (inline) |
| kubectl | `get_kubectl_events` | `namespace` | `is_valid_dns_label` (or None) |
| | | `lines` | `is_valid_lines` |
| | | `warnings_only` | bool (inline) |
| files | `get_disk_usage`, `get_list_of_files` | `abs_path` | string, absolute after `normpath`, no `FORBIDDEN_CHARS` (inline) |
| files | `get_list_of_files_with_filter` | `abs_path` | as above (inline) |
| | | `filter` | string, no `FORBIDDEN_CHARS` (inline); passed to grep with `-e` |
| files | `get_lockfiles` | `abs_paths` | a list of 1-10 paths, each as `abs_path` above (inline) |
| | | `max_depth` | int 1-10 (inline) |
| | | `include_contents` | bool (inline) |
| packages | `get_is_installed` | `binary` | `binary_name_error` |

## Why

- **The caller is a model.** Its arguments are guesses at best and, after a prompt injection,
  attacks. The server's promise ([SECURITY.md](../SECURITY.md)) is that the remote host stays
  as it was; that holds only if no argument can change what the command does.
- **Two layers.** Quoting alone stops shell injection but not option injection
  (`-o /tmp/x`), path tricks or values the remote tool parses in its own way (journalctl's
  `--since`, docker's `--since`, kubectl names). Validation rejects those; quoting stops what
  validation misses.
- **Shared validators.** When each tool has its own check, the same kind of value is
  accepted differently by different tools. One validator per kind means one place to fix
  and one row above to retest.
- **Normalizers return the value to use.** `normalize_since*`, `normalize_dns_record_type`,
  `normalize_k8s_resource_type` and the closed lists return the canonical spelling, and the
  command is built from that, not from the caller's string.

## Keeping this record current

The table was built from the code: each `@mcp.tool()` function, the `is_valid_*`,
`normalize_*` and `*_error` functions it calls directly or through helpers, and its own `if`
checks. When a tool gains an argument or a validator changes, update the row here, as for
[redact_secrets.md](redact_secrets.md). Checks marked "(inline)" belong to one tool, so a
grep for a validator's name does not find them: this table does.
