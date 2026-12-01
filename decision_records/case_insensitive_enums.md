# case_insensitive_enums: a closed list is an enum in the tool schema, in any case

Date: 2026-11-30
Status: accepted

## Decision

A tool parameter that takes one value from a closed list is typed

```python
Annotated[Literal["http", "https"], BeforeValidator(f)]
```

- **`Literal`**: FastMCP puts the values in the tool's JSON schema as an `enum`, so a client
  sees them when it lists the tools. Before, the schema said only `"type": "string"` and the
  values were in the description text.
- **`BeforeValidator(f)`**: FastMCP (pydantic) runs `f` on the raw argument before the enum
  check. `f` is the tool's own normalization, so `"HTTPS"` works through MCP exactly as it
  does in a direct call.
- **The tool still normalizes and checks the value itself**, for direct calls (tests,
  `ab_test.py`, scripts), where type hints are not enforced. Both paths accept the same
  values and build the same command, from the list's own spelling
  ([input_validation.md](input_validation.md): closed lists).

As of 2026-11-30:

| Tool | Parameter | Values (as the schema shows them) | `f` |
|---|---|---|---|
| `check_http` | `scheme` | `http`, `https` | `lowercase_enum_value` |
| `get_coredumps` | `command` | `list`, `info` | `lowercase_enum_value` |
| `get_dns_lookup` | `record_type` | `A AAAA CNAME MX NS TXT SOA PTR SRV CAA` | `dns_record_type_before_check`: `normalize_dns_record_type` (upper case, spaces around it stripped) |
| `get_tcp_connections` | `state` (or None) | `all` and the keys of `TCP_STATES` | `lowercase_enum_value` |

The constants come from the type (`HTTP_SCHEMES = enum_values(HttpScheme)`, likewise
`COREDUMP_COMMANDS`, `DNS_RECORD_TYPES`), so the schema and the checks cannot drift apart.
`TcpState` is written out, as `TCP_STATES` also maps each name to its `ss` column; a test
keeps the two the same.

## Why

- **The model sees the values in the schema**, as data rather than prose. Some harnesses
  also enforce it: constrained generation, a check before the call, a dropdown in MCP
  Inspector.
- **Case-insensitive, so that nothing that worked stops working.** `record_type` and `state`
  already accepted any case (`"mx"`, `"ALL"`); a plain `Literal` would have made them
  case-sensitive through MCP. `scheme` and `command` were case-sensitive and now accept any
  case too, so the four behave alike and an upper-case slip (`"HTTPS"`, `"INFO"`) costs no
  retry.
- **It does not mislead a model.** The schema shows the canonical spelling, and the server
  accepts that and more, never less. A schema that allows a value the tool then rejects
  would mislead; that does not happen here.
- **The command is built from the list's spelling**, never from the caller's string, so the
  extra spellings never reach the host.

## How it works, and what was rejected

- `Annotated[T, x]` ([PEP 593](https://peps.python.org/pep-0593/), Python 3.9) is the type
  `T` with metadata `x` that Python ignores and libraries read. FastMCP builds one pydantic
  model per tool from the type hints; that model gives the JSON schema (`tools/list`) and
  validates the arguments (`tools/call`), so pydantic metadata applies to both.
- A `BeforeValidator` runs before the `Literal` check, and the JSON schema comes from the
  inner `Literal`, so the enum is unchanged. Checked with pydantic 2.14 and FastMCP 3.4.11:

  | validator | schema | `"HTTPS"` | `"file"` |
  |---|---|---|---|
  | `BeforeValidator` (chosen) | `{"enum": ["http", "https"], "type": "string"}` | `https` | rejected |
  | `AfterValidator` | the same | rejected (the `Literal` check runs first) | rejected |
  | `PlainValidator` | `{}`: the enum is gone | `https` | accepted |

- `f` leaves anything but a string unchanged: `str.lower` on `1` raises `TypeError`, which
  FastMCP reports as an internal error instead of "Input should be 'http' or 'https'".
  `normalize_dns_record_type` returns None for an unknown value, so the `f` of `record_type`
  is `dns_record_type_before_check`, which returns the value unchanged in that case: the
  enum check then rejects the caller's value, and the message shows it.
- Rejected: listing every spelling in the `Literal` (`"HTTP"`, `"Http"`, ...): the schema
  would show the model a dozen values for two.

## Cost

- `mcp_ssh.py` imports pydantic (`BeforeValidator`), declared in `pyproject.toml` as
  `pydantic>=2.11.7,<3` (fastmcp's own floor). It was installed before as well, as a
  dependency of FastMCP.
- Through MCP, a value outside the list is now rejected by the schema: the caller gets an
  MCP error (`isError`, "Input should be 'http' or 'https'") instead of the tool's
  `{"ok": false, "error": ...}`. Both name the values.
- The schema shows only the canonical spelling; that other spellings work is not in it.

## Not covered

- **Custom tools** ([custom_tools.md](custom_tools.md)): their `enum` values are
  operator-written command arguments, where case can matter (`-T` and `-t` are different
  `dmesg` options), so they stay exact `Literal`s.
- **`get_kubectl_describe(resource_type)`**: also a closed list, still a string. It would
  fit: `normalize_k8s_resource_type` already maps any case, plurals and short names
  (`pods`, `po`) to the canonical name, so it could be the `f` of a `Literal` of the
  canonical names.

## Enforcement

`tests/test_enum_params.py`, from one table of the four parameters:

- each schema shows exactly the values and the default;
- every value, in upper, lower and capitalized case, sends the same command as the value
  itself, through MCP and in a direct call;
- a value outside the list (`"bogus"`, `""`, `1`, `True`, ...) never reaches the host, by
  either path;
- every built-in tool parameter whose type is a `Literal` must be `Annotated` with a
  `BeforeValidator` and be in the table: a new enum parameter fails this test until it
  follows this record.

`scripts/ab_test/ab_test.py` `VARIANTS` call the four with other spellings (`HTTP`,
`INFO`, `List`, `mx`, `" Txt "`, `CLOSE-WAIT`).
