"""Tests for operator-defined tools (CUSTOM TOOLS in mcp_ssh.py, decision_records/custom_tools.md)."""
import asyncio
import os
import stat
import textwrap

import pytest
from fastmcp import FastMCP

import mcp_ssh

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(REPO, "examples", "tools.d")
# The test files are owned by the user running the tests, not by root
ME = (os.getuid(),)

GOOD = textwrap.dedent('''
    [[tool]]
    name = "service_lines"
    description = "Last lines of a service's log file."
    command = "tail -n {{lines}} /var/log/{{service}}/{{service}}.log"
    ok_exit_codes = [0, 1]

    [tool.params.service]
    type = "name"
    description = "the service"
    max_len = 32

    [tool.params.lines]
    type = "int"
    description = "how many lines"
    min = 1
    max = 500
    default = 50

    [[tool]]
    name = "kernel_ring"
    description = "dmesg in a format."
    command = "$AS_ROOT dmesg {{format}}"
    as_root = true
    redact = false
    timeout = 30

    [tool.params.format]
    type = "enum"
    description = "output format"
    values = ["--json", "-T"]
    default = "-T"
''')


def tool(text=GOOD, index=0):
    return mcp_ssh.parse_custom_tools(text, "/etc/safe-ssh-mcp/tools.d/test.toml")[index]


def one_tool(body, params=""):
    """A file with one tool: `body` are its keys (name, description and command are added when missing)."""
    keys = {"name": 'name = "t"', "description": 'description = "d"', "command": 'command = "uptime"'}
    lines = [v for k, v in keys.items() if not any(line.startswith(k + " ") for line in body.splitlines())]
    return "[[tool]]\n" + "\n".join(lines) + "\n" + body + "\n" + params


# ============================================================
# Ownership and modes (StrictModes)
# ============================================================

def fake_stat(table):
    """A stat function over {path: (uid, mode)}; a path not in the table does not exist."""
    def stat_fn(path):
        if path not in table:
            raise FileNotFoundError(2, "No such file or directory", path)
        uid, mode = table[path]
        return os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))
    return stat_fn


ROOT_DIR = stat.S_IFDIR | 0o755
CHAIN = ["/", "/srv-safe-ssh-test", "/srv-safe-ssh-test/tools.d"]


class TestUntrustedPath:

    def test_root_owned_chain_is_trusted(self):
        table = {p: (0, ROOT_DIR) for p in CHAIN}
        assert mcp_ssh.untrusted_path_error(CHAIN[-1], stat_fn=fake_stat(table)) is None

    @pytest.mark.parametrize("where", CHAIN)
    def test_any_directory_owned_by_a_user_is_refused(self, where):
        table = {p: (0, ROOT_DIR) for p in CHAIN}
        table[where] = (1000, ROOT_DIR)
        error = mcp_ssh.untrusted_path_error(CHAIN[-1], stat_fn=fake_stat(table))
        assert error == f"{where} is owned by uid 1000; it must be owned by root"

    @pytest.mark.parametrize("mode", [0o775, 0o757, 0o1777])
    def test_a_parent_writable_by_group_or_others_is_refused(self, mode):
        table = {p: (0, ROOT_DIR) for p in CHAIN}
        table["/srv-safe-ssh-test"] = (0, stat.S_IFDIR | mode)
        error = mcp_ssh.untrusted_path_error(CHAIN[-1], stat_fn=fake_stat(table))
        assert error.startswith("/srv-safe-ssh-test is writable by its group or by others")

    def test_missing_directory(self):
        table = {"/": (0, ROOT_DIR)}
        error = mcp_ssh.untrusted_path_error(CHAIN[-1], stat_fn=fake_stat(table))
        assert error.startswith(f"cannot read {CHAIN[-1]}:")

    def test_symlinks_are_resolved_before_the_check(self, tmp_path):
        target = tmp_path / "real"
        target.mkdir()
        link = tmp_path / "link"
        link.symlink_to(target)
        seen = []

        # Owned by the user running the tests, so that the write check of a real path is skipped
        def stat_fn(path):
            seen.append(path)
            return os.stat_result((ROOT_DIR, 0, 0, 1, os.geteuid(), 0, 0, 0, 0, 0))
        assert mcp_ssh.untrusted_path_error(str(link), (os.geteuid(),), stat_fn=stat_fn) is None
        assert seen[0] == os.path.realpath(target)
        assert seen[-1] == "/"

    def test_real_user_directory_is_refused(self, tmp_path):
        # Owned by the user running the tests: exactly what an agent could write
        if os.geteuid() == 0:
            pytest.skip("running as root")
        error = mcp_ssh.untrusted_path_error(str(tmp_path))
        assert "it must be owned by root" in error or "writable by its group or by others" in error


class TestReadTrustedFile:

    def test_reads_a_regular_file(self, tmp_path):
        path = tmp_path / "a.toml"
        path.write_bytes(b"x = 1\n")
        path.chmod(0o644)
        assert mcp_ssh.read_trusted_file(str(path), ME) == b"x = 1\n"

    def test_file_not_owned_by_root_is_refused(self, tmp_path):
        if os.geteuid() == 0:
            pytest.skip("running as root")
        path = tmp_path / "a.toml"
        path.write_bytes(b"")
        with pytest.raises(mcp_ssh.CustomToolsError, match="it must be owned by root"):
            mcp_ssh.read_trusted_file(str(path))

    @pytest.mark.parametrize("mode", [0o664, 0o646, 0o666])
    def test_file_writable_by_group_or_others_is_refused(self, tmp_path, mode):
        path = tmp_path / "a.toml"
        path.write_bytes(b"")
        path.chmod(mode)
        with pytest.raises(mcp_ssh.CustomToolsError, match="writable by its group or by others"):
            mcp_ssh.read_trusted_file(str(path), ME)

    def test_symlink_is_refused(self, tmp_path):
        target = tmp_path / "real.toml"
        target.write_bytes(b"")
        link = tmp_path / "a.toml"
        link.symlink_to(target)
        with pytest.raises(mcp_ssh.CustomToolsError, match="symbolic link"):
            mcp_ssh.read_trusted_file(str(link), ME)

    def test_fifo_is_refused_without_hanging(self, tmp_path):
        path = tmp_path / "a.toml"
        os.mkfifo(path, 0o644)
        with pytest.raises(mcp_ssh.CustomToolsError, match="not a regular file"):
            mcp_ssh.read_trusted_file(str(path), ME)

    def test_too_large_file_is_refused(self, tmp_path, monkeypatch):
        monkeypatch.setattr(mcp_ssh, "CUSTOM_TOOLS_FILE_MAX_BYTES", 10)
        path = tmp_path / "a.toml"
        path.write_bytes(b"x" * 11)
        path.chmod(0o644)
        with pytest.raises(mcp_ssh.CustomToolsError, match="larger than 10 bytes"):
            mcp_ssh.read_trusted_file(str(path), ME)


# ============================================================
# The TOML format
# ============================================================

class TestParse:

    def test_good_file(self):
        first, second = mcp_ssh.parse_custom_tools(GOOD, "/x.toml")
        assert first["tool_name"] == "custom_service_lines"
        assert first["params"]["service"] == {"type": "name", "description": "the service", "max_len": 32}
        assert first["params"]["lines"] == {"type": "int", "description": "how many lines",
                                            "min": 1, "max": 500, "default": 50}
        assert first["ok_exit_codes"] == (0, 1)
        assert (first["as_root"], first["redact"], first["timeout"]) == (False, True, mcp_ssh.TIMEOUT_DEFAULT_S)
        assert second["params"]["format"]["values"] == ("--json", "-T")
        assert (second["as_root"], second["redact"], second["timeout"]) == (True, False, 30)

    def test_empty_file_has_no_tools(self):
        assert mcp_ssh.parse_custom_tools("", "/x.toml") == []

    @pytest.mark.parametrize("name, tools", [
        ("postgres.toml", ["pg_ping", "pg_role", "pg_connections", "pg_db_sizes", "pg_activity", "pg_blocked",
                           "pg_replication", "pg_largest_tables"]),
        ("mysql.toml", ["mysql_ping", "mysql_role", "mysql_replica_status", "mysql_status", "mysql_processlist",
                        "mysql_db_sizes"]),
    ])
    def test_example_files_are_valid(self, name, tools):
        path = os.path.join(EXAMPLES, name)
        with open(path, encoding="utf-8") as f:
            assert [t["name"] for t in mcp_ssh.parse_custom_tools(f.read(), path)] == tools

    def test_every_example_file_is_tested(self):
        assert sorted(os.listdir(EXAMPLES)) == ["mysql.toml", "postgres.toml"]

    @pytest.mark.parametrize("text, message", [
        ("[[tool]\n", "not valid TOML"),
        ("tools = []", "unknown top-level key(s) tools"),
        ("tool = 1", "tool must be an array of tables"),
        (one_tool('as-root = true'), "unknown key(s) as-root"),
        (one_tool('name = "Bad-Name"'), "tool #1: name must be lowercase"),
        (one_tool('name = "' + "a" * 49 + '"'), "tool #1: name must be lowercase"),
        (one_tool('description = " "'), "tool 't': description is required"),
        (one_tool('command = ""'), "command is required"),
        (one_tool('command = "a\\u0000b"'), "command is required"),
        (one_tool('as_root = "yes"'), "as_root must be true or false"),
        (one_tool('redact = 1'), "redact must be true or false"),
        (one_tool('timeout = 0'), "timeout must be an integer from 1 to 360"),
        (one_tool('timeout = 361'), "timeout must be an integer from 1 to 360"),
        (one_tool('ok_exit_codes = []'), "ok_exit_codes must be a list"),
        (one_tool('ok_exit_codes = [256]'), "ok_exit_codes must be a list"),
        (one_tool('ok_exit_codes = [true]'), "ok_exit_codes must be a list"),
        (one_tool('params = 1'), "params must be a table"),
        (one_tool('command = "$AS_ROOT dmesg"'), "set only with as_root = true"),
        (one_tool('command = "${AS_ROOT} dmesg"'), "set only with as_root = true"),
        (one_tool('as_root = true'), "never uses $AS_ROOT"),
        (one_tool('command = "echo {{x}}"'), "the command has {{x}}, but no parameter 'x' is declared"),
        (one_tool('command = "echo {{ x }}"', '[tool.params.x]\ntype = "name"\ndescription = "x"'),
         "the command has {{ x }}"),
        (one_tool('command = "echo"', '[tool.params.x]\ntype = "name"\ndescription = "x"'),
         "parameter(s) not used in the command: x"),
        (one_tool('command = "echo {{Host}}"', '[tool.params.Host]\ntype = "name"\ndescription = "x"'),
         "parameter name 'Host' must be lowercase"),
        (one_tool('command = "echo {{class}}"', '[tool.params.class]\ntype = "name"\ndescription = "x"'),
         "not a Python keyword"),
        (one_tool('command = "echo {{host}}"', '[tool.params.host]\ntype = "name"\ndescription = "x"'),
         "parameter name 'host' is taken"),
        (one_tool('command = "echo {{x}}"', '[tool.params.x]\ntype = "path"\ndescription = "x"'),
         "type must be one of: int, enum, name"),
        (one_tool('command = "echo {{x}}"', '[tool.params.x]\ntype = "name"'), "parameter 'x': description is required"),
        (one_tool('command = "echo {{x}}"', '[tool.params.x]\ntype = "name"\ndescription = "x"\nmin = 1'),
         "unknown key(s) min; a name parameter has"),
        (one_tool('command = "echo {{x}}"', '[tool.params.x]\ntype = "name"\ndescription = "x"\nmax_len = 256'),
         "max_len must be an integer from 1 to 255"),
        (one_tool('command = "echo {{x}}"', '[tool.params.x]\ntype = "name"\ndescription = "x"\ndefault = "-f"'),
         "the default is not valid"),
        (one_tool('command = "echo {{x}}"', '[tool.params.x]\ntype = "int"\ndescription = "x"\nmin = 5\nmax = 1'),
         "needs integers min and max"),
        (one_tool('command = "echo {{x}}"', '[tool.params.x]\ntype = "int"\ndescription = "x"\nmin = 1'),
         "needs integers min and max"),
        (one_tool('command = "echo {{x}}"', '[tool.params.x]\ntype = "int"\ndescription = "x"\nmin = 1\nmax = 9\ndefault = 10'),
         "the default is not valid"),
        (one_tool('command = "echo {{x}}"', '[tool.params.x]\ntype = "enum"\ndescription = "x"\nvalues = ["a b"]'),
         "an enum parameter needs values"),
        (one_tool('command = "echo {{x}}"', '[tool.params.x]\ntype = "enum"\ndescription = "x"\nvalues = ["a", "a"]'),
         "an enum parameter needs values"),
        (one_tool('command = "echo {{x}}"', '[tool.params.x]\ntype = "enum"\ndescription = "x"\nvalues = ["$(id)"]'),
         "an enum parameter needs values"),
        (one_tool('command = "echo {{x}}"', '[tool.params.x]\ntype = "enum"\ndescription = "x"\nvalues = []'),
         "an enum parameter needs values"),
        (one_tool('') + '\n' + one_tool(''), "two tools are named 't'"),
    ])
    def test_bad_file(self, text, message):
        with pytest.raises(mcp_ssh.CustomToolsError) as e:
            mcp_ssh.parse_custom_tools(text, "/x.toml")
        assert message in str(e.value)


# ============================================================
# Values, commands, descriptions
# ============================================================

class TestValues:

    @pytest.mark.parametrize("value", ["nginx", "a", "web-1.service", "user@1000", "a:b", "g++", "x" * 32])
    def test_good_names(self, value):
        assert mcp_ssh.custom_param_error("service", tool()["params"]["service"], value) is None

    @pytest.mark.parametrize("value", ["", "-f", ".hidden", "a b", "a/b", "a;id", "$(id)", "a'b", 'a"b',
                                       "a\nb", "é", "x" * 33, 5, None])
    def test_bad_names(self, value):
        error = mcp_ssh.custom_param_error("service", tool()["params"]["service"], value)
        assert error == ("Invalid service: ASCII letters, digits and . _ @ : + - only, "
                         "starting with a letter or digit, at most 32 characters")

    @pytest.mark.parametrize("value, ok", [(1, True), (500, True), (0, False), (501, False),
                                           (True, False), ("5", False), (5.0, False)])
    def test_int(self, value, ok):
        error = mcp_ssh.custom_param_error("lines", tool()["params"]["lines"], value)
        assert (error is None) == ok
        if not ok:
            assert error == "Invalid lines: an integer from 1 to 500"

    @pytest.mark.parametrize("value, ok", [("--json", True), ("-T", True), ("-t", False), (1, False)])
    def test_enum(self, value, ok):
        error = mcp_ssh.custom_param_error("format", tool(index=1)["params"]["format"], value)
        assert (error is None) == ok


class TestCommand:

    def test_values_are_put_in_place(self):
        cmd = mcp_ssh.custom_tool_cmd(tool(), {"service": "nginx", "lines": 20})
        assert cmd == "tail -n 20 /var/log/nginx/nginx.log"

    def test_values_are_shell_quoted(self, monkeypatch):
        # Never reached with checked values; quoting still holds if a value slips through
        cmd = mcp_ssh.custom_tool_cmd(tool(), {"service": "a;id", "lines": 1})
        assert cmd == "tail -n 1 /var/log/'a;id'/'a;id'.log"

    def test_as_root_prefix(self):
        cmd = mcp_ssh.custom_tool_cmd(tool(index=1), {"format": "--json"})
        assert cmd == mcp_ssh.AS_ROOT_PREFIX + "$AS_ROOT dmesg --json"

    def test_description(self):
        description = mcp_ssh.custom_tool_description(tool())
        assert description.startswith("Last lines of a service's log file.\n\nservice: the service; ASCII letters")
        assert "lines: how many lines; an integer from 1 to 500 (default: 50)." in description
        assert "Runs on the host: tail -n {{lines}} /var/log/{{service}}/{{service}}.log" in description
        assert "Operator-defined tool from /etc/safe-ssh-mcp/tools.d/test.toml" in description
        assert "'<redacted>'" in description
        assert "'<redacted>'" not in mcp_ssh.custom_tool_description(tool(index=1))


class TestHandler:

    def test_runs_the_command(self, mock_run_ssh_command, common_ssh_args):
        result = mcp_ssh.make_custom_tool(tool())(service="nginx", **common_ssh_args)
        mock_run_ssh_command.assert_called_once_with(
            "testhost", "testuser", "tail -n 50 /var/log/nginx/nginx.log", 22, None, None, 20, False, (0, 1))
        assert result["redaction"]["replaced"] == 0

    def test_defaults(self, mock_run_ssh_command):
        mcp_ssh.make_custom_tool(tool(index=1))(host="h", user="u")
        mock_run_ssh_command.assert_called_once_with(
            "h", "u", mcp_ssh.AS_ROOT_PREFIX + "$AS_ROOT dmesg -T", 22, None, None, 30, False, (0,))

    def test_bad_value_runs_nothing(self, mock_run_ssh_command):
        result = mcp_ssh.make_custom_tool(tool())(service="-f", host="h", user="u")
        assert result == {"ok": False, "error": mcp_ssh.custom_param_error("service", tool()["params"]["service"], "-f")}
        mock_run_ssh_command.assert_not_called()

    def test_missing_required_parameter(self, mock_run_ssh_command):
        with pytest.raises(TypeError):
            mcp_ssh.make_custom_tool(tool())(host="h", user="u")

    def test_output_is_redacted(self, mock_run_ssh_command):
        mock_run_ssh_command.return_value["data"]["stdout"] = "password=hunter2"
        result = mcp_ssh.make_custom_tool(tool())(service="nginx", host="h", user="u")
        assert result["data"]["stdout"] == "password=<redacted>"

    def test_redact_false_keeps_output(self, mock_run_ssh_command):
        mock_run_ssh_command.return_value["data"]["stdout"] = "password=hunter2"
        result = mcp_ssh.make_custom_tool(tool(index=1))(host="h", user="u")
        assert result["data"]["stdout"] == "password=hunter2"
        assert "redaction" not in result


# ============================================================
# Loading from a directory and registering with FastMCP
# ============================================================

@pytest.fixture
def tools_dir(tmp_path, monkeypatch):
    """A directory of tool files; its parents are not checked (tmp_path is the user's)."""
    monkeypatch.setattr(mcp_ssh, "untrusted_path_error", lambda *args, **kwargs: None)

    def write(name, text, mode=0o644):
        path = tmp_path / name
        path.write_text(text, encoding="utf-8")
        path.chmod(mode)
        return str(path)
    write.path = str(tmp_path)
    return write


class TestLoad:

    def test_missing_directory_is_silent(self, tmp_path, capsys):
        assert mcp_ssh.load_custom_tools(str(tmp_path / "none")) == []
        assert capsys.readouterr().err == ""

    def test_directory_that_cannot_be_entered_is_reported(self, tmp_path, capsys):
        # e.g. a root-owned /etc/safe-ssh-mcp with mode 744: the user cannot get to tools.d.
        # Here the test user owns the parent, so its owner bits are the ones without x.
        if os.geteuid() == 0:
            pytest.skip("running as root")
        parent = tmp_path / "safe-ssh-mcp"
        (parent / "tools.d").mkdir(parents=True)
        parent.chmod(0o644)
        try:
            assert mcp_ssh.load_custom_tools(str(parent / "tools.d")) == []
        finally:
            parent.chmod(0o755)
        assert (f"safe-ssh-mcp: not loading custom tools from {parent / 'tools.d'}: Permission denied"
                in capsys.readouterr().err)

    def test_file_instead_of_directory_is_reported(self, tmp_path, capsys):
        (tmp_path / "tools.d").write_text("")
        assert mcp_ssh.load_custom_tools(str(tmp_path / "tools.d")) == []
        assert "it is not a directory" in capsys.readouterr().err

    def test_untrusted_directory_loads_nothing(self, tmp_path, capsys):
        if os.geteuid() == 0:
            pytest.skip("running as root")
        (tmp_path / "a.toml").write_text(GOOD)
        assert mcp_ssh.load_custom_tools(str(tmp_path)) == []
        assert f"safe-ssh-mcp: not loading custom tools from {tmp_path}:" in capsys.readouterr().err

    def test_bad_file_is_skipped_whole(self, tools_dir, capsys):
        tools_dir("a.toml", GOOD)
        bad = tools_dir("b.toml", GOOD.replace('name = "kernel_ring"', 'name = "x"\nfoo = 1'))
        tools_dir("c.toml", one_tool('name = "c"'))
        tools = mcp_ssh.load_custom_tools(tools_dir.path, ME)
        assert [t["name"] for t in tools] == ["service_lines", "kernel_ring", "c"]
        err = capsys.readouterr().err
        assert f"safe-ssh-mcp: skipped custom tools file {bad}: tool #2: unknown key(s) foo" in err

    def test_same_name_in_two_files(self, tools_dir, capsys):
        first = tools_dir("a.toml", one_tool('name = "t"'))
        second = tools_dir("b.toml", one_tool('name = "u"') + "\n" + one_tool('name = "t"'))
        assert [t["name"] for t in mcp_ssh.load_custom_tools(tools_dir.path, ME)] == ["t"]
        assert f"skipped custom tools file {second}: tool 't' is already defined in {first}" in capsys.readouterr().err

    def test_writable_file_is_skipped(self, tools_dir, capsys):
        path = tools_dir("a.toml", one_tool(""), mode=0o666)
        assert mcp_ssh.load_custom_tools(tools_dir.path, ME) == []
        assert f"skipped custom tools file {path}: {path} is writable by its group or by others" in capsys.readouterr().err

    def test_only_toml_files_are_read(self, tools_dir):
        tools_dir(".hidden.toml", one_tool('name = "hidden"'))
        tools_dir("notes.txt", "not toml")
        tools_dir("a.toml.bak", one_tool('name = "bak"'))
        tools_dir("a.toml", one_tool('name = "a"'))
        assert [t["name"] for t in mcp_ssh.load_custom_tools(tools_dir.path, ME)] == ["a"]

    def test_not_utf8(self, tools_dir, capsys):
        path = tools_dir("a.toml", "")
        with open(path, "wb") as f:
            f.write(b"\xff\xfe")
        assert mcp_ssh.load_custom_tools(tools_dir.path, ME) == []
        assert "it is not UTF-8" in capsys.readouterr().err

    def test_registered_tools_get_a_schema_and_run(self, tools_dir, monkeypatch, mock_run_ssh_command):
        server = FastMCP("test")
        monkeypatch.setattr(mcp_ssh, "mcp", server)
        path = tools_dir("a.toml", GOOD)
        assert mcp_ssh.register_custom_tools(tools_dir.path, ME) == ["custom_service_lines", "custom_kernel_ring"]
        listed = {t.name: t for t in asyncio.run(server.list_tools())}
        schema = listed["custom_kernel_ring"].parameters
        assert schema["properties"]["format"] == {"default": "-T", "enum": ["--json", "-T"], "type": "string"}
        assert schema["properties"]["timeout"]["default"] == 30
        assert sorted(schema["required"]) == ["host", "user"]
        assert sorted(listed["custom_service_lines"].parameters["required"]) == ["host", "service", "user"]
        # the operator's commands may write: no readOnlyHint
        assert all(t.annotations is None or not t.annotations.readOnlyHint for t in listed.values())
        assert listed["custom_service_lines"].description == mcp_ssh.custom_tool_description(
            mcp_ssh.parse_custom_tools(GOOD, path)[0])
        result = asyncio.run(server.call_tool("custom_service_lines", {"service": "nginx", "host": "h", "user": "u"}))
        assert result.structured_content["ok"] is True
        assert mock_run_ssh_command.call_args.args[2] == "tail -n 50 /var/log/nginx/nginx.log"


def test_no_built_in_tool_uses_the_custom_prefix():
    names = [t.name for t in asyncio.run(mcp_ssh.mcp.list_tools())]
    assert names and not [n for n in names if n.startswith(mcp_ssh.CUSTOM_TOOL_PREFIX)]
