"""Tests for load_config()."""
import sys

import pytest

import mcp_ssh


class TestLoadConfig:

    def test_full_config(self, tmp_path, monkeypatch):
        config = tmp_path / "mcp_config.ini"
        config.write_text("[server]\ntransport=sse\nhost=0.0.0.0\nport=9000\n")
        monkeypatch.setattr(mcp_ssh, "__file__", str(tmp_path / "mcp_ssh.py"))

        result = mcp_ssh.load_config()
        assert result["transport"] == "sse"
        assert result["host"] == "0.0.0.0"
        assert result["port"] == "9000"

    def test_partial_config_keeps_defaults(self, tmp_path, monkeypatch):
        config = tmp_path / "mcp_config.ini"
        config.write_text("[server]\ntransport=sse\n")
        monkeypatch.setattr(mcp_ssh, "__file__", str(tmp_path / "mcp_ssh.py"))

        result = mcp_ssh.load_config()
        assert result["transport"] == "sse"
        assert result["host"] == "127.0.0.1"
        assert result["port"] == "8000"

    def test_missing_config_returns_defaults(self, tmp_path, monkeypatch):
        monkeypatch.setattr(mcp_ssh, "__file__", str(tmp_path / "mcp_ssh.py"))

        result = mcp_ssh.load_config()
        assert result == {"transport": "stdio", "host": "127.0.0.1", "port": "8000"}

    def test_empty_config_no_server_section(self, tmp_path, monkeypatch):
        config = tmp_path / "mcp_config.ini"
        config.write_text("[other]\nfoo=bar\n")
        monkeypatch.setattr(mcp_ssh, "__file__", str(tmp_path / "mcp_ssh.py"))

        result = mcp_ssh.load_config()
        assert result == {"transport": "stdio", "host": "127.0.0.1", "port": "8000"}

    def test_extra_keys_included(self, tmp_path, monkeypatch):
        config = tmp_path / "mcp_config.ini"
        config.write_text("[server]\ntransport=stdio\ncustom_key=hello\n")
        monkeypatch.setattr(mcp_ssh, "__file__", str(tmp_path / "mcp_ssh.py"))

        result = mcp_ssh.load_config()
        assert result["custom_key"] == "hello"


class TestAllowPasswordEnv:
    """main() reads allow_password_env from mcp_config.ini: on unless set to false."""

    @pytest.fixture
    def run_main(self, monkeypatch):
        monkeypatch.setattr(mcp_ssh, "allow_password_env", mcp_ssh.allow_password_env)
        monkeypatch.setattr(mcp_ssh, "ssh_key_passphrase_method", mcp_ssh.ssh_key_passphrase_method)
        monkeypatch.setattr(mcp_ssh, "register_custom_tools", lambda: None)
        monkeypatch.setattr(mcp_ssh.mcp, "run", lambda **kwargs: None)
        monkeypatch.setattr(sys, "argv", ["safe-ssh-mcp"])

        def run(settings):
            monkeypatch.setattr(mcp_ssh, "load_config", lambda: settings)
            mcp_ssh.main()
            return mcp_ssh.allow_password_env
        return run

    @pytest.mark.parametrize("settings, allowed", [
        ({}, True),
        ({"allow_password_env": "true"}, True),
        ({"allow_password_env": " False "}, False),
        ({"allow_password_env": "false"}, False),
    ])
    def test_setting(self, run_main, settings, allowed):
        assert run_main(settings) is allowed

    def test_an_invalid_value_stops_the_server(self, run_main):
        with pytest.raises(SystemExit):
            run_main({"allow_password_env": "yes"})


class TestHelpEpilog:
    """--help ends with the files and environment variables the server reads, and the docs."""

    @pytest.fixture
    def epilog(self, tmp_path, monkeypatch):
        monkeypatch.setattr(mcp_ssh, "__file__", str(tmp_path / "mcp_ssh.py"))
        monkeypatch.setattr(mcp_ssh, "CUSTOM_TOOLS_DIR", str(tmp_path / "tools.d"))
        monkeypatch.setenv("SAFE_SSH_MCP_LOG_FILE", str(tmp_path / "server.log"))

        def not_installed(name):
            raise mcp_ssh.importlib.metadata.PackageNotFoundError(name)
        monkeypatch.setattr(mcp_ssh.importlib.metadata, "distribution", not_installed)
        return tmp_path

    def test_missing_files(self, epilog):
        text = mcp_ssh.help_epilog()
        assert f"config        {epilog / 'mcp_config.ini'} (not found: built-in defaults)" in text
        assert "man pages     not found: see docs below" in text
        assert f"custom tools  {epilog / 'tools.d'}/*.toml (not found: no custom tools)" in text
        assert f"log           {epilog / 'server.log'}" in text

    def test_present_files(self, epilog):
        (epilog / "mcp_config.ini").write_text("[server]\n")
        (epilog / "tools.d").mkdir()
        for name in ("pg.toml", "mysql.toml", "notes.txt"):
            (epilog / "tools.d" / name).write_text("")
        (epilog / "man").mkdir()
        for name in ("README.md", "get_hostname.md"):
            (epilog / "man" / name).write_text("")
        text = mcp_ssh.help_epilog()
        assert f"{epilog / 'mcp_config.ini'} (found)" in text
        assert f"man pages     {epilog / 'man'} (2 pages: --man TOOL, MCP resources man://<tool>)" in text
        assert "(2 .toml files)" in text

    def test_names_the_environment_and_the_docs(self, epilog):
        text = mcp_ssh.help_epilog()
        for word in ("SAFE_SSH_PWD*", "password_env", "SSH_KEY_PASSPHRASE", "SAFE_SSH_MCP_LOG_FILE",
                     "SAFE_SSH_MCP_LOG_LEVEL", mcp_ssh.DOCS_URL, mcp_ssh.MAN_URL):
            assert word in text

    def test_help_prints_it(self, epilog, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["safe-ssh-mcp", "--help"])
        with pytest.raises(SystemExit) as exit_info:
            mcp_ssh.main()
        assert exit_info.value.code == 0
        out = capsys.readouterr().out
        assert f"Safe SSH MCP Server {mcp_ssh.server_version()}" in out
        assert out.rstrip().endswith(f"{mcp_ssh.MAN_URL}  one page per tool")
