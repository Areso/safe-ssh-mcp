"""The config file: which one the server reads, load_config(), the settings main() takes
from it, and --help."""
import configparser
import os
import sys
from pathlib import Path

import pytest

import mcp_ssh

REPO = Path(__file__).resolve().parent.parent
ME = (os.getuid(),)


@pytest.fixture
def files(tmp_path, monkeypatch):
    """The three config files, in tmp_path; none exists yet."""
    paths = {
        "etc": tmp_path / "etc" / "safe-ssh-mcp" / "config.ini",
        "clone": tmp_path / "clone" / "mcp_config.ini",
        "user": tmp_path / "home" / ".config" / "safe-ssh-mcp" / "config.ini",
    }
    monkeypatch.setattr(mcp_ssh, "ETC_CONFIG_FILE", str(paths["etc"]))
    monkeypatch.setattr(mcp_ssh, "__file__", str(paths["clone"].parent / "mcp_ssh.py"))
    monkeypatch.setattr(mcp_ssh, "USER_CONFIG_FILE", str(paths["user"]))
    return paths


@pytest.fixture
def trusted_etc(monkeypatch):
    """The file in /etc passes the root-only checks although the test user owns it."""
    monkeypatch.setattr(mcp_ssh, "untrusted_path_error", lambda *args, **kwargs: None)
    real = mcp_ssh.read_trusted_file
    monkeypatch.setattr(mcp_ssh, "read_trusted_file", lambda path, trusted_uids=(0,): real(path, ME))


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


class TestDefaults:

    def test_the_tracked_config_sets_the_defaults(self):
        config = configparser.ConfigParser()
        config.read(REPO / "mcp_config.ini")
        assert dict(config.items("server")) == mcp_ssh.CONFIG_DEFAULTS

    def test_the_defaults_are_valid(self):
        d = mcp_ssh.CONFIG_DEFAULTS
        assert d["transport"] in mcp_ssh.TRANSPORTS
        assert d["ssh_key_passphrase_method"] in mcp_ssh.SSH_KEY_PASSPHRASE_METHODS
        assert d["allow_password_env"] in ("true", "false")
        assert 0 < int(d["port"]) < 65536

    def test_the_template_comments_out_every_default(self):
        template = mcp_ssh.config_template()
        config = configparser.ConfigParser()
        config.read_string(template)
        assert dict(config.items("server")) == {}
        for name, value in mcp_ssh.CONFIG_DEFAULTS.items():
            assert f"\n#{name}={value}\n" in template
        assert mcp_ssh.ETC_CONFIG_FILE in template
        assert mcp_ssh.USER_CONFIG_FILE in template


class TestFindConfigFile:

    def test_none(self, files):
        assert mcp_ssh.find_config_file() is None

    @pytest.mark.parametrize("present, read", [
        (("etc", "clone", "user"), "etc"),
        (("etc", "user"), "etc"),
        (("clone", "user"), "clone"),
        (("user",), "user"),
    ])
    def test_the_first_that_exists(self, files, present, read):
        for name in present:
            write(files[name], "[server]\n")
        assert mcp_ssh.find_config_file() == str(files[read])

    def test_a_broken_symlink_in_etc_counts(self, files):
        # so that a broken file in /etc stops the server instead of letting it read the next one
        write(files["user"], "[server]\n")
        files["etc"].parent.mkdir(parents=True)
        files["etc"].symlink_to(files["etc"].parent / "missing.ini")
        assert mcp_ssh.find_config_file() == str(files["etc"])
        with pytest.raises(mcp_ssh.ConfigError, match="cannot use"):
            mcp_ssh.load_config(str(files["etc"]))

    def test_the_user_file_is_in_the_home_directory(self, tmp_path, monkeypatch):
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setattr(mcp_ssh, "USER_CONFIG_FILE", "~/.config/safe-ssh-mcp/config.ini")
        assert mcp_ssh.config_files()[-1] == str(tmp_path / ".config" / "safe-ssh-mcp" / "config.ini")

    def test_no_etc_where_files_have_no_owners(self, files, monkeypatch):
        monkeypatch.delattr(os, "geteuid")
        assert mcp_ssh.config_files() == [str(files["clone"]), str(files["user"])]


class TestLoadConfig:

    def test_full_config(self, tmp_path):
        path = write(tmp_path / "c.ini", "[server]\ntransport=sse\nhost=0.0.0.0\nport=9000\n")
        result = mcp_ssh.load_config(str(path))
        assert result["transport"] == "sse"
        assert result["host"] == "0.0.0.0"
        assert result["port"] == "9000"

    def test_partial_config_keeps_defaults(self, tmp_path):
        path = write(tmp_path / "c.ini", "[server]\ntransport=sse\n")
        result = mcp_ssh.load_config(str(path))
        assert result == {**mcp_ssh.CONFIG_DEFAULTS, "transport": "sse"}
        assert result["port"] == "4747"

    def test_no_file_returns_defaults(self):
        assert mcp_ssh.load_config(None) == mcp_ssh.CONFIG_DEFAULTS
        assert mcp_ssh.load_config(None) is not mcp_ssh.CONFIG_DEFAULTS

    def test_empty_config_no_server_section(self, tmp_path):
        path = write(tmp_path / "c.ini", "[other]\nfoo=bar\n")
        assert mcp_ssh.load_config(str(path)) == mcp_ssh.CONFIG_DEFAULTS

    def test_extra_keys_included(self, tmp_path):
        path = write(tmp_path / "c.ini", "[server]\ntransport=stdio\ncustom_key=hello\n")
        assert mcp_ssh.load_config(str(path))["custom_key"] == "hello"

    def test_the_created_file_gives_the_defaults(self, tmp_path):
        path = write(tmp_path / "c.ini", mcp_ssh.config_template())
        assert mcp_ssh.load_config(str(path)) == mcp_ssh.CONFIG_DEFAULTS

    @pytest.mark.parametrize("text", [
        "transport=sse\n",               # no section header
        "[server]\nport=1\nport=2\n",    # a setting twice
    ])
    def test_a_file_configparser_rejects(self, tmp_path, text):
        path = write(tmp_path / "c.ini", text)
        with pytest.raises(mcp_ssh.ConfigError, match=f"cannot use {path}: "):
            mcp_ssh.load_config(str(path))

    def test_not_utf8(self, tmp_path):
        path = tmp_path / "c.ini"
        path.write_bytes(b"[server]\nhost=\xff\n")
        with pytest.raises(mcp_ssh.ConfigError, match=f"cannot use {path}: "):
            mcp_ssh.load_config(str(path))

    def test_a_directory(self, tmp_path):
        with pytest.raises(mcp_ssh.ConfigError, match=f"cannot use {tmp_path}: "):
            mcp_ssh.load_config(str(tmp_path))

    def test_unreadable(self, tmp_path):
        if os.geteuid() == 0:
            pytest.skip("running as root")
        path = write(tmp_path / "c.ini", "[server]\n")
        path.chmod(0)
        try:
            with pytest.raises(mcp_ssh.ConfigError, match="Permission denied"):
                mcp_ssh.load_config(str(path))
        finally:
            path.chmod(0o644)


class TestEtcConfig:
    """The file in /etc is read only if root alone can change it and the directories above it."""

    def test_owned_by_the_user_is_refused(self, files):
        if os.geteuid() == 0:
            pytest.skip("running as root")
        write(files["etc"], "[server]\nallow_password_env=false\n")
        with pytest.raises(mcp_ssh.ConfigError) as e:
            mcp_ssh.load_config(str(files["etc"]))
        assert str(e.value).startswith(f"cannot use {files['etc']}: ")
        assert "it must be owned by root" in str(e.value)

    def test_trusted(self, files, trusted_etc):
        write(files["etc"], "[server]\nallow_password_env=false\n").chmod(0o644)
        assert mcp_ssh.load_config(str(files["etc"]))["allow_password_env"] == "false"

    def test_writable_by_others_is_refused(self, files, trusted_etc):
        write(files["etc"], "[server]\n").chmod(0o666)
        with pytest.raises(mcp_ssh.ConfigError, match="writable by its group or by others"):
            mcp_ssh.load_config(str(files["etc"]))

    def test_a_symlink_is_refused(self, files, trusted_etc):
        target = write(files["etc"].parent / "real.ini", "[server]\n")
        target.chmod(0o644)
        files["etc"].symlink_to(target)
        with pytest.raises(mcp_ssh.ConfigError, match="symbolic link"):
            mcp_ssh.load_config(str(files["etc"]))

    def test_other_files_are_not_checked(self, files):
        # the user's own files: the user may change them anyway
        path = write(files["user"], "[server]\nport=5000\n")
        path.chmod(0o666)
        assert mcp_ssh.load_config(str(path))["port"] == "5000"


class TestCreateUserConfig:

    def test_creates_the_file_and_its_directories(self, files):
        assert mcp_ssh.create_user_config() == str(files["user"])
        assert files["user"].read_text() == mcp_ssh.config_template()

    def test_keeps_an_existing_file(self, files):
        write(files["user"], "[server]\nport=5000\n")
        assert mcp_ssh.create_user_config() == str(files["user"])
        assert files["user"].read_text() == "[server]\nport=5000\n"

    def test_cannot_create_the_directory(self, files):
        write(files["user"].parent.parent, "a file where ~/.config should be")
        assert mcp_ssh.create_user_config() is None

    def test_cannot_create_the_file(self, files):
        files["user"].parent.mkdir(parents=True)
        files["user"].parent.chmod(0o555)
        try:
            if os.access(files["user"].parent, os.W_OK):
                pytest.skip("running as root")
            assert mcp_ssh.create_user_config() is None
        finally:
            files["user"].parent.chmod(0o755)

    def test_no_home_directory(self, monkeypatch, tmp_path):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(mcp_ssh, "USER_CONFIG_FILE", "~no-such-user-safe-ssh-mcp/.config/config.ini")
        assert mcp_ssh.create_user_config() is None
        assert list(tmp_path.iterdir()) == []


@pytest.fixture
def run_main(files, monkeypatch):
    """main() with the files fixture; returns what mcp.run was called with."""
    monkeypatch.setattr(mcp_ssh, "allow_password_env", mcp_ssh.allow_password_env)
    monkeypatch.setattr(mcp_ssh, "ssh_key_passphrase_method", mcp_ssh.ssh_key_passphrase_method)
    monkeypatch.setattr(mcp_ssh, "register_custom_tools", lambda: None)
    calls = []
    monkeypatch.setattr(mcp_ssh.mcp, "run", lambda **kwargs: calls.append(kwargs))

    def run(*argv):
        monkeypatch.setattr(sys, "argv", ["safe-ssh-mcp", *argv])
        mcp_ssh.main()
        return calls[-1]
    return run


class TestMainConfig:

    def test_no_config_file_creates_the_user_file(self, files, run_main):
        assert run_main() == {"transport": "stdio"}
        assert files["user"].read_text() == mcp_ssh.config_template()

    def test_without_a_file_main_keeps_the_values_the_module_starts_with(self, files, run_main):
        before = (mcp_ssh.ssh_key_passphrase_method, mcp_ssh.allow_password_env)
        write(files["user"].parent.parent, "a file where ~/.config should be")
        run_main()
        assert (mcp_ssh.ssh_key_passphrase_method, mcp_ssh.allow_password_env) == before

    def test_the_default_port_is_4747(self, files, run_main):
        write(files["user"].parent.parent, "a file where ~/.config should be")
        assert run_main("--transport", "sse") == {"transport": "sse", "host": "127.0.0.1", "port": 4747}

    def test_the_user_file(self, files, run_main):
        write(files["user"], "[server]\ntransport= SSE \nport=5000\n")
        assert run_main() == {"transport": "sse", "host": "127.0.0.1", "port": 5000}
        assert files["user"].read_text() == "[server]\ntransport= SSE \nport=5000\n"

    def test_the_clone_file_wins_and_no_user_file_is_created(self, files, run_main):
        write(files["clone"], "[server]\nport=5001\n")
        assert run_main("--transport", "streamable-http") == {
            "transport": "streamable-http", "host": "127.0.0.1", "port": 5001}
        assert not files["user"].exists()

    def test_command_line_beats_the_file(self, files, run_main):
        write(files["user"], "[server]\ntransport=sse\nhost=0.0.0.0\nport=5000\n")
        assert run_main("--transport", "streamable-http", "--host", "127.0.0.2", "--port", "6000") == {
            "transport": "streamable-http", "host": "127.0.0.2", "port": 6000}

    def test_only_the_etc_file_is_read(self, files, run_main, trusted_etc):
        write(files["etc"], "[server]\nallow_password_env=false\n").chmod(0o644)
        write(files["clone"], "[server]\nallow_password_env=true\nport=5001\n")
        write(files["user"], "[server]\nallow_password_env=true\nport=5002\n")
        assert run_main("--transport", "sse")["port"] == 4747
        assert mcp_ssh.allow_password_env is False

    def test_an_untrusted_etc_file_stops_the_server(self, files, run_main, capsys):
        if os.geteuid() == 0:
            pytest.skip("running as root")
        write(files["etc"], "[server]\nallow_password_env=false\n")
        write(files["user"], "[server]\n")
        with pytest.raises(SystemExit) as e:
            run_main()
        assert e.value.code == 2
        err = capsys.readouterr().err
        assert f"cannot use {files['etc']}: " in err
        assert "it must be owned by root" in err

    @pytest.mark.parametrize("line, message", [
        ("transport=http", "Invalid transport in"),
        ("transport=streamable_http", "Invalid transport in"),
        ("port=abc", "Invalid port in"),
        ("port=0", "Invalid port in"),
        ("port=65536", "Invalid port in"),
        ("port=²", "Invalid port in"),
        ("allow_password_env=yes", "Invalid allow_password_env in"),
        ("ssh_key_passphrase_method=AGENT", "Invalid ssh_key_passphrase_method in"),
    ])
    def test_an_invalid_value_stops_the_server(self, files, run_main, capsys, line, message):
        write(files["user"], f"[server]\n{line}\n")
        with pytest.raises(SystemExit) as e:
            run_main()
        assert e.value.code == 2
        assert f"{message} {files['user']}" in capsys.readouterr().err

    def test_a_broken_file_stops_the_server(self, files, run_main, capsys):
        write(files["user"], "transport=sse\n")
        with pytest.raises(SystemExit):
            run_main()
        assert f"cannot use {files['user']}: " in capsys.readouterr().err


class TestAllowPasswordEnv:
    """main() reads allow_password_env from the config file: on unless set to false."""

    @pytest.fixture
    def run_main(self, monkeypatch):
        monkeypatch.setattr(mcp_ssh, "allow_password_env", mcp_ssh.allow_password_env)
        monkeypatch.setattr(mcp_ssh, "ssh_key_passphrase_method", mcp_ssh.ssh_key_passphrase_method)
        monkeypatch.setattr(mcp_ssh, "register_custom_tools", lambda: None)
        monkeypatch.setattr(mcp_ssh.mcp, "run", lambda **kwargs: None)
        monkeypatch.setattr(mcp_ssh, "find_config_file", lambda: "config.ini")
        monkeypatch.setattr(sys, "argv", ["safe-ssh-mcp"])

        def run(settings):
            monkeypatch.setattr(mcp_ssh, "load_config", lambda path: settings)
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
        monkeypatch.setattr(mcp_ssh, "ETC_CONFIG_FILE", str(tmp_path / "etc" / "config.ini"))
        monkeypatch.setattr(mcp_ssh, "USER_CONFIG_FILE", str(tmp_path / "home" / "config.ini"))
        monkeypatch.setattr(mcp_ssh, "CUSTOM_TOOLS_DIR", str(tmp_path / "tools.d"))
        monkeypatch.setenv("SAFE_SSH_MCP_LOG_FILE", str(tmp_path / "server.log"))

        def not_installed(name):
            raise mcp_ssh.importlib.metadata.PackageNotFoundError(name)
        monkeypatch.setattr(mcp_ssh.importlib.metadata, "distribution", not_installed)
        return tmp_path

    def test_missing_files(self, epilog):
        text = mcp_ssh.help_epilog()
        assert ("  config        the first of these that exists:\n"
                f"                {epilog / 'etc' / 'config.ini'} (not found)\n"
                f"                {epilog / 'mcp_config.ini'} (not found)\n"
                f"                {epilog / 'home' / 'config.ini'} "
                "(not found: the server creates it, with the defaults commented out)\n"
                "  man pages     not found: see docs below\n") in text
        assert f"custom tools  {epilog / 'tools.d'}/*.toml (not found: no custom tools)" in text
        assert f"log           {epilog / 'server.log'}" in text

    def test_present_files(self, epilog):
        (epilog / "mcp_config.ini").write_text("[server]\n")
        write(epilog / "home" / "config.ini", "[server]\n")
        (epilog / "tools.d").mkdir()
        for name in ("pg.toml", "mysql.toml", "notes.txt"):
            (epilog / "tools.d" / name).write_text("")
        (epilog / "man").mkdir()
        for name in ("README.md", "get_hostname.md"):
            (epilog / "man" / name).write_text("")
        text = mcp_ssh.help_epilog()
        assert f"{epilog / 'etc' / 'config.ini'} (not found)\n" in text
        assert f"{epilog / 'mcp_config.ini'} (read)\n" in text
        assert f"{epilog / 'home' / 'config.ini'} (found, not read)\n" in text
        assert f"man pages     {epilog / 'man'} (2 pages: --man TOOL, MCP resources man://<tool>)" in text
        assert "(2 .toml files)" in text

    def test_names_the_environment_and_the_docs(self, epilog):
        text = mcp_ssh.help_epilog()
        for word in ("SAFE_SSH_PWD*", "password_env", "SSH_KEY_PASSPHRASE", "SAFE_SSH_MCP_LOG_FILE",
                     "SAFE_SSH_MCP_LOG_LEVEL", mcp_ssh.DOCS_URL, mcp_ssh.MAN_URL):
            assert word in text

    def test_help_prints_it_and_creates_nothing(self, epilog, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["safe-ssh-mcp", "--help"])
        with pytest.raises(SystemExit) as exit_info:
            mcp_ssh.main()
        assert exit_info.value.code == 0
        out = capsys.readouterr().out
        assert f"Safe SSH MCP Server {mcp_ssh.server_version()}" in out
        assert out.rstrip().endswith(f"{mcp_ssh.MAN_URL}  one page per tool")
        assert not (epilog / "home").exists()
