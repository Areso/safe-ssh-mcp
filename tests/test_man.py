"""Every built-in tool has a short description and a man page, man/<tool>.md, that starts
with its synopsis."""
import asyncio
import inspect
import os
import sys
from pathlib import PurePosixPath

import pytest
from fastmcp import FastMCP

import mcp_ssh

MAN_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "man")
# The SSH connection parameters every tool takes: man/README.md describes them once
COMMON_PARAMS = ("host", "user", "port", "password_env", "key_path", "timeout", "accept_new_hostkey")
# A description says what the tool does and when to use it; the details go to its man page
DESCRIPTION_MAX_CHARS = 300

TOOLS = {t.name: t for t in asyncio.run(mcp_ssh.mcp.list_tools())}


def synopsis(name):
    params = inspect.signature(getattr(mcp_ssh, name)).parameters.values()
    parts = [p.name if p.default is inspect.Parameter.empty else f"{p.name}={p.default!r}"
             for p in params if p.name not in COMMON_PARAMS]
    return f"{name}({', '.join(parts)})"


def test_man_pages_match_the_tools():
    pages = {f[:-3] for f in os.listdir(MAN_DIR) if f.endswith(".md") and f != "README.md"}
    assert pages == set(TOOLS)


def test_instructions_reach_the_client():
    from fastmcp import Client

    async def initialize():
        async with Client(mcp_ssh.mcp) as client:
            return client.initialize_result.instructions
    assert asyncio.run(initialize()) == mcp_ssh.SERVER_INSTRUCTIONS


def test_instructions_are_short_and_match_the_code():
    text = mcp_ssh.SERVER_INSTRUCTIONS
    # sent with every session: a few lines, not a manual
    assert len(text) <= 600 and text.count("\n") <= 4
    for value in (mcp_ssh.CUSTOM_TOOL_PREFIX, mcp_ssh.CUSTOM_TOOLS_DIR, mcp_ssh.PASSWORD_ENV_PREFIX,
                  mcp_ssh.MAN_PAGE_URL, "man://<tool>", "man://README"):
        assert value in text


def test_man_page_url_points_at_the_man_pages():
    # https://raw.githubusercontent.com/<owner>/<repo>/<branch>/man/<tool>.md -> man/<tool>.md
    assert mcp_ssh.MAN_PAGE_URL.startswith(mcp_ssh.DOCS_URL.replace("github.com", "raw.githubusercontent.com"))
    assert mcp_ssh.MAN_PAGE_URL.endswith("/master/man/<tool>.md")
    for name in [*TOOLS, "README"]:
        assert os.path.isfile(os.path.join(MAN_DIR, f"{name}.md")), name


def test_every_man_page_is_a_resource():
    from fastmcp import Client

    async def read_all():
        async with Client(mcp_ssh.mcp) as client:
            listed = await client.list_resources()
            return listed, {str(r.uri): (await client.read_resource(r.uri))[0].text for r in listed}
    listed, texts = asyncio.run(read_all())
    assert {str(r.uri) for r in listed} == {f"man://{name}" for name in [*TOOLS, "README"]}
    assert {r.mimeType for r in listed} == {"text/markdown"}
    for uri, text in texts.items():
        with open(os.path.join(MAN_DIR, f"{uri.removeprefix('man://')}.md")) as f:
            assert text == f.read(), uri


def test_man_pages_link_nowhere_a_resource_cannot_follow():
    # served as man://<page>, a page has no repository around it: link the other pages of
    # man/ by name, anything else by its full URL
    for file in os.listdir(MAN_DIR):
        with open(os.path.join(MAN_DIR, file)) as f:
            assert "](../" not in f.read(), file


class TestManDir:
    """In a git checkout the man pages are next to mcp_ssh.py; a pip or uvx install has them
    under <prefix>/share/safe-ssh-mcp/man (pyproject.toml, data-files)."""

    @pytest.fixture
    def installed(self, tmp_path, monkeypatch):
        site = tmp_path / "lib" / "site-packages"
        site.mkdir(parents=True)
        monkeypatch.setattr(mcp_ssh, "__file__", str(site / "mcp_ssh.py"))

        class RecordPath(PurePosixPath):
            """A file of the RECORD, relative to site-packages, as importlib.metadata gives it."""
            def locate(self):
                return site / self

        class Dist:
            files = []

        def record(relative):
            Dist.files.append(RecordPath(relative))
        monkeypatch.setattr(mcp_ssh.importlib.metadata, "distribution", lambda name: Dist)
        return tmp_path, record

    def test_checkout(self):
        assert mcp_ssh.man_dir() == MAN_DIR

    def test_install(self, installed):
        prefix, record = installed
        man = prefix / mcp_ssh.MAN_DATA_DIR
        man.mkdir(parents=True)
        (man / "README.md").write_text("# Tool manual\n")
        record("mcp_ssh.py")
        record(f"../../{mcp_ssh.MAN_DATA_DIR}/README.md")
        assert mcp_ssh.man_dir() == str(man)

    def test_not_found(self, installed, monkeypatch):
        def not_installed(name):
            raise mcp_ssh.importlib.metadata.PackageNotFoundError(name)
        assert mcp_ssh.man_dir() is None
        monkeypatch.setattr(mcp_ssh.importlib.metadata, "distribution", not_installed)
        assert mcp_ssh.man_dir() is None
        monkeypatch.setattr(mcp_ssh, "mcp", FastMCP("test"))
        assert mcp_ssh.register_man_resources(None) == []
        assert asyncio.run(mcp_ssh.mcp.list_resources()) == []


class TestManOption:
    """safe-ssh-mcp --man [TOOL]: the man pages of the installed version, for every install
    (uvx too), without the man command (the pages are markdown, not in a MANPATH)."""

    @pytest.fixture
    def run(self, monkeypatch, capsys):
        def never(*args, **kwargs):
            raise AssertionError("--man must not load the config or start the server")
        monkeypatch.setattr(mcp_ssh, "create_user_config", never)
        monkeypatch.setattr(mcp_ssh, "load_config", never)
        monkeypatch.setattr(mcp_ssh.mcp, "run", never)

        def run(*argv):
            monkeypatch.setattr(sys, "argv", ["safe-ssh-mcp", "--man", *argv])
            try:
                mcp_ssh.main()
                code = 0
            except SystemExit as e:
                code = e.code
            out, err = capsys.readouterr()
            return code, out, err
        return run

    def test_lists_the_pages_readme_first(self, run):
        code, out, _ = run()
        assert code == 0
        assert out.splitlines() == ["README", *sorted(TOOLS)]

    @pytest.mark.parametrize("name", ["README", "get_open_files"])
    def test_prints_a_page(self, run, name):
        # not a terminal: printed as is, not through a pager
        code, out, _ = run(name)
        with open(os.path.join(MAN_DIR, f"{name}.md")) as f:
            assert (code, out) == (0, f.read())

    @pytest.mark.parametrize("name", ["nope", "../README", "get_open_files.md", "/etc/passwd", "readme"])
    def test_unknown_page(self, run, name):
        code, out, err = run(name)
        assert (code, out) == (2, "")
        assert f"no man page {name!r}; safe-ssh-mcp --man lists them" in err

    def test_no_man_pages(self, run, monkeypatch):
        monkeypatch.setattr(mcp_ssh, "man_dir", lambda: None)
        code, _, err = run("get_open_files")
        assert code == 2
        assert f"man pages not found in this install; read them at {mcp_ssh.MAN_URL}" in err


@pytest.mark.parametrize("name", sorted(TOOLS))
def test_man_page_starts_with_the_synopsis(name):
    with open(os.path.join(MAN_DIR, f"{name}.md")) as f:
        head = f.read().split("\n")[:3]
    assert head == [f"# {name}", "", f"`{synopsis(name)}`"]


@pytest.mark.parametrize("name", sorted(TOOLS))
def test_description_is_short(name):
    assert len(TOOLS[name].description) <= DESCRIPTION_MAX_CHARS
