#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import inspect
import socket
import configparser
import json
import keyword
import os
import posixpath
import stat
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Optional, Dict, Any, Callable, ContextManager, List, Literal, Tuple, get_args
from contextlib import contextmanager
import signal
import threading
import time
import argparse
import pydoc
import importlib.metadata
import sys
import re
import shlex
import logging
from logging.handlers import RotatingFileHandler
import ipaddress

import paramiko
#pip install mcp
#from mcp.server.fastmcp import FastMCP
#pip install fastmcp
from fastmcp import FastMCP
from fastmcp.resources import FileResource
from pydantic import BeforeValidator


class JSONFormatter(logging.Formatter):
    """Minimal JSON log formatter (no external dependencies)."""

    def format(self, record: logging.LogRecord) -> str:
        log_record = {
            "level": record.levelname,
            "time": self.formatTime(record),
            "message": record.getMessage(),
            "name": record.name,
            "filename": record.filename,
            "lineno": record.lineno,
        }
        if record.exc_info:
            log_record["exception"] = self.formatException(record.exc_info)
        return json.dumps(log_record)

def _setup_dev_logger() -> Optional[logging.Logger]:
    """Use the richer `json-dev-logger` (a dev-only extra) if it is both
    explicitly enabled via SAFE_SSH_MCP_DEV_LOGGER=1 and actually installed.
    Returns None so the caller can fall back to the built-in logger."""
    if os.environ.get("SAFE_SSH_MCP_DEV_LOGGER") != "1":
        return None
    try:
        from py_logger import setup_logger as _dev_setup_logger  # type: ignore
    except ImportError:
        return None
    dev_logger = _dev_setup_logger()
    # Keep only file handlers: json-dev-logger also attaches a StreamHandler,
    # which would corrupt the JSON-RPC stream when running over stdio.
    dev_logger.handlers = [h for h in dev_logger.handlers if isinstance(h, logging.FileHandler)]
    return dev_logger

LOG_DIR_NAME = "safe-ssh-mcp"
LOG_FILE_NAME = "safe-ssh-mcp.log"
# The log is rotated: at most LOG_MAX_BYTES in the current file plus LOG_BACKUP_COUNT old ones
LOG_MAX_BYTES = 5_000_000
LOG_BACKUP_COUNT = 3
# setup_logger() names its handler, to tell it from the handlers others attach to the logger
LOG_HANDLER_NAME = "safe-ssh-mcp"

def default_log_path(
    platform: str = sys.platform,
    environ: Optional[Dict[str, str]] = None,
    home: Optional[str] = None,
) -> str:
    """
    Returns the default log file path: an absolute path in the user's own log directory,
    so it does not depend on the directory the MCP client started the server in.
      Linux and others: $XDG_STATE_HOME/safe-ssh-mcp/ or ~/.local/state/safe-ssh-mcp/
      macOS:            ~/Library/Logs/safe-ssh-mcp/
      Windows:          %LOCALAPPDATA%/safe-ssh-mcp/Logs/
    """
    environ = os.environ if environ is None else environ
    home = os.path.expanduser("~") if home is None else home
    if platform == "darwin":
        log_dir = os.path.join(home, "Library", "Logs", LOG_DIR_NAME)
    elif platform.startswith("win"):
        base = environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
        log_dir = os.path.join(base, LOG_DIR_NAME, "Logs")
    else:
        base = environ.get("XDG_STATE_HOME", "")
        # the XDG spec says a relative path here is invalid and must be ignored
        if not os.path.isabs(base):
            base = os.path.join(home, ".local", "state")
        log_dir = os.path.join(base, LOG_DIR_NAME)
    return os.path.join(log_dir, LOG_FILE_NAME)

def open_log_handler(path: str) -> Optional[logging.Handler]:
    """
    Opens the rotating log file, creating its directory (owner-only) when it is missing.
    Returns None when that fails, after saying why on stderr: a log that cannot be
    written must not stop the server from starting. stderr is safe, stdout carries MCP.
    """
    try:
        log_dir = os.path.dirname(path)
        if log_dir:
            os.makedirs(log_dir, mode=0o700, exist_ok=True)
        return RotatingFileHandler(
            path, mode="a", maxBytes=LOG_MAX_BYTES, backupCount=LOG_BACKUP_COUNT, encoding="utf-8",
        )
    except OSError as e:
        print(
            f"safe-ssh-mcp: cannot write the log file {path!r} ({e}); logging is off. "
            "Set SAFE_SSH_MCP_LOG_FILE to a writable path to turn it on.",
            file=sys.stderr,
        )
        return None

def setup_logger(
    path: Optional[str] = None,
    level: int = logging.INFO,
) -> logging.Logger:
    """Configure a JSON file logger. Path/level are configurable via env vars
    (SAFE_SSH_MCP_LOG_FILE, SAFE_SSH_MCP_LOG_LEVEL); the default path is
    default_log_path() and the default level is INFO.

    By default this uses a dependency-free stdlib logger. Set
    SAFE_SSH_MCP_DEV_LOGGER=1 (with the `dev` extra installed) to opt into the
    richer git-aware `json-dev-logger` instead."""
    dev_logger = _setup_dev_logger()
    if dev_logger is not None:
        dev_logger.propagate = False
        return dev_logger

    path = os.environ.get("SAFE_SSH_MCP_LOG_FILE") or path or default_log_path()
    env_level = os.environ.get("SAFE_SSH_MCP_LOG_LEVEL")
    if env_level:
        level = getattr(logging, env_level.upper(), level)

    logger_c = logging.getLogger("safe-ssh-mcp")
    # Our own handler, not any handler: pytest 9 attaches its capture handlers to every
    # non-propagating logger, and that does not mean this one is set up.
    if not any(h.get_name() == LOG_HANDLER_NAME for h in logger_c.handlers):
        handler = open_log_handler(path)
        if handler is None:
            handler = logging.NullHandler()
        else:
            handler.setFormatter(JSONFormatter())
        handler.set_name(LOG_HANDLER_NAME)
        logger_c.addHandler(handler)
        logger_c.setLevel(level)
    logger_c.propagate = False
    return logger_c


# 0. Init the logger
logger = setup_logger()
logger.debug("Init logger")

DOCS_URL = "https://github.com/Areso/safe-ssh-mcp"
MAN_URL = "https://github.com/Areso/safe-ssh-mcp/tree/master/man"
# A man page as plain markdown, for an agent to fetch; <tool> stands for the tool's name
MAN_PAGE_URL = "https://raw.githubusercontent.com/Areso/safe-ssh-mcp/master/man/<tool>.md"

# Sent to the client once per session (the initialize result); Claude Code puts it into the
# system prompt. What all tools share, so that no tool description repeats it: a few lines.
SERVER_INSTRUCTIONS = f"""\
Read-only diagnostics of Linux hosts over SSH: no built-in tool changes the host. custom_* \
tools are the operator's own commands (TOML files in /etc/safe-ssh-mcp/tools.d: owned by \
root, dirs 755, files 644), not covered by that.
Manual of each tool (output format, limits): resource man://<tool>, or {MAN_PAGE_URL}; \
man://README: parameters every tool shares.
password_env is the NAME of an environment variable of the server that holds the SSH \
password (SAFE_SSH_PWD...), never the password itself."""

# Initialize MCP Server
mcp = FastMCP("SRE Collector", instructions=SERVER_INSTRUCTIONS)
# MCP tool annotation of every built-in tool: it does not change the host. Not set on custom
# tools, whose commands are the operator's and may write.
READ_ONLY = {"readOnlyHint": True}


# The [server] settings and their values when the config file does not set them. The tracked
# mcp_config.ini sets the same values (tests/test_config.py checks it).
CONFIG_DEFAULTS = {
    "transport": "stdio",
    "host": "127.0.0.1",
    "port": "4747",
    "ssh_key_passphrase_method": "ENV_VAR",
    "allow_password_env": "true",
}
TRANSPORTS = ("stdio", "sse", "streamable-http")
# The server reads one config file: the first of config_files() that exists. Only root can
# change the one in /etc, so only it can keep a setting (allow_password_env=false) from the
# agent, which runs as the user. See decision_records/config_sources.md.
ETC_CONFIG_FILE = "/etc/safe-ssh-mcp/config.ini"
USER_CONFIG_FILE = "~/.config/safe-ssh-mcp/config.ini"


class ConfigError(Exception):
    """A config file that cannot be used; the message says why."""


def config_file_path() -> str:
    """mcp_config.ini next to this file: the tracked one in a git clone; a pip or uvx install
    has none."""
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "mcp_config.ini")


def config_files() -> List[str]:
    """The config files the server looks for, in order. /etc only where files have owners
    (not on Windows), as for custom tools."""
    files = [ETC_CONFIG_FILE] if hasattr(os, "geteuid") else []
    return files + [config_file_path(), os.path.expanduser(USER_CONFIG_FILE)]


def find_config_file() -> Optional[str]:
    """The first of config_files() that exists, or None. A broken symlink counts, so that a
    broken file in /etc stops the server instead of letting it read the next one."""
    return next((path for path in config_files() if os.path.lexists(path)), None)


def config_template() -> str:
    """The text of the config file the server creates in ~/.config: every setting commented
    out with its default, so that a default changed by a later version still applies."""
    d = CONFIG_DEFAULTS
    return f"""\
# safe-ssh-mcp settings. The server reads the first of these files that exists:
#   {ETC_CONFIG_FILE} (must be owned by root and writable only by root)
#   mcp_config.ini next to mcp_ssh.py (a git clone)
#   {USER_CONFIG_FILE} (created with this text when none exists)
# A setting that is missing or commented out takes the default shown. safe-ssh-mcp --help
# shows which file is read. Restart the MCP server after a change.

[server]
# stdio, sse or streamable-http; --transport overrides it
#transport={d['transport']}
# The address and port sse and streamable-http listen on; --host and --port override them
#host={d['host']}
#port={d['port']}
# Where the passphrase of the key in key_path comes from: ENV_VAR (the SSH_KEY_PASSPHRASE
# environment variable) or KEYCHAIN (the keys loaded in ssh-agent; key_path is not read)
#ssh_key_passphrase_method={d['ssh_key_passphrase_method']}
# true or false: tools take password_env, the name of an environment variable of this server
# that holds the SSH password and starts with {PASSWORD_ENV_PREFIX}. The password is sent only
# to hosts already in known_hosts. An agent running as you can edit this file: to make false
# stick, set it in {ETC_CONFIG_FILE}.
#allow_password_env={d['allow_password_env']}
"""


def create_user_config() -> Optional[str]:
    """Writes config_template() to USER_CONFIG_FILE, for when no config file exists: a pip or
    uvx install then has a file to edit that upgrades leave alone. Returns its path, or None
    when it cannot be written (the built-in defaults apply)."""
    path = os.path.expanduser(USER_CONFIG_FILE)
    if path.startswith("~"):
        logger.warning(f"no home directory: not creating {USER_CONFIG_FILE}; using the built-in defaults")
        return None
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
    except OSError as e:
        logger.warning(f"cannot create the config file {path}: {e}; using the built-in defaults")
        return None
    try:
        # "x": another server starting at the same time may have just created it
        with open(path, "x", encoding="utf-8") as f:
            f.write(config_template())
    except FileExistsError:
        return path
    except OSError as e:
        logger.warning(f"cannot create the config file {path}: {e}; using the built-in defaults")
        return None
    logger.info(f"created the config file {path}, every setting commented out with its default")
    return path


# Where pyproject.toml's data-files put the man pages, under the install prefix
MAN_DATA_DIR = "share/safe-ssh-mcp/man"


def man_dir() -> Optional[str]:
    """The directory of the man pages: man/ next to this file (a git checkout), else the copy
    a pip or uvx install puts in <prefix>/share/safe-ssh-mcp/man. None if neither is there."""
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "man")
    if os.path.isfile(os.path.join(here, "README.md")):
        return here
    try:
        files = importlib.metadata.distribution("safe-ssh-mcp").files or []
    except importlib.metadata.PackageNotFoundError:
        return None
    for f in files:
        if f.as_posix().endswith(f"{MAN_DATA_DIR}/README.md"):
            return os.path.dirname(os.path.abspath(f.locate()))
    return None


def man_page_names(directory: str) -> List[str]:
    """The pages of directory, README first."""
    return sorted(f[:-3] for f in os.listdir(directory) if f.endswith(".md"))


def register_man_resources(directory: Optional[str]) -> List[str]:
    """Serves each page of directory as the MCP resource man://<page> (man://README is what
    all tools share), so that a client reads the manual of the installed version, offline.
    Returns the page names."""
    if directory is None:
        logger.warning("man pages not found: no man:// resources")
        return []
    names = man_page_names(directory)
    for name in names:
        mcp.add_resource(FileResource(uri=f"man://{name}", name=name, mime_type="text/markdown",
                                      path=Path(directory, f"{name}.md").resolve()))
    return names

register_man_resources(man_dir())


def read_man_page(name: str) -> str:
    """--man: the page of name, or the list of pages when name is empty. Raises ValueError
    with a message for the user when there is no such page."""
    directory = man_dir()
    if directory is None:
        raise ValueError(f"man pages not found in this install; read them at {MAN_URL}")
    names = man_page_names(directory)
    if not name:
        return "\n".join(names) + "\n"
    # only a listed name, so that name cannot be a path
    if name not in names:
        raise ValueError(f"no man page {name!r}; safe-ssh-mcp --man lists them")
    with open(os.path.join(directory, f"{name}.md"), encoding="utf-8") as f:
        return f.read()


def server_version() -> str:
    try:
        return importlib.metadata.version("safe-ssh-mcp")
    except importlib.metadata.PackageNotFoundError:
        return "(version unknown: not installed as a package)"


def help_epilog() -> str:
    """The end of --help: the files and environment variables the server reads, and where
    the docs are. An install from PyPI has only mcp_ssh.py, so this is where a person, or an
    agent with a shell, can find them."""
    used = find_config_file()
    config_lines = []
    for path in config_files():
        if path == used:
            state = "read"
        elif os.path.lexists(path):
            state = "found, not read"
        elif used is None and path == os.path.expanduser(USER_CONFIG_FILE):
            state = "not found: the server creates it, with the defaults commented out"
        else:
            state = "not found"
        config_lines.append(f"                {path} ({state})")
    config_state = "\n".join(config_lines)
    if not hasattr(os, "geteuid"):
        tools_state = "not supported on this platform"
    else:
        try:
            tools_state = f"{sum(f.endswith('.toml') for f in os.listdir(CUSTOM_TOOLS_DIR))} .toml files"
        except FileNotFoundError:
            tools_state = "not found: no custom tools"
        except OSError as e:
            tools_state = f"not readable: {e.strerror}"
    log = os.environ.get("SAFE_SSH_MCP_LOG_FILE") or default_log_path()
    man = man_dir()
    if man is None:
        man_state = "not found: see docs below"
    else:
        man_state = f"{man} ({len(man_page_names(man))} pages: --man TOOL, MCP resources man://<tool>)"
    return f"""files:
  config        the first of these that exists:
{config_state}
  man pages     {man_state}
  custom tools  {CUSTOM_TOOLS_DIR}/*.toml ({tools_state}); loaded only if root alone can change them
  log           {log}

environment:
  SAFE_SSH_PWD*          SSH passwords: tools take the variable's NAME as password_env
  SSH_KEY_PASSPHRASE     passphrase of the key in key_path (ssh_key_passphrase_method=ENV_VAR)
  SAFE_SSH_MCP_LOG_FILE  the log file; SAFE_SSH_MCP_LOG_LEVEL its level (default INFO)

docs:
  {DOCS_URL}  README: means of connection, custom tools
  {MAN_URL}  one page per tool
"""


def load_config(path: Optional[str], trusted_uids: Tuple[int, ...] = (0,)) -> Dict[str, str]:
    """The [server] settings of the config file at path over CONFIG_DEFAULTS (CONFIG_DEFAULTS
    when path is None). Raises ConfigError when the file cannot be read, or, for the file in
    /etc, when someone other than root could change it (checked as custom tools are)."""
    settings = dict(CONFIG_DEFAULTS)
    if path is None:
        return settings
    config = configparser.ConfigParser()
    try:
        if path == ETC_CONFIG_FILE:
            error = untrusted_path_error(os.path.dirname(path), trusted_uids)
            if error:
                raise ConfigError(f"cannot use {path}: {error}")
            text = read_trusted_file(path, trusted_uids).decode("utf-8")
        else:
            with open(path, encoding="utf-8") as f:
                text = f.read()
        config.read_string(text, source=path)
    except (CustomToolsError, OSError, UnicodeDecodeError, configparser.Error) as e:
        raise ConfigError(f"cannot use {path}: {e}") from e
    if "server" in config:
        settings.update(config.items("server"))
    return settings

# ---- SSH helpers ----
SSH_KEY_PASSPHRASE_METHOD_ENV_VAR = "ENV_VAR"
SSH_KEY_PASSPHRASE_METHOD_KEYCHAIN = "KEYCHAIN"
SSH_KEY_PASSPHRASE_METHODS = {
    SSH_KEY_PASSPHRASE_METHOD_ENV_VAR,
    SSH_KEY_PASSPHRASE_METHOD_KEYCHAIN,
}
# main() sets it from the config file; this is the value until then (tests, direct calls)
ssh_key_passphrase_method = CONFIG_DEFAULTS["ssh_key_passphrase_method"]


def get_ssh_auth_options(key_path: Optional[str]) -> Dict[str, Any]:
    """Build Paramiko authentication options from the configured key source."""
    if ssh_key_passphrase_method == SSH_KEY_PASSPHRASE_METHOD_ENV_VAR:
        return {
            "key_filename": key_path,
            "passphrase": os.environ.get("SSH_KEY_PASSPHRASE"),
            "allow_agent": False,
            "look_for_keys": True,
        }

    if ssh_key_passphrase_method == SSH_KEY_PASSPHRASE_METHOD_KEYCHAIN:
        # The key is already unlocked in ssh-agent; do not read key_path directly.
        return {
            "key_filename": None,
            "passphrase": None,
            "allow_agent": True,
            "look_for_keys": False,
        }

    raise ValueError(
        f"Unsupported ssh_key_passphrase_method: {ssh_key_passphrase_method}"
    )


# Tools take password_env, the NAME of an environment variable of this server that holds
# the SSH password, never the password itself: a password the model passes ends up in its
# context, the provider's logs and the client's transcript. allow_password_env in the
# config file turns it off (on when the file or the setting is missing). The password
# goes only to a host whose key is already in known_hosts, and no setting changes that
# (decision_records/password_env.md). Only variables named SAFE_SSH_PWD... can be used, so
# the agent cannot send another secret of the server's environment (AWS_SECRET_ACCESS_KEY,
# SSH_KEY_PASSPHRASE) as a password. main() sets it from the config file.
allow_password_env = CONFIG_DEFAULTS["allow_password_env"] == "true"
PASSWORD_ENV_PREFIX = "SAFE_SSH_PWD"
PASSWORD_ENV_NAME_PATTERN = re.compile(rf"{PASSWORD_ENV_PREFIX}[A-Za-z0-9_]{{0,116}}")
PASSWORD_ENV_DISABLED_ERROR = (
    "password_env is turned off on this server (allow_password_env=false in its config file). "
    "Use key authentication: key_path, or the keys in ssh-agent."
)
PASSWORD_ENV_NAME_ERROR = (
    "Invalid password_env: give the NAME of an environment variable of the MCP server that "
    f"holds the password and starts with {PASSWORD_ENV_PREFIX} (e.g. {PASSWORD_ENV_PREFIX} or "
    f"{PASSWORD_ENV_PREFIX}_PROD; letters, digits and _), never the password itself."
)
PASSWORD_ENV_NEW_HOSTKEY_ERROR = (
    "password_env cannot be used with accept_new_hostkey=True: the password is sent only to a "
    "host whose key is already in known_hosts. Add the host's key to known_hosts first (e.g. "
    "connect once with ssh and check the fingerprint), or use key authentication."
)
PASSWORD_ENV_UNSET_ERROR = (
    "password_env names an environment variable that is not set (or is empty) in the MCP "
    "server's environment. Set it where the server is started (e.g. the env block of the MCP "
    "client's config) and restart the server."
)


def password_from_env(password_env: Any, accept_new_hostkey: bool) -> Tuple[Optional[str], Optional[str]]:
    """Returns (the password that password_env names, None), or (None, an error for the caller)."""
    if password_env is None:
        return None, None
    if not allow_password_env:
        return None, PASSWORD_ENV_DISABLED_ERROR
    if not isinstance(password_env, str) or not PASSWORD_ENV_NAME_PATTERN.fullmatch(password_env):
        return None, PASSWORD_ENV_NAME_ERROR
    if accept_new_hostkey:
        return None, PASSWORD_ENV_NEW_HOSTKEY_ERROR
    password = os.environ.get(password_env)
    if not password:
        return None, PASSWORD_ENV_UNSET_ERROR
    return password, None


# The `timeout` every tool takes, in seconds: it comes from the caller (an LLM), so it is
# checked; 0 would mean no limit at all to GNU timeout.
TIMEOUT_DEFAULT_S = 60
TIMEOUT_MIN_S = 1
TIMEOUT_MAX_S = 360
TIMEOUT_ERROR = f"Invalid timeout: an integer from {TIMEOUT_MIN_S} to {TIMEOUT_MAX_S} (seconds)"

def is_valid_timeout(timeout: Any) -> bool:
    return (isinstance(timeout, int) and not isinstance(timeout, bool)
            and TIMEOUT_MIN_S <= timeout <= TIMEOUT_MAX_S)


def connect_ssh_client(
    client: paramiko.SSHClient,
    host: str,
    user: str,
    port: int,
    password: Optional[str],
    key_path: Optional[str],
    timeout: int,
) -> None:
    """Connect using the configured SSH key passphrase source."""
    client.connect(
        hostname=host,
        port=port,
        username=user,
        password=password,
        timeout=timeout,
        banner_timeout=timeout,
        auth_timeout=timeout,
        **get_ssh_auth_options(key_path),
    )


SSH_POOL: Dict[str, Dict[str, Any]] = {}
pool_lock = threading.Lock()
IDLE_TIMEOUT_SECONDS = 300

shutdown_event = threading.Event()

def _cleanup_idle_connections():
    """Background janitor thread to close stale SSH connections."""
    while not shutdown_event.is_set():
        shutdown_event.wait(60) # Wake up and check every 60 seconds
        if shutdown_event.is_set():
            break
        
        current_time = time.time()
        
        with pool_lock:
            keys_to_delete = []
            for pool_key, data in SSH_POOL.items():
                if current_time - data["last_used"] > IDLE_TIMEOUT_SECONDS:
                    # Connection has been idle too long, close it
                    try:
                        data["client"].close()
                    except Exception:
                        pass # Ignore errors if it's already dead
                    keys_to_delete.append(pool_key)
            
            # Remove closed connections from the pool
            for key in keys_to_delete:
                del SSH_POOL[key]
                logger.info(f"[SSH Pool Janitor] Closed idle connection: {key}")

janitor_thread = threading.Thread(target=_cleanup_idle_connections, daemon=True)
janitor_thread.start()

def shutdown_gracefully(signum, frame):
    logger.info("\n[Shutdown] Received shutdown signal, cleaning up...")
    shutdown_event.set()
    janitor_thread.join(timeout=5)
    for pool_key, data in SSH_POOL.items():
        try:
            data["client"].close()
        except Exception:
            pass
    SSH_POOL.clear()
    sys.exit(0)

signal.signal(signal.SIGTERM, shutdown_gracefully)
signal.signal(signal.SIGINT, shutdown_gracefully)


@contextmanager
def ssh_session(
    host: str,
    user: str,
    port: int = 22,
    password: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> ContextManager[paramiko.SSHClient]:
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(
        paramiko.AutoAddPolicy() if accept_new_hostkey else paramiko.RejectPolicy()
    )

    try:
        connect_ssh_client(client, host, user, port, password, key_path, timeout)
        yield client
    finally:
        client.close()

def get_ssh_client(
    host: str,
    user: str,
    port: int = 22,
    password: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> paramiko.SSHClient:
    """Retrieves an active SSH client from the pool or creates a new one."""
    conn_str = f"{host}:{port}:{user}:{password}:{key_path}:{timeout}:{accept_new_hostkey}"
    conn_hash = hashlib.sha256(conn_str.encode()).hexdigest()[:16]
    pool_key = f"{conn_hash}:{user}@{host}:{port}"
    
    with pool_lock:
        # 1. Check if we already have a connection
        if pool_key in SSH_POOL:
            pool_data = SSH_POOL[pool_key]
            client = pool_data["client"]
            transport = client.get_transport()
            
            # Check if connection is still alive
            if transport is not None and transport.is_active():
                try:
                    # Ping the server
                    transport.send_ignore()
                    # SUCCESS: Update the "last used" timestamp so the janitor leaves it alone
                    pool_data["last_used"] = time.time()
                    return client
                except EOFError:
                    pass
                except Exception:
                    pass
            
            # If dead, clean it up before creating a new one
            client.close()
            del SSH_POOL[pool_key]

        # 2. Create a new connection
        client = paramiko.SSHClient()
        client.load_system_host_keys()
        client.set_missing_host_key_policy(
            paramiko.AutoAddPolicy() if accept_new_hostkey else paramiko.RejectPolicy()
        )

        connect_ssh_client(client, host, user, port, password, key_path, timeout)
        
        # 3. Save to pool WITH the current timestamp
        SSH_POOL[pool_key] = {
            "client": client,
            "last_used": time.time()
        }
        return client

# Runs the command (passed as $0) in bash when the host has it, and in sh otherwise:
# Alpine and other BusyBox systems ship no bash, so tool commands must also work in sh.
SHELL_LAUNCHER = 'exec "$(command -v bash || echo sh)" -c "$0"'

# How a command stopped at the timeout reports back: 124, from GNU timeout or from the
# watchdog in TIMEOUT_SCRIPT. -1 when the remote command left no exit status: GNU timeout
# that had to send KILL (it kills its own process group, itself included), or _run_cmd
# when the output never ended (see there).
TIMEOUT_EXIT_CODES = (124, -1)

# Runs the command ($0) with a time limit of $1 seconds, then stops it AND everything it
# started. GNU timeout does that (it signals the whole process group), so it is used when
# the host has it, with -k 2: without it a command that ignores TERM is never stopped,
# with it GNU timeout sends KILL 2 s later. BusyBox timeout (Alpine)
# signals only the one process it started: the rest of a pipeline (`du | sort`) or
# anything started with `&` lives on, keeps the SSH channel open, and keeps running on
# the host after the tool has returned. Elsewhere the
# command therefore runs in its own session (setsid), and a watchdog stops that session's
# whole process group: TERM at the limit, KILL 2 s later, exit code 124 like GNU timeout.
# The watchdog tells the waiting shell with USR1, so a timeout is not mistaken for a command
# that was killed for another reason. Its own output goes to /dev/null, so it cannot hold
# the channel open, and it is stopped when the command ends first. Without setsid only the
# command's shell can be signalled, as with BusyBox timeout; _run_cmd's read deadline then
# still ends the call. ash's `kill` takes no `--`, hence `kill -TERM -PGID`; `wait` sends
# ash's "Terminated" notice to /dev/null, as it is about the wrapper, not the command.
TIMEOUT_SCRIPT = f"""L={shlex.quote(SHELL_LAUNCHER)}
case "$(timeout --version 2>/dev/null)" in
*'GNU coreutils'*) exec timeout -k 2 "$1"s sh -c "$L" "$0" ;;
esac
g=
command -v setsid >/dev/null 2>&1 && g=-
fired=
trap fired=1 USR1
${{g:+setsid}} sh -c "$L" "$0" & pid=$!
${{g:+setsid}} sh -c 'sleep "$1"; kill -USR1 "$2"; kill -TERM "$3"; sleep 2; kill -KILL "$3"' watchdog "$1" $$ "$g$pid" </dev/null >/dev/null 2>&1 & dog=$!
wait "$pid" 2>/dev/null; rc=$?
if [ -n "$fired" ]; then wait "$pid" 2>/dev/null; exit 124; fi
kill -TERM "$g$dog" 2>/dev/null
exit "$rc\""""

def is_probable_timeout(exit_code: int, elapsed_s: float, timeout_s: int) -> bool:
    """Checks whether the command was most likely killed by the remote `timeout` wrapper:
    it ended with one of the timeout exit codes AND ran for at least the timeout."""
    return exit_code in TIMEOUT_EXIT_CODES and elapsed_s >= timeout_s

def timeout_wrapped(cmd: str, timeout_s: int) -> str:
    """Wraps cmd the way every command is run on the remote host: with a time limit that
    stops the command and everything it started (TIMEOUT_SCRIPT), in bash when the host has
    it and in sh otherwise (SHELL_LAUNCHER). Anything that runs a tool's command must use
    this, or a command that relies on bash (set -o pipefail, read) breaks."""
    return f"sh -c {shlex.quote(TIMEOUT_SCRIPT)} {shlex.quote(cmd)} {int(timeout_s)}"

def _recv_all(recv, ready=None) -> tuple:
    """Collects a channel stream until it ends. Returns (bytes, ended): ended is False when
    a read hit the channel timeout, and the bytes are then what arrived until then. With
    `ready`, only reads what has already arrived and never waits."""
    chunks = []
    try:
        while ready is None or ready():
            chunk = recv(32768)
            if not chunk:
                return b"".join(chunks), True
            chunks.append(chunk)
    except socket.timeout:
        return b"".join(chunks), False
    return b"".join(chunks), False

def _run_cmd(client: paramiko.SSHClient, cmd: str, timeout_s: int = 20) -> Dict[str, Any]:
    channel_timeout_s = 5
    timeout_cmd = timeout_wrapped(cmd, timeout_s)
    started = time.monotonic()
    stdin, stdout, stderr = client.exec_command(timeout_cmd, timeout=timeout_s+channel_timeout_s)
    channel = stdout.channel
    # Read the output BEFORE waiting for the exit status: once the unread output fills the
    # SSH window (about 2 MB) the remote command blocks, and waiting for its exit status
    # first would hang until the timeout and return cut-off output.
    # stderr is read only after stdout has ended: see decision_records/run_cmd_output_reading.md
    # Bytes are collected and decoded once, so a chunk boundary cannot split a character.
    out, ended = _recv_all(channel.recv)
    if ended:
        err, _ = _recv_all(channel.recv_stderr)
        exit_code = channel.recv_exit_status()
    else:
        # The output did not end within timeout_s + channel_timeout_s: something on the host
        # still holds it open after the time limit. Keep what arrived, take only the stderr
        # that is already here (waiting for more would hang again), and give up on the exit
        # status, which would wait forever.
        err, _ = _recv_all(channel.recv_stderr, ready=channel.recv_stderr_ready)
        exit_code = -1
        channel.close()
    result = {
        "command": cmd,
        "exit_code": exit_code,
        "stdout": out.decode(errors="replace").strip(),
        "stderr": err.decode(errors="replace").strip(),
    }
    if not ended or is_probable_timeout(exit_code, time.monotonic() - started, timeout_s):
        result["timed_out"] = True
    if not ended:
        result["output_never_ended"] = True
    return result

# ---- MCP Tool Boilerplate Helper ----

def run_ssh_command(
    host: str,
    user: str,
    cmd_str: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout_s: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
    success_exit_codes: tuple = (0,)
) -> Dict[str, Any]:
    """Helper to run an SSH command and capture generalized return payload/errors."""
    collected_at = datetime.now(timezone.utc).isoformat()
    if not is_valid_timeout(timeout_s):
        return {"ok": False, "error": TIMEOUT_ERROR}
    password, error = password_from_env(password_env, accept_new_hostkey)
    if error:
        return {"ok": False, "error": error}
    
    # 1. Expand the path and validate it BEFORE attempting to connect
    if key_path:
        key_path = os.path.expanduser(key_path)
        if not os.path.isfile(key_path):
            return {
                "ok": False, 
                "error": f"Configuration error: The SSH key file '{key_path}' does not exist."
            }

    try:
        client = get_ssh_client(
            host, user, port, password, key_path, timeout_s, accept_new_hostkey
        )
        result = _run_cmd(client, cmd_str, timeout_s=timeout_s)
        payload = {
            "ok": result["exit_code"] in success_exit_codes,
            "host": host,
            "collected_at_utc": collected_at,
            "data": result,
        }
        if result.get("output_never_ended"):
            payload["error"] = (
                f"The command timed out: its output was still open {timeout_s}s + 5s after it "
                "started, so the server stopped reading. The output shown is what arrived until "
                "then, and some of the command's processes may still be running on the host. "
                "Retry with a larger timeout or a narrower request."
            )
        elif result.get("timed_out"):
            payload["error"] = (
                f"The command probably timed out: it was stopped after the {timeout_s}s timeout "
                f"(exit code {result['exit_code']}). Any output is incomplete. "
                "Retry with a larger timeout or a narrower request."
            )
        return payload
        
    # 2. Provide hyper-specific feedback for authentication failures
    except paramiko.AuthenticationException:
        auth_msg = "Authentication failed. "
        if key_path:
            auth_msg += f"The key at '{key_path}' was rejected. Verify it is correct and unlocked."
        elif password:
            auth_msg += "The password from password_env was rejected."
        else:
            auth_msg += "No valid SSH key or password_env was provided, and the server rejected default keys."
        return {"ok": False, "error": auth_msg}
        
    # 3. Catch specific network/protocol errors for better AI debugging
    except socket.error as e:
        return {"ok": False, "error": f"Network error: Could not connect to {host}:{port}. ({str(e)})"}
    except paramiko.PasswordRequiredException:
        return {
            "ok": False,
            "error": (
                "The SSH key is passphrase-protected. Set SSH_KEY_PASSPHRASE "
                "or set ssh_key_passphrase_method=KEYCHAIN and unlock the key "
                "with ssh-add."
            ),
        }
    except paramiko.SSHException as e:
        return {"ok": False, "error": f"SSH protocol error: {str(e)}"}
    except Exception as e:
        return {"ok": False, "error": f"Unexpected error: {str(e)}"}

# ---- Shared validators ----

# An enum parameter (a closed list of values) is typed Annotated[Literal[...], BeforeValidator(f)].
# The Literal puts the values in the tool schema as an enum, so the model sees them. f is the
# tool's own normalization (lower-casing, or the parameter's normalize_*), run by FastMCP before
# the enum check, so 'HTTPS' works through MCP as it does in a direct call. The tool checks
# again, the same way, for direct calls. See decision_records/case_insensitive_enums.md.

def lowercase_enum_value(value: Any) -> Any:
    """Lower-cases a string for a lower-case enum; anything else is left for the check to reject."""
    return value.lower() if isinstance(value, str) else value

def enum_values(enum_type: Any) -> Tuple[str, ...]:
    """The values of an enum parameter type, Annotated[Literal[...], BeforeValidator(...)]."""
    return get_args(get_args(enum_type)[0])

# Unit spellings accepted in a relative `since`, mapped to one canonical form that both
# systemd (journalctl, coredumpctl) and util-linux (dmesg, last, lastb) parse the same way.
SINCE_UNITS = {
    "s": "s", "sec": "s", "second": "s", "seconds": "s",
    "m": "min", "min": "min", "minute": "min", "minutes": "min",
    "h": "h", "hr": "h", "hour": "h", "hours": "h",
    "d": "d", "day": "d", "days": "d",
    "w": "w", "week": "w", "weeks": "w",
}
SINCE_KEYWORDS = ("now", "today", "yesterday")
# re.ASCII everywhere below: without it \d also matches non-ASCII digits (e.g. Arabic-Indic)
SINCE_RELATIVE_PATTERN = re.compile(r"(-)?\s*(\d{1,6})\s*([a-z]+)(\s+ago)?", re.ASCII)
SINCE_ABSOLUTE_FORMATS = ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d")
SINCE_ERROR = (
    "Invalid value of since. Use a relative time ('30 min ago', '2 hours ago', '-1d'; "
    "units: s, min, h, d, w), a keyword ('today', 'yesterday') or an absolute time in the "
    "remote host's timezone ('YYYY-MM-DD', 'YYYY-MM-DD HH:MM' or 'YYYY-MM-DD HH:MM:SS')."
)

def normalize_since(since: Any) -> Optional[str]:
    """Validates a `since` time spec and returns it in canonical form, or None if invalid.

    Accepts only the subset of the systemd.time syntax that util-linux understands too,
    so the same value works for journalctl, coredumpctl, dmesg, last and lastb:
      - relative: '30 min ago', '2h ago', '-15min'  -> '-30min', '-2h', '-15min'
      - keywords: 'now', 'today', 'yesterday'
      - absolute: 'YYYY-MM-DD', 'YYYY-MM-DD HH:MM', 'YYYY-MM-DD HH:MM:SS'
    The result contains only [0-9a-z:- ] characters, but callers must still shlex.quote it.
    """
    if not isinstance(since, str):
        return None
    value = " ".join(since.strip().lower().split())

    if value in SINCE_KEYWORDS:
        return value

    relative = SINCE_RELATIVE_PATTERN.fullmatch(value)
    if relative:
        minus, amount, unit, ago = relative.groups()
        # Exactly one of the two "in the past" markers: '-5min' or '5 min ago'
        if bool(minus) == bool(ago) or unit not in SINCE_UNITS or int(amount) == 0:
            return None
        return f"-{int(amount)}{SINCE_UNITS[unit]}"

    # strptime alone is too lenient ('2026-1-5' passes), hence the shape check
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}( \d{2}:\d{2}(:\d{2})?)?", value, re.ASCII):
        for fmt in SINCE_ABSOLUTE_FORMATS:
            try:
                datetime.strptime(value, fmt)
                return value
            except ValueError:
                continue
    return None

# Docker's own `--since` forms: a Go duration (h/m/s only) or an RFC 3339 timestamp
DOCKER_SINCE_DURATION_PATTERN = re.compile(r"(?:(\d{1,6})h)?(?:(\d{1,6})m)?(?:(\d{1,6})s)?", re.ASCII)
DOCKER_SINCE_TIMESTAMP_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z?", re.ASCII)
# Go durations have no day/week units, so those are converted to hours
DOCKER_SINCE_UNIT_CONVERSION = {"s": (1, "s"), "min": (1, "m"), "h": (1, "h"), "d": (24, "h"), "w": (168, "h")}
DOCKER_SINCE_ERROR = (
    "Invalid value of since. Use a relative time ('30 min ago', '2 hours ago', '-1d', "
    "or a Go duration like '30m', '1h30m'), or an absolute time in the remote host's "
    "timezone ('YYYY-MM-DD', 'YYYY-MM-DD HH:MM', 'YYYY-MM-DD HH:MM:SS' or "
    "'YYYY-MM-DDTHH:MM:SS'). 'today' and 'yesterday' are not supported for docker."
)

def normalize_since_docker(since: Any) -> Optional[str]:
    """Validates a `since` time spec for `docker logs --since` and returns it in the form
    the docker CLI expects (Go duration or RFC 3339 timestamp), or None if invalid.

    Accepts docker's native forms and the relative/absolute forms of normalize_since,
    so a caller can use the same value as for the journalctl/dmesg tools:
      - Go duration: '30m', '1h30m', '45s'
      - relative:    '30 min ago', '-2h', '1 day ago'  -> '30m', '2h', '24h'
      - absolute:    'YYYY-MM-DD', 'YYYY-MM-DD HH:MM[:SS]', 'YYYY-MM-DDTHH:MM:SS[Z]'
                     -> 'YYYY-MM-DD' or 'YYYY-MM-DDTHH:MM:SS[Z]'
    Keywords ('now', 'today', 'yesterday') have no docker equivalent and are rejected.
    The result contains only [0-9A-Za-z:-] characters, but callers must still shlex.quote it.
    """
    if not isinstance(since, str):
        return None
    value = " ".join(since.strip().split())

    duration = DOCKER_SINCE_DURATION_PATTERN.fullmatch(value.lower())
    if value and duration:
        parts = [(int(amount), unit) for amount, unit in zip(duration.groups(), "hms") if amount is not None]
        if not any(amount for amount, _ in parts):
            return None
        return "".join(f"{amount}{unit}" for amount, unit in parts)

    if DOCKER_SINCE_TIMESTAMP_PATTERN.fullmatch(value.upper()):
        timestamp = value.upper()
        try:
            datetime.strptime(timestamp.rstrip("Z"), "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            return None
        return timestamp

    common = normalize_since(value)
    if common is None or common in SINCE_KEYWORDS:
        return None
    if common.startswith("-"):
        amount, unit = re.fullmatch(r"-(\d+)([a-z]+)", common).groups()
        multiplier, go_unit = DOCKER_SINCE_UNIT_CONVERSION[unit]
        return f"{int(amount) * multiplier}{go_unit}"
    date_part, _, time_part = common.partition(" ")
    if not time_part:
        return date_part
    if len(time_part) == 5:  # HH:MM - docker requires seconds
        time_part += ":00"
    return f"{date_part}T{time_part}"

# Same rule the docker daemon enforces for names; the leading alphanumeric also
# guarantees the value can never be mistaken for a command-line option.
CONTAINER_NAME_PATTERN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{1,254}")
# Short (12 hex chars, as printed by docker ps) up to full (64 hex chars) container ID
CONTAINER_ID_PATTERN = re.compile(r"[0-9a-f]{12,64}")
CONTAINER_ERROR = (
    "Invalid container. Use a container name (ASCII alphanumeric characters, '_', '.', '-', "
    "starting with an alphanumeric one) or a container ID (12 to 64 lowercase hex characters)."
)

def is_valid_container_name(name: Any) -> bool:
    """Checks that the value is a syntactically valid docker container name."""
    return isinstance(name, str) and CONTAINER_NAME_PATTERN.fullmatch(name) is not None

def is_valid_container_id(container_id: Any) -> bool:
    """Checks that the value is a syntactically valid short or full docker container ID."""
    return isinstance(container_id, str) and CONTAINER_ID_PATTERN.fullmatch(container_id) is not None

def is_valid_container_ref(container: Any) -> bool:
    """Checks that the value is either a valid container name or a valid container ID."""
    return is_valid_container_name(container) or is_valid_container_id(container)

IMAGE_ID_PATTERN = re.compile(r"(?:sha256:)?[0-9a-f]{12,64}")
# [registry[:port]/]path[/path...][:tag][@sha256:digest], e.g. nginx, nginx:1.27,
# registry.k8s.io/pause:3.9, localhost:5000/team/app@sha256:<64 hex>.
# The leading alphanumeric guarantees the value can never be mistaken for an option.
IMAGE_NAME_PATTERN = re.compile(
    r"[a-zA-Z0-9][a-zA-Z0-9._-]*(?::[0-9]{1,5})?"      # registry host[:port] or first path component
    r"(?:/[a-z0-9]+(?:[._-]+[a-z0-9]+)*)*"              # /path components
    r"(?::[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127})?"          # :tag
    r"(?:@sha256:[0-9a-f]{64})?"                        # @digest
)
IMAGE_NAME_MAX_LENGTH = 512
IMAGE_ERROR = (
    "Invalid image. Use an image name like 'nginx', 'nginx:1.27', "
    "'registry.example.com:5000/team/app:tag' or 'repo/app@sha256:<64 hex>', "
    "or an image ID (12 to 64 lowercase hex characters, optionally prefixed with 'sha256:')."
)

def is_valid_image_id(image_id: Any) -> bool:
    """Checks that the value is a syntactically valid short or full image ID."""
    return isinstance(image_id, str) and IMAGE_ID_PATTERN.fullmatch(image_id) is not None

def is_valid_image_name(image: Any) -> bool:
    """Checks that the value is a syntactically valid image name: [registry/]path[:tag][@digest]."""
    return (
        isinstance(image, str)
        and len(image) <= IMAGE_NAME_MAX_LENGTH
        and IMAGE_NAME_PATTERN.fullmatch(image) is not None
    )

def is_valid_image_ref(image: Any) -> bool:
    """Checks that the value is either a valid image name or a valid image ID."""
    return is_valid_image_name(image) or is_valid_image_id(image)

# RFC 1123 DNS label: namespaces and container names inside a pod
DNS_LABEL_PATTERN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# RFC 1123 DNS subdomain: names of most kubernetes objects (pods, nodes, deployments, ...)
DNS_SUBDOMAIN_PATTERN = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
K8S_NAMESPACE_ERROR = (
    "Invalid namespace. Only lowercase ASCII alphanumeric characters and '-' are allowed "
    "(max 63, starting and ending with an alphanumeric one)."
)
K8S_CONTAINER_ERROR = (
    "Invalid container name. Only lowercase ASCII alphanumeric characters and '-' are allowed "
    "(max 63, starting and ending with an alphanumeric one)."
)
K8S_NAME_ERROR = (
    "Invalid resource name. Only lowercase ASCII alphanumeric characters, '-' and '.' are allowed "
    "(max 253, starting and ending with an alphanumeric one)."
)

def is_valid_dns_label(value: Any) -> bool:
    """Checks that the value is an RFC 1123 DNS label (kubernetes namespace or container name)."""
    return isinstance(value, str) and DNS_LABEL_PATTERN.fullmatch(value) is not None

def is_valid_dns_subdomain(value: Any) -> bool:
    """Checks that the value is an RFC 1123 DNS subdomain (kubernetes object name)."""
    return isinstance(value, str) and DNS_SUBDOMAIN_PATTERN.fullmatch(value) is not None

# Closed list on purpose: 'secret' and 'configmap' are excluded, since describing
# a configmap prints its data. Maps every accepted spelling to the canonical type.
K8S_DESCRIBE_RESOURCE_TYPES = {
    "pod": ("pods", "po"),
    "node": ("nodes", "no"),
    "namespace": ("namespaces", "ns"),
    "deployment": ("deployments", "deploy"),
    "statefulset": ("statefulsets", "sts"),
    "daemonset": ("daemonsets", "ds"),
    "replicaset": ("replicasets", "rs"),
    "job": ("jobs",),
    "cronjob": ("cronjobs", "cj"),
    "service": ("services", "svc"),
    "endpoints": ("ep",),
    "ingress": ("ingresses", "ing"),
    "networkpolicy": ("networkpolicies", "netpol"),
    "persistentvolumeclaim": ("persistentvolumeclaims", "pvc"),
    "persistentvolume": ("persistentvolumes", "pv"),
    "storageclass": ("storageclasses", "sc"),
    "horizontalpodautoscaler": ("horizontalpodautoscalers", "hpa"),
    "poddisruptionbudget": ("poddisruptionbudgets", "pdb"),
}
K8S_RESOURCE_TYPE_ALIASES = {
    alias: canonical
    for canonical, aliases in K8S_DESCRIBE_RESOURCE_TYPES.items()
    for alias in (canonical, *aliases)
}
K8S_RESOURCE_TYPE_ERROR = (
    "Invalid resource_type, should be one of: " + ", ".join(K8S_DESCRIBE_RESOURCE_TYPES)
)

def normalize_k8s_resource_type(resource_type: Any) -> Optional[str]:
    """Maps a resource type (canonical, plural or short name, any case) from the closed
    list of describable kubernetes resources to its canonical name, or returns None."""
    if not isinstance(resource_type, str):
        return None
    return K8S_RESOURCE_TYPE_ALIASES.get(resource_type.strip().lower())

K8S_SINCE_ERROR = (
    "Invalid value of since. Use a relative time ('30 min ago', '2 hours ago', '-1d', "
    "or a Go duration like '30m', '1h30m') or an absolute UTC time 'YYYY-MM-DDTHH:MM:SSZ'. "
    "Absolute times without the trailing 'Z', 'today' and 'yesterday' are not supported here."
)

def normalize_since_kubernetes(since: Any) -> Optional[str]:
    """Validates a `since` time spec for kubectl logs / crictl logs and returns either
    a Go duration ('30m') or an RFC 3339 UTC timestamp ('2026-11-10T14:00:00Z'), or None.

    Builds on normalize_since_docker, but both tools insist on an explicit timezone in
    absolute times, so only the 'Z' (UTC) form is accepted and dates without a time are not.
    kubectl takes the two kinds through different flags, see is_go_duration.
    """
    value = normalize_since_docker(since)
    if value is None:
        return None
    if is_go_duration(value) or value.endswith("Z"):
        return value
    return None

def is_go_duration(value: Any) -> bool:
    """Checks that the value is a Go duration made of h/m/s parts, like '30m' or '1h30m'."""
    return isinstance(value, str) and value != "" and DOCKER_SINCE_DURATION_PATTERN.fullmatch(value) is not None

# One DNS label; '_' is allowed for names like _dmarc.example.com. The leading
# alphanumeric/underscore guarantees the value can never be mistaken for an option.
HOSTNAME_LABEL = r"[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?"
HOSTNAME_PATTERN = re.compile(rf"{HOSTNAME_LABEL}(?:\.{HOSTNAME_LABEL})*\.?")
HOSTNAME_MAX_LENGTH = 253
DNS_NAME_ERROR = (
    "Invalid name. Use a hostname (ASCII letters, digits, '-', '_' and '.', e.g. 'example.com'; "
    "internationalized names must be given in punycode) or an IPv4/IPv6 address."
)

def is_valid_hostname(name: Any) -> bool:
    """Checks that the value is a syntactically valid ASCII DNS hostname."""
    return (
        isinstance(name, str)
        and len(name.rstrip(".")) <= HOSTNAME_MAX_LENGTH
        and HOSTNAME_PATTERN.fullmatch(name) is not None
    )

def is_valid_ip_address(address: Any) -> bool:
    """Checks that the value is a valid IPv4 or IPv6 address (no zone ID, no netmask)."""
    # The pattern keeps out zone IDs ('fe80::1%eth0'), which ipaddress would accept
    if not isinstance(address, str) or not re.fullmatch(r"[0-9a-fA-F:.]{2,45}", address):
        return False
    try:
        ipaddress.ip_address(address)
    except ValueError:
        return False
    return True

def dns_record_type_before_check(value: Any) -> Any:
    """The BeforeValidator of record_type: the tool's own normalizer (any case, spaces around),
    so 'mx' becomes 'MX'. A value that is not a record type is returned unchanged, for the
    enum check to reject it with the caller's value in the message."""
    normalized = normalize_dns_record_type(value)
    if normalized is None:
        return value
    return normalized

# Closed list on purpose: no ANY (refused by most servers) and no AXFR/IXFR (zone transfers)
DnsRecordType = Annotated[
    Literal["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR", "SRV", "CAA"],
    BeforeValidator(dns_record_type_before_check),
]
DNS_RECORD_TYPES = enum_values(DnsRecordType)
DNS_RECORD_TYPE_ERROR = "Invalid record_type, should be one of: " + ", ".join(DNS_RECORD_TYPES)
DNS_SERVER_ERROR = (
    "Invalid server. Use the IPv4/IPv6 address or the hostname of a DNS server, e.g. '8.8.8.8'."
)

def normalize_dns_record_type(record_type: Any) -> Optional[str]:
    """Maps a DNS record type (any case) from the closed list to its canonical upper-case
    form, or returns None."""
    if not isinstance(record_type, str):
        return None
    value = record_type.strip().upper()
    return value if value in DNS_RECORD_TYPES else None

TCP_TARGET_ERROR = (
    "Invalid target_host. Use a hostname (ASCII letters, digits, '-', '_' and '.') "
    "or an IPv4/IPv6 address."
)
TCP_PORT_ERROR = "Invalid value of target_port, should be Integer from 1 to 65535"
# Seconds nc waits for the connection (per address, if the name resolves to several)
TCP_CONNECT_TIMEOUT_S = 3

def is_valid_tcp_port(port: Any) -> bool:
    """Checks that the value is a TCP port number: an integer from 1 to 65535."""
    return isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535

LINES_MAX = 1000
LINES_ERROR = f"Invalid value of lines, should be Integer from 1 to {LINES_MAX}"

def is_valid_lines(lines: Any) -> bool:
    """Checks that the value is a line count: an integer from 1 to LINES_MAX."""
    # bool is a subclass of int, so True/False must be excluded explicitly
    return isinstance(lines, int) and not isinstance(lines, bool) and 1 <= lines <= LINES_MAX

# Largest PID the Linux kernel can be configured to hand out (PID_MAX_LIMIT, 2^22)
PID_MAX = 4194304
PID_ERROR = f"Invalid value of pid, should be Integer from 1 to {PID_MAX}"

def is_valid_pid(pid: Any) -> bool:
    """Checks that the value is a Linux process ID: an integer from 1 to PID_MAX."""
    return isinstance(pid, int) and not isinstance(pid, bool) and 1 <= pid <= PID_MAX

# Closed list on purpose: 'debug' starts an interactive gdb session and 'dump'
# writes the raw core (process memory, may hold secrets) - neither is diagnostic-safe.
CoredumpCommand = Annotated[Literal["list", "info"], BeforeValidator(lowercase_enum_value)]
COREDUMP_COMMANDS = enum_values(CoredumpCommand)
COREDUMP_COMMAND_ERROR = "Invalid command, should be one of: " + ", ".join(COREDUMP_COMMANDS)

def is_valid_coredump_command(command: Any) -> bool:
    """Checks that the value is one of the coredumpctl commands in the closed list."""
    return isinstance(command, str) and command in COREDUMP_COMMANDS

# systemd's own limit on a unit name (UNIT_NAME_MAX is 256 including the terminator)
SYSTEMD_UNIT_NAME_MAX = 255
SYSTEMD_UNIT_NAME_SHOWN_MAX = 60
SYSTEMD_UNIT_NAME_PATTERN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9.\-_@:]*")
SYSTEMD_UNIT_NAME_RULES = (
    "Allowed: ASCII letters, digits and . - _ @ : , starting with a letter or digit, "
    f"at most {SYSTEMD_UNIT_NAME_MAX} characters (e.g. nginx, sshd.service, user@1000.service)."
)

def systemd_unit_name_error(name: Any, what: str = "daemon") -> Optional[str]:
    """
    Says what is wrong with a systemd unit name, or returns None when it is valid.
    A name may not start with '-' (systemctl would read it as an option, e.g.
    -H user@host), so the units '-.mount' and '-.slice' cannot be asked for.
    what is the argument's name in the messages ("Invalid daemon name", "Invalid service name").
    """
    if not isinstance(name, str):
        return f"Invalid {what} name: it must be a string, got {type(name).__name__}. {SYSTEMD_UNIT_NAME_RULES}"
    if name == "":
        return f"Invalid {what} name: it is empty. {SYSTEMD_UNIT_NAME_RULES}"
    # the name is echoed back cut short, so a huge input does not make a huge error
    shown = repr(name[:SYSTEMD_UNIT_NAME_SHOWN_MAX]) + ("..." if len(name) > SYSTEMD_UNIT_NAME_SHOWN_MAX else "")
    if len(name) > SYSTEMD_UNIT_NAME_MAX:
        return f"Invalid {what} name {shown}: it is {len(name)} characters long. {SYSTEMD_UNIT_NAME_RULES}"
    if not re.fullmatch(r"[a-zA-Z0-9]", name[0]):
        return f"Invalid {what} name {shown}: it starts with {name[0]!r}. {SYSTEMD_UNIT_NAME_RULES}"
    if not SYSTEMD_UNIT_NAME_PATTERN.fullmatch(name):
        bad = sorted(set(re.sub(r"[a-zA-Z0-9.\-_@:]", "", name)))
        return (f"Invalid {what} name {shown}: it contains {', '.join(repr(c) for c in bad)}. "
                f"{SYSTEMD_UNIT_NAME_RULES}")
    return None

# A program name as `command -v` looks it up in PATH: no path (the tool answers "is this
# program installed", not "is there an executable file here"), and no leading '-', which
# `command` would read as its own option and answer "installed" (`command -v -p`)
BINARY_NAME_MAX = 255
BINARY_NAME_SHOWN_MAX = 60
BINARY_NAME_PATTERN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._+-]*")
BINARY_NAME_RULES = (
    "Allowed: ASCII letters, digits and . _ + - , starting with a letter or digit, "
    f"at most {BINARY_NAME_MAX} characters, no path (e.g. nginx, docker-compose, g++, python3.12)."
)

def binary_name_error(name: Any) -> Optional[str]:
    """Says what is wrong with a program name, or returns None when it is valid."""
    if not isinstance(name, str):
        return f"Invalid binary name: it must be a string, got {type(name).__name__}. {BINARY_NAME_RULES}"
    if name == "":
        return f"Invalid binary name: it is empty. {BINARY_NAME_RULES}"
    # the name is echoed back cut short, so a huge input does not make a huge error
    shown = repr(name[:BINARY_NAME_SHOWN_MAX]) + ("..." if len(name) > BINARY_NAME_SHOWN_MAX else "")
    if len(name) > BINARY_NAME_MAX:
        return f"Invalid binary name {shown}: it is {len(name)} characters long. {BINARY_NAME_RULES}"
    if "/" in name:
        return (f"Invalid binary name {shown}: it is a path. Give the program name only; "
                f"it is looked up in the PATH of the SSH session. {BINARY_NAME_RULES}")
    if not re.fullmatch(r"[a-zA-Z0-9]", name[0]):
        return f"Invalid binary name {shown}: it starts with {name[0]!r}. {BINARY_NAME_RULES}"
    if not BINARY_NAME_PATTERN.fullmatch(name):
        bad = sorted(set(re.sub(r"[a-zA-Z0-9._+-]", "", name)))
        return (f"Invalid binary name {shown}: it contains {', '.join(repr(c) for c in bad)}. "
                f"{BINARY_NAME_RULES}")
    return None

# Finds how to become root without a password prompt: nothing when already root, else
# `sudo -n` or `doas -n` (Alpine), whichever the host has. -n makes them fail at once
# instead of waiting for a password. With neither, the command runs as the login user.
AS_ROOT_PREFIX = (
    'AS_ROOT=; if [ "$(id -u)" != 0 ]; then '
    "if command -v sudo >/dev/null 2>&1; then AS_ROOT='sudo -n'; "
    "elif command -v doas >/dev/null 2>&1; then AS_ROOT='doas -n'; fi; fi; "
)

def as_root(cmd: str) -> str:
    """Runs cmd as root on the remote host when the login user is not root, through
    `sudo -n` or `doas -n`. Only for the fixed, read-only commands of the few tools that
    need root (see decision_records/as_root.md); cmd must be a single simple command
    built by the tool, never caller-supplied text.
    """
    return f"{AS_ROOT_PREFIX}$AS_ROOT {cmd}"

# Picks how to call docker: directly when the login user can reach the daemon (root, or a
# member of the docker group - `docker version` asks the daemon, so it proves access),
# otherwise through sudo -n / doas -n. The direct call comes first so that a docker-group
# user without a sudo rule keeps working.
def as_root_or_plain(cmd: str, plain_note: str) -> str:
    """
    Like as_root, but for a command that also works without root, only with less detail:
    if there is no sudo/doas, or it refuses, cmd is run as the login user after a
    plain_note line that says what is missing.
    """
    return (
        f"{AS_ROOT_PREFIX}"
        f"""if [ -n "$AS_ROOT" ] && out=$($AS_ROOT {cmd} 2>/dev/null); then printf '%s\\n' "$out"; """
        f"""else if [ "$(id -u)" != 0 ]; then echo {shlex.quote(plain_note)}; fi; {cmd}; fi"""
    )

def as_root_script_cmd(
    script: str, args: List[str], plain_note: str, answer_exit_codes: Tuple[int, ...] = (0,),
) -> str:
    """
    Runs a fixed script, `sh -c "$S" sh ARGS...`, through sudo -n / doas -n, and as the login
    user after plain_note when that is refused. args must be validated values: they reach the
    script only as its positional arguments, shell-quoted. An exit code of the root run in
    answer_exit_codes is an answer (e.g. "no such process"): it is printed and returned. Any
    other one is taken as a refusal and triggers the plain run.
    """
    run = 'sh -c "$S" sh ' + " ".join(shlex.quote(arg) for arg in args)
    answered = " || ".join(f'[ "$rc" -eq {code} ]' for code in answer_exit_codes)
    return (
        f"S={shlex.quote(script)}; {AS_ROOT_PREFIX}"
        f'if [ -n "$AS_ROOT" ]; then out=$($AS_ROOT {run} 2>/dev/null); rc=$?; '
        f"if {answered}; then "
        """printf '%s\\n' "$out"; exit "$rc"; fi; fi; """
        f"""if [ "$(id -u)" != 0 ]; then echo {shlex.quote(plain_note)}; fi; {run}"""
    )

DOCKER_PREFIX = (
    "if ! command -v docker >/dev/null 2>&1; then "
    "echo 'docker is not installed on this host' >&2; exit 127; fi; "
    "DOCKER=docker; if ! docker version >/dev/null 2>&1; then "
    f"{AS_ROOT_PREFIX}"
    'DOCKER="$AS_ROOT docker"; fi; '
)

def docker_cmd(args: str) -> str:
    """Builds `docker <args>` for the remote host, run as root through sudo -n / doas -n
    when the login user cannot reach the docker daemon (see decision_records/as_root.md).
    args must be the fixed, read-only arguments built by a tool, never caller-supplied text.
    """
    return f"{DOCKER_PREFIX}$DOCKER {args}"

def busybox_fallback(cmd: str, program: str, fallback_cmd: str, output_filter: Optional[str] = None) -> str:
    """Runs cmd; if it fails AND program is the BusyBox one (Alpine), runs fallback_cmd instead.
    BusyBox programs lack many options of their procps / util-linux namesakes.
    A failure on a non-BusyBox host is passed through unchanged: same output on stderr,
    same exit code. cmd must be a single simple command (no pipes).

    output_filter, if given, is a pipeline the output of a successful cmd is piped through;
    it runs after cmd's exit code is checked, so it cannot mask a failure.
    It is not applied to fallback_cmd.
    """
    filter_part = f" | {output_filter}" if output_filter else ""
    return (
        f"out=$({cmd} 2>&1); rc=$?; "
        f"""if [ "$rc" -eq 0 ]; then printf '%s\\n' "$out"{filter_part}; """
        f"elif {program} --help 2>&1 | grep -q BusyBox; then {fallback_cmd}; "
        """else printf '%s\\n' "$out" >&2; exit "$rc"; fi"""
    )

def tail_keeping_header(cmd: str, lines: int) -> str:
    """Pipes cmd through `tail -n lines`, but always keeps its first line (the column header),
    so `lines` counts data rows. The caller must have validated lines with is_valid_lines.

    bash's read takes exactly one line off the pipe and tail gets the rest;
    pipefail keeps cmd's exit code, which tail would otherwise mask.
    """
    return (
        f"set -o pipefail; {cmd} | "
        f"{{ IFS= read -r header && printf '%s\\n' \"$header\"; tail -n {lines}; }}"
    )

# ---- Redaction of secrets in free text ----
# Trade-off, see decision_records/redact_secrets.md: output that can hold secrets (crontabs,
# command lines, config files) is still returned, but values that LOOK like secrets are
# replaced by REDACTED before the result leaves the server, so they reach neither the model
# nor the MCP client's logs. It is pattern-based: a secret in an unusual form is still
# shown, and a harmless value that looks like one is hidden. Tools that use it say so in
# their docstring, and every result they return carries a "redaction" field.

REDACTED = "<redacted>"
# A value: quoted, or up to the next space, quote or ';' (a shell command separator, and
# the field separator of connection strings: Password=x;Database=app). Never one that is
# already redacted, so that a value matched by two rules is replaced (and counted) once;
# never one that starts with '-', so that `--token --verbose` keeps --verbose.
_SECRET_VALUE = r"""(?!<redacted>)(?!-)(?:"[^"\n]*"|'[^'\n]*'|[^\s'";]+)"""
# no bare "pass": it would also catch bypass, passthrough, ...; db_pass is the common exception
_SECRET_WORDS = r"(?:password|passwd|passphrase|db_pass|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|credentials?)"
# Names that end in _KEY / _PWD / _PAT (STRIPE_KEY, MYSQL_PWD, GITHUB_PAT) hold secrets too,
# except these _KEY names, which are not secrets. PWD without a prefix is the working directory.
_NOT_SECRET_KEYS = r"(?:public|primary|foreign|unique|sort|partition|routing|cache|lookup)_key"
# Tokens recognised by their prefix wherever they appear; the prefix is kept, so the kind
# of token stays visible: Stripe live keys, GitHub tokens, Slack bot tokens, AWS access key IDs
_SECRET_SUFFIX_NAME = rf"(?![A-Za-z0-9_.]*?(?<![A-Za-z0-9]){_NOT_SECRET_KEYS}\b)[A-Za-z0-9_.]*_(?:key|pwd|pat)"
_TOKEN_PREFIXES = r"(?:sk_live_|ghp_|xoxb-|AKIA)"
_TOKEN_BODY = r"(?:(?<=sk_live_)[A-Za-z0-9]{10,}|(?<=ghp_)[A-Za-z0-9]{30,}|(?<=xoxb-)[A-Za-z0-9-]{10,}|(?<=AKIA)[A-Z0-9]{16})"
_TOKEN_PREFIX_RULE = rf"(?P<k>\b{_TOKEN_PREFIXES})(?P<v>{_TOKEN_BODY})\b"
# Each pattern has a group k (kept), a group v (replaced) and, optionally, a group s (kept).
# The order matters: a narrow rule runs before the broad one that would match the same text.
# Between a name and its value only spaces and tabs ([ \t]), never a newline: an empty value
# (Master_SSL_Key: in SHOW REPLICA STATUS, Environment=API_TOKEN=) must not take the start of
# the next line as its value.
# A string literal in SQL: '...' (with '' or \' inside), E'...' and $tag$...$tag$ (PostgreSQL),
# "..." (MySQL). One cut off before its closing quote (a query shown as its first 200
# characters) ends at the end of the line.
_SQL_LITERAL = r"""(?:E?'(?:[^'\\\n]|''|\\.)*(?:'|$)|"(?:[^"\\\n]|""|\\.)*(?:"|$)|\$(?P<tag>\w*)\$.*?(?:\$(?P=tag)\$|$))"""
SECRET_PATTERNS = tuple(re.compile(pattern, flags) for pattern, flags in (
    # PEM private keys, whole block
    (r"(?P<k>-----BEGIN [A-Z ]*PRIVATE KEY-----)(?P<v>.*?)(?P<s>-----END [A-Z ]*PRIVATE KEY-----)", re.DOTALL),
    # scheme://user:password@host, and scheme://:password@host (Redis has no user)
    (r"(?P<k>\b[a-z][a-z0-9+.-]*://[^\s/:@'\"]*:)(?P<v>(?!<redacted>)[^\s@/'\"]+)(?=@)", re.IGNORECASE),
    # Authorization: Bearer xyz / Basic xyz / xyz
    (r"(?P<k>\bAuthorization:[ \t]*(?:(?:Bearer|Basic|Token|Digest)[ \t]+)?)(?P<v>(?!<redacted>)[^\s'\"]+)", re.IGNORECASE),
    (r"(?P<k>\bBearer[ \t]+)(?P<v>[A-Za-z0-9._~+/=-]{8,})", 0),
    # --password=x, --password x, --api-key x, --db-password x, --client-secret x, ...
    # (nothing may follow the word: --password-stdin and --password-file take no secret)
    (rf"(?P<k>--[A-Za-z0-9_-]*{_SECRET_WORDS}(?:=|[ \t]+))(?P<v>{_SECRET_VALUE})", re.IGNORECASE),
    # mysql -pSECRET (the password is attached to -p; -p alone prompts, -P is the port)
    (r"(?P<k>\b(?:mysql|mysqldump|mysqladmin|mysqlcheck|mysqlimport|mariadb|mariadb-dump|mariadb-admin)\b"
     r"[^\n|;&]*?\s-p)(?P<v>(?!<redacted>)(?:\"[^\"\n]*\"|'[^'\n]*'|[^\s'\"]+))", 0),
    # sshpass -p SECRET
    (rf"(?P<k>\bsshpass[ \t]+-p[ \t]*)(?P<v>{_SECRET_VALUE})", 0),
    # curl -u user:password / --user user:password
    (r"(?P<k>\s(?:-u|--user)[ \t]*[^\s:'\"]+:)(?P<v>(?!<redacted>)[^\s'\"]+)", 0),
    # Passwords in SQL statements, as a database shows them in its session list or its log
    # (PostgreSQL logs a failed statement; MariaDB shows them in the processlist). Before the
    # name=value rules below: in SET PASSWORD = PASSWORD('x') they would take "PASSWORD(" for
    # the value and leave the literal.
    # ALTER ROLE app PASSWORD 'x', CREATE USER MAPPING ... (password 'x')
    (rf"(?P<k>\bPASSWORD[ \t]+)(?P<v>{_SQL_LITERAL})", re.IGNORECASE | re.MULTILINE),
    # CREATE / ALTER USER ... IDENTIFIED BY 'x', IDENTIFIED WITH mysql_native_password BY 'x'
    (rf"(?P<k>\bIDENTIFIED(?:[ \t]+WITH[ \t]+\S+)?[ \t]+BY[ \t]+)(?P<v>{_SQL_LITERAL})", re.IGNORECASE | re.MULTILINE),
    # SET PASSWORD [FOR user] = 'x', and = PASSWORD('x') (the whole call is the value)
    (rf"(?P<k>\bSET[ \t]+PASSWORD(?:[ \t]+FOR[ \t]+\S+)?[ \t]*=[ \t]*)"
     rf"(?P<v>(?P<fn>(?:OLD_)?PASSWORD[ \t]*\([ \t]*)?{_SQL_LITERAL}(?(fn)[ \t]*\)))", re.IGNORECASE | re.MULTILINE),
    # STRIPE_KEY=x, MYSQL_PWD=x, GITHUB_PAT=x, but not PRIMARY_KEY=x
    (rf"(?P<k>\b{_SECRET_SUFFIX_NAME}[\"']?[ \t]*[=:][ \t]*)(?P<v>{_SECRET_VALUE})", re.IGNORECASE),
    # DB_PASSWORD=x, export API_TOKEN=x, password: x, "secret": "x"
    (rf"(?P<k>\b[A-Za-z0-9_.-]*{_SECRET_WORDS}[A-Za-z0-9_.-]*[\"']?[ \t]*[=:][ \t]*)(?P<v>{_SECRET_VALUE})", re.IGNORECASE),
    # sk_live_..., ghp_..., xoxb-..., AKIA... anywhere, by the token's own prefix. Last, so that
    # a token already replaced as the value of an assignment is not counted twice.
    (_TOKEN_PREFIX_RULE, 0),
))
# Unit files quote a whole assignment: Environment="DB_PASSWORD=a b" MODE=prod. There the
# value runs to the closing quote, spaces included. Only for systemd output: in a shell line
# ("sh -c 'DB_PASS=x ./run'") the same rule would also hide the command after the value.
SYSTEMD_SECRET_PATTERNS = (re.compile(
    rf"(?P<k>(?P<q>[\"'])(?:[A-Za-z0-9_.-]*{_SECRET_WORDS}[A-Za-z0-9_.-]*|{_SECRET_SUFFIX_NAME})=)(?P<v>(?!<redacted>)[^\"'\n]+)(?=(?P=q))",
    re.IGNORECASE),) + SECRET_PATTERNS
# Mount options (fstab, mount.cifs) are comma-separated: a value ends at the next single
# comma, so the options after it stay visible (mount.cifs writes a comma inside a password
# as ",,"). cifs takes the password as password=, password2=, pass= or after a % in
# user=name%password. credentials= is a file path, hidden all the same (the broad rule
# would hide it, and the options after it). See decision_records/redact_mount_options.md.
_MOUNT_OPTION_VALUE = r"(?!<redacted>)(?:[^\s,]|,,)+"
MOUNT_SECRET_PATTERNS = tuple(re.compile(pattern, re.IGNORECASE) for pattern in (
    rf"(?P<k>(?<![^\s,])(?:password2?|passwd|pass|credentials?)=)(?P<v>{_MOUNT_OPTION_VALUE})",
    rf"(?P<k>(?<![^\s,])user(?:name)?=[^\s,%]*%)(?P<v>{_MOUNT_OPTION_VALUE})",
)) + SECRET_PATTERNS
# Lockfiles (get_lockfiles with include_contents) are read by programs, and the general rules
# would corrupt them: secretstorage==3.3.3, tokenizers==0.15.0 and "js-tokens": { look like a
# secret name with a value. So they get only rules for credentials in URLs, where a
# requirements*.txt keeps them (--index-url https://user:token@host, git+https://token@host,
# ...whl?private_token=x), and the token prefixes. A ${VAR} placeholder, filled in by pip from the environment, is not
# a secret and stays visible. See decision_records/redact_lockfiles.md.
_URL_PLACEHOLDER = r"\$\{[A-Za-z0-9_]+\}(?=@)"
LOCKFILE_SECRET_PATTERNS = tuple(re.compile(pattern, re.IGNORECASE) for pattern in (
    # scheme://user:password@host
    rf"(?P<k>\b[a-z][a-z0-9+.-]*://[^\s/:@'\"]*:)(?P<v>(?!<redacted>)(?!{_URL_PLACEHOLDER})[^\s@/'\"]+)(?=@)",
    # http(s)://token@host, git+https://token@host: there a user name alone is a token
    # (in ssh://git@host it is a plain user name, and stays)
    rf"(?P<k>\b(?:[a-z][a-z0-9.-]*\+)?https?://)(?P<v>(?!<redacted>)(?!{_URL_PLACEHOLDER})[^\s/:@'\"]+)(?=@)",
    # a token as a query parameter of a URL: ?private_token=x, &X-Amz-Signature=x, &sig=x (Azure
    # SAS). Only the value; ?branch=, ?rev=, ?tag= and #integrity stay. Lockfiles have ? and &
    # only in URLs, and a package line never has one before a name (tokenizers==0.15.0 stays).
    rf"(?P<k>[?&](?:[A-Za-z0-9_.-]*{_SECRET_WORDS}[A-Za-z0-9_.-]*|[A-Za-z0-9_.-]*signature|sig|auth)=)"
    rf"(?P<v>(?!<redacted>)(?!\$\{{)[^&#\s'\"]+)",
)) + (re.compile(_TOKEN_PREFIX_RULE),)
REDACTION_NOTE = (
    f"Values that look like secrets (passwords, tokens, keys, credentials in URLs) were replaced "
    f"with '{REDACTED}'. Redaction is pattern-based: a secret written in an unusual form may "
    f"still be shown, and a harmless value that looks like a secret may be hidden."
)

def redact_secrets(text: str, patterns: Tuple[re.Pattern, ...] = SECRET_PATTERNS) -> Tuple[str, int]:
    """Replaces values that look like secrets in free text by REDACTED. Returns the text and
    how many values were replaced. See SECRET_PATTERNS for what is caught."""
    count = 0
    for pattern in patterns:
        text, n = pattern.subn(lambda m: m.group("k") + REDACTED + (m.groupdict().get("s") or ""), text)
        count += n
    return text, count

def redact_secrets_in_result(result: Dict[str, Any],
                             patterns: Tuple[re.Pattern, ...] = SECRET_PATTERNS,
                             redactor: Optional[Callable[[str], Tuple[str, int]]] = None) -> Dict[str, Any]:
    """Redacts the stdout and stderr of a run_ssh_command result in place and adds a
    "redaction" field with the number of values replaced and REDACTION_NOTE. A result
    without output (validation or connection error) is returned unchanged. redactor, when
    given, is used instead of redact_secrets with patterns (e.g. redact_k8s_describe)."""
    if redactor is None:
        redactor = lambda text: redact_secrets(text, patterns)
    data = result.get("data")
    if not isinstance(data, dict):
        return result
    replaced = 0
    for stream in ("stdout", "stderr"):
        if isinstance(data.get(stream), str):
            data[stream], n = redactor(data[stream])
            replaced += n
    result["redaction"] = {"replaced": replaced, "note": REDACTION_NOTE}
    return result

# kubectl describe prints the environment of each container as an indented block:
#     Environment:
#       DB_PASSWORD:   s3cret
#       TLS_KEY:       line 1
#                      line 2                 <- a multi-line value goes on, indented deeper
#       API_TOKEN:     <set to the key 'token' in secret 'db'>  Optional: false
#       POD_IP:         (v1:status.podIP)
# Every literal value is replaced, as the crictl inspect tools do: a variable's name does not
# tell whether its value is a secret (MODE=x). References to a secret, a config map or a field
# hold no value and say where it comes from, so they are kept. The rest of the output goes
# through SECRET_PATTERNS (Command, Args). See decision_records/get_kubectl_describe_pod.md.
_K8S_ENV_HEADER = re.compile(r"^(?P<i>[ \t]*)Environment:[ \t]*$")
_K8S_ENV_ENTRY = re.compile(r"^(?P<k>(?P<i>[ \t]+)[A-Za-z_][A-Za-z0-9_.-]*:[ \t]+)(?P<v>\S.*)$")
_K8S_ENV_REFERENCE = re.compile(
    r"^<set to the key '[^']*' (?:in secret|of config map) '[^']*'>(?:\s+Optional: (?:true|false))?$"
    r"|^\([a-z0-9]+:[^)]*\)$"                 # fieldRef: (v1:status.podIP)
    r"|\((?:limits|requests)\.[A-Za-z0-9.-]+\)$")  # resourceFieldRef: node allocatable (limits.cpu)

def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))

def redact_k8s_describe(text: str) -> Tuple[str, int]:
    """Redacts kubectl describe output: every literal value in an Environment: block (with
    the continuation lines of a multi-line value), then SECRET_PATTERNS on the other lines.
    Returns the text and how many values were replaced."""
    lines, out, other, count, i = text.split("\n"), [], [], 0, 0
    def flush_other():
        nonlocal count
        if other:
            redacted, n = redact_secrets("\n".join(other))
            out.append(redacted)
            count += n
            other.clear()
    while i < len(lines):
        header = _K8S_ENV_HEADER.match(lines[i])
        other.append(lines[i])
        i += 1
        if not header:
            continue
        flush_other()
        entry_indent, hiding = None, False
        while i < len(lines) and lines[i].strip() and _indent(lines[i]) > len(header["i"]):
            line, entry = lines[i], _K8S_ENV_ENTRY.match(lines[i])
            if entry and entry_indent in (None, len(entry["i"])):
                entry_indent = len(entry["i"])
                hiding = entry["v"] != REDACTED and not _K8S_ENV_REFERENCE.search(entry["v"].strip())
                out.append(entry["k"] + REDACTED if hiding else line)
                count += hiding
            elif entry_indent is not None and _indent(line) > entry_indent:
                if not hiding:  # a continuation line: dropped with the value it belongs to
                    out.append(line)
            else:
                break
            i += 1
    flush_other()
    return "\n".join(out), count

## == START OF TOOLS == ##

DISK_FREE_CMD = "df -h"

@mcp.tool(annotations=READ_ONLY)
def get_disk_free(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Disk space per filesystem (df -h).
    """
    return run_ssh_command(host, user, DISK_FREE_CMD, port, password_env, key_path, timeout, accept_new_hostkey)

INODE_USAGE_CMD = "df -i"

@mcp.tool(annotations=READ_ONLY)
def get_inode_usage(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Inode usage per filesystem (df -i).
    """
    return run_ssh_command(host, user, INODE_USAGE_CMD, port, password_env, key_path, timeout, accept_new_hostkey)

# Shell metacharacters rejected in the paths and the grep filter that get_disk_usage,
# get_list_of_files, get_list_of_files_with_filter and get_lockfiles take
# (see decision_records/input_validation.md). The values are also
# shell-quoted; this keeps out values that only make sense as shell code.
FORBIDDEN_CHARS = r'[|&;<>()$`{}]'

@mcp.tool(annotations=READ_ONLY)
def get_disk_usage(
    host: str,
    user: str,
    abs_path: str = "/",
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    The 20 largest entries directly under abs_path, with their size (du -sh).
    """
    if not isinstance(abs_path, str):
        return {"ok": False, "error": "Path must be a string"}

    if os.name != 'nt':  # Skip local path validation on Windows (wrong for remote Linux)
        abs_path = os.path.normpath(abs_path)
        if not os.path.isabs(abs_path):
            return {"ok": False, "error": "Path must be absolute"}

    if re.search(FORBIDDEN_CHARS, abs_path):
        return {"ok": False, "error": "Path contains forbidden characters |&;<>()$`{}"}

    quoted_path = shlex.quote(abs_path)
    cmd = f"find {quoted_path} -mindepth 1 -maxdepth 1 -exec du -sh -- {{}} + 2>/dev/null | sort -rh | head -n 20"
    result = run_ssh_command(
        host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey, 
        success_exit_codes=(0, 1) # du may return 1 on partial permission denied
    )
    if result["ok"]:
        result["path"] = abs_path
    return result

@mcp.tool(annotations=READ_ONLY)
def get_list_of_files(
    host: str,
    user: str,
    abs_path: str = "/",
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Lists a directory (ls -lah abs_path).
    """
    if not isinstance(abs_path, str):
        logger.error(f"get_list_of_files tool: Path must be string")
        return {"ok": False, "error": "Path must be a string"}

    if os.name != 'nt':  # Skip local path validation on Windows (wrong for remote Linux)
        abs_path = os.path.normpath(abs_path)
        if not os.path.isabs(abs_path):
            logger.error(f"get_list_of_files tool: Path must be absolute")
            return {"ok": False, "error": "Path must be absolute"}

    if re.search(FORBIDDEN_CHARS, abs_path):
        logger.error(f"get_list_of_files tool: Filter contains forbidden characters |&;<>()$`")
        return {"ok": False, "error": "Path contains forbidden characters |&;<>()$`{}"}

    quoted_path = shlex.quote(abs_path)
    cmd = f"ls {quoted_path} -lah"
    result = run_ssh_command(
        host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey, 
        success_exit_codes=(0, 1) # du may return 1 on partial permission denied
    )
    if result["ok"]:
        result["path"] = abs_path
    return result

@mcp.tool(annotations=READ_ONLY)
def get_list_of_files_with_filter(
    host: str,
    user: str,
    abs_path: str = "/",
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    filter: str = "",
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Lists a directory (ls -lah abs_path), keeping the lines that match filter (grep).
    """
    if not isinstance(abs_path, str):
        logger.error(f"get_list_of_files_with_filter tool: Path must be string")
        return {"ok": False, "error": "Path must be a string"}
    if os.name != 'nt':  # Skip local path validation on Windows (wrong for remote Linux)
        abs_path = os.path.normpath(abs_path)
        if not os.path.isabs(abs_path):
            logger.error(f"get_list_of_files_with_filter tool: Path must be absolute")
            return {"ok": False, "error": "Path must be absolute"}

    if re.search(FORBIDDEN_CHARS, abs_path):
        logger.error(f"get_list_of_files_with_filter tool:Path contains forbidden characters |&;<>()$`")
        return {"ok": False, "error": "Path contains forbidden characters |&;<>()$`{}"}
    quoted_path = shlex.quote(abs_path)

    if not isinstance(filter, str):
        logger.error(f"get_list_of_files_with_filter tool: Filter must be string")
        return {"ok": False, "error": "Filter must be a string"}
    if re.search(FORBIDDEN_CHARS, filter):
        logger.error(f"get_list_of_files_with_filter tool: Filter contains forbidden characters |&;<>()$`")
        return {"ok": False, "error": "Filter contains forbidden characters |&;<>()$`{}"}
    quoted_filter = shlex.quote(filter)

    # -e: the filter is always the pattern, even when it starts with "-" (otherwise
    # grep reads it as options, e.g. -r, and prints file contents)
    cmd = f"ls {quoted_path} -lah | grep -e {quoted_filter} "
    result = run_ssh_command(
        host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey,
        success_exit_codes=(0, 1) # du may return 1 on partial permission denied
    )
    if result["ok"]:
        result["path"] = abs_path
    return result

LOCKFILE_NAMES = (
    "composer.lock",                                                  # PHP
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml",               # Node.js
    "requirements*.txt", "poetry.lock", "uv.lock", "Pipfile.lock",    # Python
    "Gemfile.lock",                                                   # Ruby
    "go.sum",                                                         # Go
    "Cargo.lock",                                                     # Rust
)
LOCKFILE_PRUNED_DIRS = ("node_modules", "vendor", ".git", "venv", ".venv")
LOCKFILE_MAX_FILES_WITH_CONTENTS = 20
# A file is returned whole or not at all: a lockfile cut in the middle cannot be parsed.
LOCKFILE_MAX_BYTES_PER_FILE = 5_000_000
LOCKFILE_MAX_BYTES_TOTAL = 10_000_000

@mcp.tool(annotations=READ_ONLY)
def get_lockfiles(
    host: str,
    user: str,
    abs_paths: List[str],
    include_contents: bool = False,
    max_depth: int = 4,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Finds dependency lockfiles (composer.lock, package-lock.json, poetry.lock, go.sum,
    Cargo.lock, ...) under abs_paths, with sizes. include_contents=True prints them, with
    credentials in URLs and tokens redacted; call without it first: they can be MBs.
    """
    MAX_PATHS = 10

    if not isinstance(abs_paths, list) or not abs_paths:
        return {"ok": False, "error": "abs_paths must be a non-empty list of absolute paths"}
    if len(abs_paths) > MAX_PATHS:
        return {"ok": False, "error": f"At most {MAX_PATHS} paths are allowed"}
    if not isinstance(include_contents, bool):
        return {"ok": False, "error": "Invalid value of include_contents, should be Boolean"}
    if not isinstance(max_depth, int) or isinstance(max_depth, bool) or not (1 <= max_depth <= 10):
        return {"ok": False, "error": "Invalid value of max_depth, should be Integer from 1 to 10"}

    normalized_paths = []
    for abs_path in abs_paths:
        if not isinstance(abs_path, str):
            logger.error(f"get_lockfiles tool: Path must be string")
            return {"ok": False, "error": "Path must be a string"}
        if os.name != 'nt':  # Skip local path validation on Windows (wrong for remote Linux)
            abs_path = os.path.normpath(abs_path)
            if not os.path.isabs(abs_path):
                logger.error(f"get_lockfiles tool: Path must be absolute")
                return {"ok": False, "error": f"Path must be absolute: {abs_path}"}
        if re.search(FORBIDDEN_CHARS, abs_path):
            logger.error(f"get_lockfiles tool: Path contains forbidden characters |&;<>()$`{{}}")
            return {"ok": False, "error": "Path contains forbidden characters |&;<>()$`{}"}
        normalized_paths.append(abs_path)

    quoted_paths = " ".join(shlex.quote(p) for p in normalized_paths)
    find_cmd = (
        f"find {quoted_paths} -maxdepth {max_depth} "
        f"\\( {' -o '.join(f'-name {d}' for d in LOCKFILE_PRUNED_DIRS)} \\) -prune -o "
        f"-type f \\( {' -o '.join(f'-name {shlex.quote(n)}' for n in LOCKFILE_NAMES)} \\)"
    )
    if include_contents:
        cmd = (
            f"{find_cmd} -print 2>/dev/null | head -n {LOCKFILE_MAX_FILES_WITH_CONTENTS} | "
            "{ total=0; while IFS= read -r f; do "
            'if [ ! -r "$f" ]; then echo "===== $f (skipped: not readable) ====="; continue; fi; '
            'size=$(( $(wc -c < "$f") )); '
            f'if [ "$size" -gt {LOCKFILE_MAX_BYTES_PER_FILE} ]; then '
            f'echo "===== $f (skipped: $size bytes, over the {LOCKFILE_MAX_BYTES_PER_FILE} byte per-file limit) ====="; '
            f'elif [ $((total + size)) -gt {LOCKFILE_MAX_BYTES_TOTAL} ]; then '
            f'echo "===== $f (skipped: $size bytes, would exceed the {LOCKFILE_MAX_BYTES_TOTAL} byte total limit) ====="; '
            'else total=$((total + size)); echo "===== $f ($size bytes) ====="; cat "$f"; echo; fi; '
            "done; }"
        )
    else:
        # busybox find has no -printf, so ls -l for size and mtime
        cmd = f"{find_cmd} -exec ls -l {{}} + 2>/dev/null"
    result = run_ssh_command(
        host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey,
        success_exit_codes=(0, 1) # find returns 1 on partial permission denied
    )
    if include_contents:
        result = redact_secrets_in_result(result, LOCKFILE_SECRET_PATTERNS)
    if result["ok"]:
        result["paths"] = normalized_paths
    return result

@mcp.tool(annotations=READ_ONLY)
def get_is_installed(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    binary: str = "ls",
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Whether a program is in the PATH of the SSH session (command -v binary).
    """
    error = binary_name_error(binary)
    if error:
        return {"ok": False, "error": error}
    quoted_binary = shlex.quote(binary)

    cmd = f"if command -v {quoted_binary} >/dev/null 2>&1; then echo 'installed'; else echo 'not installed'; fi"
    logger.info(cmd)
    return run_ssh_command(
        host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey
    )

# The source package columns are there because Debian/Ubuntu security data is keyed by
# source package (openssh, not openssh-server).
DPKG_FORMAT = (
    r"${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\t${source:Package}\t${source:Version}\n"
)
# A bare `dpkg-query -W` also lists removed packages whose config files are left behind
# (state 'rc'), looking just like installed ones. The second character of the status
# abbreviation is the package state: keep only 'i' (installed), so 'ii' and 'hi' (held) stay,
# 'rc' (config-files), 'iH' (half-installed) and 'iU' (unpacked) go.
DPKG_INSTALLED_FILTER = r"""awk -F'\t' 'substr($4, 2, 1) == "i"'"""
DPKG_LIST_INSTALLED = f"dpkg-query -W -f='{DPKG_FORMAT}' | {DPKG_INSTALLED_FILTER}"
DPKG_HEADER = "# dpkg, tab-separated: package version architecture status source_package source_version"

# `apk info -v` prints only name-version. The installed database also has the origin (the
# source package Alpine security data is keyed by: libcrypto3 -> openssl), one record per
# package, records separated by an empty line, each line 'X:value' (P name, V version,
# A architecture, o origin). The file lists in it (F:, R:, Z: lines) are skipped.
APK_DB_PATH = "/lib/apk/db/installed"
APK_DB_TO_TSV = (
    """awk '/^P:/ {p = substr($0, 3)} /^V:/ {v = substr($0, 3)} /^A:/ {a = substr($0, 3)} """
    """/^o:/ {o = substr($0, 3)} """
    """/^$/ {if (p != "") print p "\\t" v "\\t" a "\\t" o; p = v = a = o = ""} """
    """END {if (p != "") print p "\\t" v "\\t" a "\\t" o}'"""
)
APK_HEADER = "# apk, tab-separated: package version architecture origin"

# `rpm -qa` prints name-version-release.arch, which cannot be split reliably and has neither
# the epoch nor the source RPM. Version comparison is wrong without the epoch (1:1.0 is newer
# than 2.0), and the source RPM links a binary package to its advisories
# (openssh-server -> openssh). A package without an epoch gets 0, not rpm's '(none)'.
RPM_FORMAT = r"%{NAME}\t%|EPOCH?{%{EPOCH}}:{0}|\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n"
# Imported GPG keys are listed as gpg-pubkey pseudo-packages (rpm before 6.0); they are not software.
RPM_PACKAGES_FILTER = r"""awk -F'\t' '$1 != "gpg-pubkey"'"""
RPM_LIST_INSTALLED = f"rpm -qa --qf '{RPM_FORMAT}' | {RPM_PACKAGES_FILTER}"
RPM_HEADER = "# rpm, tab-separated: package epoch version release architecture source_rpm"

@mcp.tool(annotations=READ_ONLY)
def get_installed_packages(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Installed packages with versions (dpkg, rpm or apk), with the source package or origin
    that security advisories are keyed by.
    """
    cmd = (
        # pipefail keeps the exit code of dpkg-query and rpm, which awk would otherwise mask
        "set -o pipefail; if command -v dpkg-query >/dev/null 2>&1; then "
        f"echo {shlex.quote(DPKG_HEADER)}; {DPKG_LIST_INSTALLED}; "
        f"elif command -v rpm >/dev/null 2>&1; then echo {shlex.quote(RPM_HEADER)}; {RPM_LIST_INSTALLED}; "
        f"elif [ -r {APK_DB_PATH} ]; then echo {shlex.quote(APK_HEADER)}; {APK_DB_TO_TSV} {APK_DB_PATH}; "
        "elif command -v apk >/dev/null 2>&1; then echo '# apk: name-version'; apk info -v; "
        "else echo 'No supported package manager found (dpkg, rpm, apk)' >&2; exit 127; fi"
    )
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

def dmesg_cmd(safe_since: Optional[str] = None) -> str:
    """Builds the get_dmesg command (as root). safe_since must come from normalize_since."""
    cmd = "dmesg"
    if safe_since is not None:
        cmd += f" --since {shlex.quote(safe_since)}"
    return as_root(cmd)

@mcp.tool(annotations=READ_ONLY)
def get_dmesg(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
    since: Optional[str] = None,
) -> Dict[str, Any]:
    """
    The kernel log (dmesg); since, e.g. '2 hours ago', needs util-linux 2.37+.
    """
    safe_since = None
    if since is not None:
        safe_since = normalize_since(since)
        if safe_since is None:
            return {"ok": False, "error": SINCE_ERROR}
    cmd = dmesg_cmd(safe_since)
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

UPTIME_CMD = "uptime"

@mcp.tool(annotations=READ_ONLY)
def get_uptime(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Uptime and load average (uptime).
    """
    return run_ssh_command(host, user, UPTIME_CMD, port, password_env, key_path, timeout, accept_new_hostkey)

@mcp.tool(annotations=READ_ONLY)
def get_current_datetime(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Current date and time on the host (date).
    """
    return run_ssh_command(host, user, "date", port, password_env, key_path, timeout, accept_new_hostkey)

# uname -n is POSIX and is there even when the hostname program is not (minimal images).
# The FQDN lookup may ask DNS, so it gets its own short timeout and is optional.
HOSTNAME_CMD = (
    "name=$(uname -n 2>/dev/null); "
    '[ -n "$name" ] || name=$(cat /proc/sys/kernel/hostname 2>/dev/null); '
    '[ -n "$name" ] || name=$(hostname 2>/dev/null); '
    """if [ -z "$name" ]; then echo 'could not read the hostname: uname -n, """
    "/proc/sys/kernel/hostname and hostname all failed' >&2; exit 1; fi; "
    """printf 'hostname: %s\\n' "$name"; """
    "fqdn=$(timeout 3 hostname -f 2>/dev/null); "
    """if [ -n "$fqdn" ]; then printf 'fqdn: %s\\n' "$fqdn"; fi"""
)

@mcp.tool(annotations=READ_ONLY)
def get_hostname(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Hostname (uname -n) and FQDN (hostname -f) as the host reports them.
    """
    return run_ssh_command(host, user, HOSTNAME_CMD, port, password_env, key_path, timeout, accept_new_hostkey)

OS_RELEASE_CMD = "cat /etc/os-release"

@mcp.tool(annotations=READ_ONLY)
def get_distroname_version(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Distribution name and version (/etc/os-release).
    """
    return run_ssh_command(host, user, OS_RELEASE_CMD, port, password_env, key_path, timeout, accept_new_hostkey)

KERNEL_VERSION_CMD = "uname -srvm"

@mcp.tool(annotations=READ_ONLY)
def get_kernel_version(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Kernel name, release, build and architecture (uname -srvm).
    """
    return run_ssh_command(host, user, KERNEL_VERSION_CMD, port, password_env, key_path, timeout, accept_new_hostkey)

# One line "package: <name> <version>" with the distro package version of the C library.
# Prints nothing (and still succeeds) when the package manager or the package is missing.
LIBC_PACKAGE_GLIBC_CMD = (
    "if pkg=$(dpkg-query -W -f='package: ${binary:Package} ${Version}\\n' libc6 2>/dev/null) "
    """&& [ -n "$pkg" ]; then printf '%s\\n' "$pkg"; """
    "elif pkg=$(rpm -q --qf 'package: %{NAME} %{VERSION}-%{RELEASE}\\n' glibc 2>/dev/null); "
    """then printf '%s\\n' "$pkg"; fi"""
)
LIBC_PACKAGE_MUSL_CMD = (
    "if pkg=$(apk info -e -v musl 2>/dev/null) "
    """&& [ -n "$pkg" ]; then printf '%s\\n' "$pkg" | sed 's/^musl-/package: musl /'; fi"""
)

# musl's ldd prints its version to stderr and exits 1, hence 2>&1 and head
LIBC_VERSION_CMD = (
    "if ls /lib/ld-musl-* >/dev/null 2>&1; then ls /lib/ld-musl-*; ldd --version 2>&1 | head -n 2; "
    f"{LIBC_PACKAGE_MUSL_CMD}; "
    "else ldd --version 2>&1 | head -n 1; "
    f"{LIBC_PACKAGE_GLIBC_CMD}; fi"
)

@mcp.tool(annotations=READ_ONLY)
def get_libc_version(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    C library and version (glibc or musl), with its distro package version.
    """
    return run_ssh_command(host, user, LIBC_VERSION_CMD, port, password_env, key_path, timeout, accept_new_hostkey)

@mcp.tool(annotations=READ_ONLY)
def get_sshd_effective_config(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Effective sshd configuration after defaults, includes and Match blocks (sshd -T).
    """
    # sshd lives in /usr/sbin, which is often not in PATH for non-root users
    cmd = 'SSHD=$(command -v sshd || echo /usr/sbin/sshd); ' + as_root('"$SSHD" -T')
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

@mcp.tool(annotations=READ_ONLY)
def get_php_info(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    PHP CLI, php-fpm and php-cgi versions, whether they run, and whether Apache loads
    mod_php.
    """
    # Distros name binaries differently (php-cgi8.2, php-fpm8.2, php-fpm82), hence the globs.
    # php-cgi -v reports "(cgi-fcgi)", php-fpm -v reports "(fpm-fcgi)".
    list_bins = (
        'found=0; for b in {globs}; do [ -x "$b" ] && '
        '{{ echo "$b: $("$b" -v 2>/dev/null | head -n 1)"; found=1; }}; done; '
        '[ "$found" = 1 ] || echo "none"'
    )
    cmd = "; ".join([
        "echo '== CLI =='",
        "if command -v php >/dev/null 2>&1; then php -v 2>/dev/null | head -n 1; "
        "php -r 'echo \"SAPI: \", PHP_SAPI, PHP_EOL;'; else echo 'not installed'; fi",
        "echo '== CGI binaries =='",
        list_bins.format(globs="/usr/bin/php-cgi* /usr/local/bin/php-cgi*"),
        "echo '== FPM binaries =='",
        list_bins.format(globs="/usr/sbin/php-fpm* /usr/local/sbin/php-fpm*"),
        "echo '== Running processes =='",
        # pgrep matches the process name, not args, so it can't match this bash -c itself
        "pgrep -a '^php[0-9.]*-(fpm|cgi)' || echo 'no php-fpm or php-cgi processes'",
        "echo '== Apache mod_php =='",
        "A=$(command -v apache2 || command -v httpd || ls /usr/sbin/apache2 /usr/sbin/httpd 2>/dev/null | head -n 1)",
        "if [ -z \"$A\" ]; then echo 'apache not installed'; else "
        "echo \"$A: $(\"$A\" -v 2>/dev/null | head -n 1)\"; "
        # Only enabled config: Debian mods-enabled, RHEL conf.modules.d + httpd.conf, Alpine httpd.conf + conf.d.
        # Explicit globs rather than grep -r, which skips Debian's mods-enabled symlinks.
        # grep exits 2 when any listed path is missing (always true across distros), so test output instead
        "echo 'Enabled LoadModule directives:'; "
        "M=$(grep -hsiE '^[[:space:]]*LoadModule[[:space:]]+php[0-9_]*_module' "
        "/etc/apache2/mods-enabled/*.load /etc/apache2/httpd.conf /etc/apache2/conf.d/*.conf "
        "/etc/httpd/conf/httpd.conf /etc/httpd/conf.modules.d/*.conf); "
        "if [ -n \"$M\" ]; then echo \"$M\"; else echo '  none (mod_php not enabled)'; fi; "
        # apachectl -M reports what is really loaded, but often needs root to read the config
        "echo 'Loaded modules (apachectl -M):'; "
        "(apachectl -M || apache2ctl -M) 2>/dev/null | grep -i 'php' "
        "|| echo '  no php module reported (or apachectl -M needs root)'; fi",
    ])
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

@mcp.tool(annotations=READ_ONLY)
def get_systemd_list_all(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    All systemd units and their state.
    """
    cmd = "systemctl list-units --all --no-pager"
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

SYSTEMD_FAILED_CMD = "systemctl list-units --state=failed --no-pager"

@mcp.tool(annotations=READ_ONLY)
def get_systemd_list_failed(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Failed systemd units.
    """
    cmd = SYSTEMD_FAILED_CMD
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)


@mcp.tool(annotations=READ_ONLY)
def get_systemd_list_timers(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Systemd timers with their next and last run.
    """
    cmd = "systemctl list-timers --no-pager"
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

@mcp.tool(annotations=READ_ONLY)
def get_systemd_status(
    daemon: str,
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    systemctl status of one unit (daemon, e.g. nginx): state, main PID, recent log lines.
    Values that look like secrets are redacted.
    """
    error = systemd_unit_name_error(daemon)
    if error:
        logger.error(f"get_systemd_status tool: {error}")
        return {"ok": False, "error": error}
    # --: whatever follows is a unit name, never a systemctl option
    cmd = f"systemctl status -- {shlex.quote(daemon)}"
    result = run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)
    return redact_secrets_in_result(result)

def systemd_unit_definition_cmd(daemon: str) -> str:
    """Builds the get_systemd_unit_definition command; daemon must already be validated."""
    # --: whatever follows is a unit name, never a systemctl option
    return f"systemctl cat --no-pager -- {shlex.quote(daemon)}"

@mcp.tool(annotations=READ_ONLY)
def get_systemd_unit_definition(
    daemon: str,
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    How one unit is run (systemctl cat daemon): its unit file and drop-ins, with ExecStart=,
    User=, Environment= and where its output goes. Values that look like secrets are
    redacted.
    """
    error = systemd_unit_name_error(daemon)
    if error:
        logger.error(f"get_systemd_unit_definition tool: {error}")
        return {"ok": False, "error": error}
    cmd = systemd_unit_definition_cmd(daemon)
    result = run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)
    return redact_secrets_in_result(result, SYSTEMD_SECRET_PATTERNS)

# BusyBox ps (Alpine) has neither `aux --sort` nor %cpu/%mem columns, so each tool tries
# procps first and falls back to a BusyBox command when ps rejects the options.
# The ps output is captured, not piped, so that a failing ps is noticed.
# Rows are cut with awk, which reads its whole input: head would close the pipe early
# and, with pipefail on, turn a long process list into exit code 141 (SIGPIPE).
BUSYBOX_TOP_CPU_HEADER = "# BusyBox: top -b -n 1, sorted by CPU usage at this moment"
# the first 3 lines of BusyBox top are the Mem/CPU/Load summary
PS_TOP_CPU_CMD = (
    "set -o pipefail; "
    """if out=$(ps aux --sort=-%cpu 2>/dev/null); then printf '%s\\n' "$out" | awk 'NR <= 10'; """
    f"else echo {shlex.quote(BUSYBOX_TOP_CPU_HEADER)}; top -b -n 1 | awk 'NR > 3 && NR <= 13'; fi"
)
BUSYBOX_TOP_MEM_HEADER = "# BusyBox: ps -o pid,user,rss,vsz,args, sorted by RSS"
# BusyBox prints big sizes with a suffix (12m, 1.5g), so RSS is turned into a number to sort on
BUSYBOX_RSS_SORT = (
    """awk '{v = $3 + 0; if ($3 ~ /m$/) v *= 1024; else if ($3 ~ /g$/) v *= 1048576; print v "\\t" $0}' """
    "| sort -n -r | awk 'NR <= 9' | cut -f 2-"
)
PS_TOP_MEM_CMD = (
    "set -o pipefail; "
    """if out=$(ps aux --sort=-%mem 2>/dev/null); then printf '%s\\n' "$out" | awk 'NR <= 10'; """
    f"else echo {shlex.quote(BUSYBOX_TOP_MEM_HEADER)}; ps -o pid,user,rss,vsz,args | "
    f"""{{ IFS= read -r header && printf '%s\\n' "$header"; {BUSYBOX_RSS_SORT}; }}; fi"""
)

@mcp.tool(annotations=READ_ONLY)
def get_ps_aux_top_cpu_consumers(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Top 10 processes by CPU (ps aux). Values that look like secrets are redacted.
    """
    cmd = PS_TOP_CPU_CMD
    result = run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)
    return redact_secrets_in_result(result)

@mcp.tool(annotations=READ_ONLY)
def get_ps_aux_top_mem_consumers(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Top 10 processes by memory (ps aux). Values that look like secrets are redacted.
    """
    cmd = PS_TOP_MEM_CMD
    result = run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)
    return redact_secrets_in_result(result)

FREE_MEMORY_CMD = "free -h && echo && cat /proc/meminfo"

@mcp.tool(annotations=READ_ONLY)
def get_free_memory(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Memory, swap, page cache and HugePages (free -h, /proc/meminfo).
    """
    cmd = FREE_MEMORY_CMD
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

@mcp.tool(annotations=READ_ONLY)
def get_mounts(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Mounted filesystems with type and options (findmnt). Free space: get_disk_free.
    """
    cmd = "if command -v findmnt >/dev/null 2>&1; then findmnt; else cat /proc/mounts; fi"
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

@mcp.tool(annotations=READ_ONLY)
def get_fstab(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    /etc/fstab as written. Values that look like secrets are redacted.
    """
    cmd = "cat /etc/fstab"
    result = run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)
    return redact_secrets_in_result(result, MOUNT_SECRET_PATTERNS)

MOUNT_PROBLEMS_VERIFY_PLAIN_NOTE = (
    "# not run as root (no sudo -n / doas -n access): on-disk filesystem types were not "
    "checked, so 'cannot detect on-disk filesystem type' warnings can be ignored"
)
# Part 1: every fstab entry is looked up in /proc/mounts (by mount point, so UUID= and
# LABEL= need no resolving) or, for swap, in /proc/swaps. Mount points are compared as
# written: both files escape spaces as \040. Part 2: findmnt --verify, where it exists.
# Problems are reported in the output and the command exits 0: a host with problems is
# a correct answer, not a failed call.
# Plain sh (BusyBox ash too). The placeholders are replaced by mount_problems_cmd.
MOUNT_PROBLEMS_SCRIPT = r"""fstab=@FSTAB@
if [ ! -e "$fstab" ]; then echo "# $fstab does not exist: nothing is configured to be mounted at boot"; exit 0; fi
entries=$(awk '!/^[ \t]*(#|$)/ { print $1 "\t" $2 "\t" $3 "\t" $4 }' "$fstab") || exit
mounts=$(cat @MOUNTS@) || exit
swaps=$(awk 'NR > 1 { print $1 }' @SWAPS@ 2>/dev/null)
tab=$(printf '\t')
checked=0; skipped=0; problems=0
problem() { problems=$((problems + 1)); echo "$1"; }
echo "# fstab entries compared with what is mounted now (/proc/mounts, /proc/swaps)"
while IFS="$tab" read -r src target type opts; do
    [ -n "$src" ] || continue
    entry="$src $target $type $opts"
    case ",$opts," in *,noauto,*) skipped=$((skipped + 1)); continue ;; esac
    [ "$type" = ignore ] && { skipped=$((skipped + 1)); continue; }
    case ",$opts," in *,nofail,*) nofail=" (nofail: the boot went on without it)" ;; *) nofail= ;; esac
    if [ "$type" = swap ]; then
        checked=$((checked + 1))
        spec=$(printf '%s' "$src" | tr -d '"')
        case "$spec" in
            UUID=*) dev=@DEV_DISK@/by-uuid/${spec#UUID=} ;;
            LABEL=*) dev=@DEV_DISK@/by-label/${spec#LABEL=} ;;
            PARTUUID=*) dev=@DEV_DISK@/by-partuuid/${spec#PARTUUID=} ;;
            PARTLABEL=*) dev=@DEV_DISK@/by-partlabel/${spec#PARTLABEL=} ;;
            *) dev=$spec ;;
        esac
        real=$(readlink -f "$dev" 2>/dev/null)
        if [ -z "$real" ] || [ ! -e "$real" ]; then
            problem "SWAP NOT FOUND$nofail: $entry -- $spec is not an existing device or file"
            continue
        fi
        active=
        for s in $swaps; do [ "$(readlink -f "$s" 2>/dev/null)" = "$real" ] && active=1; done
        [ -n "$active" ] || problem "SWAP NOT ACTIVE$nofail: $entry"
        continue
    fi
    case "$target" in /*) ;; *) skipped=$((skipped + 1)); continue ;; esac
    checked=$((checked + 1))
    # the last match is the mount on top, the one in use
    mounted=$(printf '%s\n' "$mounts" | T="$target" awk '
        function norm(p) { if (p != "/") sub(/\/+$/, "", p); return p }
        BEGIN { t = norm(ENVIRON["T"]) }
        norm($2) == t { line = $0 } END { print line }')
    if [ -z "$mounted" ]; then problem "NOT MOUNTED$nofail: $entry"; continue; fi
    case ",$opts," in *,ro,*) continue ;; esac
    mounted_opts=$(printf '%s\n' "$mounted" | awk '{ print $4 }')
    case ",$mounted_opts," in
        *,ro,*) problem "READ-ONLY: $entry -- configured read-write but mounted read-only, usually remounted after I/O errors (errors=remount-ro): $mounted" ;;
    esac
done <<EOF
$entries
EOF
summary="$checked fstab entries checked"
[ "$skipped" -gt 0 ] && summary="$summary; $skipped skipped: noauto, type ignore or no mount point"
if [ "$problems" -eq 0 ]; then echo "no problems found ($summary)"; else echo "$problems problem(s) ($summary)"; fi
echo
if command -v findmnt >/dev/null 2>&1 && findmnt --help 2>&1 | grep -q -- --verify; then
    echo "# findmnt --verify: would every fstab entry mount on the next boot? ([E] error, [W] warning)"
    @AS_ROOT_PREFIX@
    verified=
    if [ -n "$AS_ROOT" ]; then
        out=$($AS_ROOT findmnt --verify --tab-file "$fstab" 2>&1)
        # a refusal of sudo/doas, not findmnt's answer (findmnt exits 1 for problems it finds)
        case "$out" in sudo:*|doas:*) ;; *) verified=1 ;; esac
    fi
    if [ -z "$verified" ]; then
        [ "$(id -u)" = 0 ] || echo @PLAIN_NOTE@
        out=$(findmnt --verify --tab-file "$fstab" 2>&1)
    fi
    printf '%s\n' "$out"
else
    echo "# findmnt --verify is not available on this host (it needs util-linux 2.29+): fstab sources, mount points and filesystem types were not checked"
fi"""

def mount_problems_cmd(
    fstab: str = "/etc/fstab",
    mounts: str = "/proc/mounts",
    swaps: str = "/proc/swaps",
    dev_disk: str = "/dev/disk",
) -> str:
    """Builds the get_mount_problems command. The paths are there for the tests."""
    replacements = {
        "@FSTAB@": shlex.quote(fstab),
        "@MOUNTS@": shlex.quote(mounts),
        "@SWAPS@": shlex.quote(swaps),
        "@DEV_DISK@": shlex.quote(dev_disk),
        "@AS_ROOT_PREFIX@": AS_ROOT_PREFIX,
        "@PLAIN_NOTE@": shlex.quote(MOUNT_PROBLEMS_VERIFY_PLAIN_NOTE),
    }
    cmd = MOUNT_PROBLEMS_SCRIPT
    for placeholder, value in replacements.items():
        cmd = cmd.replace(placeholder, value)
    return cmd

@mcp.tool(annotations=READ_ONLY)
def get_mount_problems(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    fstab against what is mounted: entries not mounted, read-only, swap off, or that would
    fail on the next boot. For a missing disk, a failed reboot or 'Read-only file system'.
    Values that look like secrets are redacted.
    """
    cmd = mount_problems_cmd()
    result = run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)
    return redact_secrets_in_result(result, MOUNT_SECRET_PATTERNS)

PRESSURE_CMD = (
    'for r in cpu io memory; do echo "== $r =="; '
    "cat /proc/pressure/$r 2>/dev/null || echo 'PSI not supported'; done"
)

@mcp.tool(annotations=READ_ONLY)
def get_pressure(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Pressure stall information (PSI): how long tasks waited for CPU, I/O and memory.
    """
    cmd = PRESSURE_CMD
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

def vmstat_cmd(samples: int = 5) -> str:
    """vmstat, `samples` reports 1 second apart; the first is the average since boot."""
    return f"vmstat 1 {samples}"

@mcp.tool(annotations=READ_ONLY)
def get_vmstat(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    vmstat over 4 seconds: run queue, swapping, I/O wait, CPU split. The first line is since
    boot.
    """
    cmd = vmstat_cmd()
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

# ---- get_iostat / get_mpstat: sysstat, or the same numbers computed from /proc ----

SAMPLES_MAX = 30
INTERVAL_MAX = 10
SAMPLES_ERROR = f"Invalid value of samples, should be Integer from 1 to {SAMPLES_MAX}"
INTERVAL_ERROR = f"Invalid value of interval, should be Integer from 1 to {INTERVAL_MAX} (seconds)"
# time left for connecting and printing once the sampling is over
SAMPLING_TIMEOUT_MARGIN_S = 5

def sampling_error(samples: Any, interval: Any, timeout: Any) -> Optional[str]:
    """Says what is wrong with samples / interval, or returns None when they are valid
    and the sampling (samples * interval seconds) fits in the timeout."""
    for value, error in ((samples, SAMPLES_ERROR), (interval, INTERVAL_ERROR)):
        if not isinstance(value, int) or isinstance(value, bool):
            return error
    if not 1 <= samples <= SAMPLES_MAX:
        return SAMPLES_ERROR
    if not 1 <= interval <= INTERVAL_MAX:
        return INTERVAL_ERROR
    needed = samples * interval + SAMPLING_TIMEOUT_MARGIN_S
    if isinstance(timeout, int) and timeout < needed:
        return (f"samples={samples} x interval={interval}s takes {samples * interval}s: "
                f"set timeout to at least {needed}, or ask for fewer samples")
    return None

# Where sysstat is missing, the tools read the kernel counters themselves: one snapshot,
# then one more after each interval. Every snapshot starts with an "@" line, then the
# uptime (to know how long the interval really was), then the files the tool needs.
# The snapshots are kept in a variable and handed to awk at the end in one go.
def proc_sampling_cmd(read_counters: str, samples: int, interval: int, proc_dir: str) -> str:
    snap = f"echo @; cat {shlex.quote(proc_dir + '/uptime')}; {read_counters}"
    return (
        f"snaps=$({snap}) || exit; i=0; "
        f'while [ "$i" -lt {samples} ]; do sleep {interval}; '
        f'snaps="$snaps\n$({snap})" || exit; i=$((i + 1)); done; '
    )

# /proc/stat cpu fields: $2 user, $3 nice, $4 system, $5 idle, $6 iowait, $7 irq,
# $8 softirq, $9 steal, $10 guest, $11 guest_nice. guest is already counted in user and
# guest_nice in nice, so the total is $2..$9, and user / nice are shown without them,
# as sysstat does. A counter that went backwards (idle can, on some kernels) counts as 0.
PROC_CPU_AWK_FUNCTIONS = r"""
function delta(a, b, name, i,   x) { x = v[b, name, i] - v[a, name, i]; return x > 0 ? x : 0 }
function cpu_pct(a, b, name,   i, tot) {
    tot = 0
    for (i = 2; i <= 9; i++) { p[i] = delta(a, b, name, i); tot += p[i] }
    p[10] = delta(a, b, name, 10); p[11] = delta(a, b, name, 11)
    p[2] = p[2] > p[10] ? p[2] - p[10] : 0
    p[3] = p[3] > p[11] ? p[3] - p[11] : 0
    for (i = 2; i <= 11; i++) p[i] = tot > 0 ? 100 * p[i] / tot : 0
    return tot
}
"""

IOSTAT_SYSSTAT_FILTER = (
    # loop and ram devices are noise; repeated blank lines are squeezed into one
    "awk '/^(loop|ram)[0-9]/ { next } /^$/ { if (blank++) next; print; next } { blank = 0; print }'"
)
IOSTAT_PROC_AWK = PROC_CPU_AWK_FUNCTIONS + r"""
BEGIN { n = split(disks, list, " "); for (i = 1; i <= n; i++) if (list[i] !~ /^(loop|ram)[0-9]/) disk[list[i]] = 1 }
$1 == "@" { k++; want_uptime = 1; next }
want_uptime { up[k] = $1; want_uptime = 0; next }
$1 == "cpu" { for (i = 2; i <= 11; i++) v[k, "all", i] = $i + 0; next }
($3 in disk) {
    if (k == 1) order[++nd] = $3
    for (i = 4; i <= 14; i++) d[k, $3, i] = $i + 0
}
function dd(a, b, name, i,   x) { x = d[b, name, i] - d[a, name, i]; return x > 0 ? x : 0 }
END {
    for (s = 2; s <= k; s++) {
        dt = up[s] - up[s - 1]; if (dt <= 0) dt = 0.01
        cpu_pct(s - 1, s, "all")
        print "avg-cpu:  %user   %nice %system %iowait  %steal   %idle"
        printf "         %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f\n\n", p[2], p[3], p[4] + p[7] + p[8], p[6], p[9], p[5]
        print "Device            r/s     rMB/s r_await     w/s     wMB/s w_await  aqu-sz   %util"
        for (j = 1; j <= nd; j++) {
            name = order[j]
            r = dd(s - 1, s, name, 4); w = dd(s - 1, s, name, 8)
            util = 100 * dd(s - 1, s, name, 13) / (dt * 1000); if (util > 100) util = 100
            printf "%-12s %8.2f %9.2f %7.2f %7.2f %9.2f %7.2f %7.2f %7.2f\n", name,
                r / dt, dd(s - 1, s, name, 6) * 512 / 1048576 / dt, r ? dd(s - 1, s, name, 7) / r : 0,
                w / dt, dd(s - 1, s, name, 10) * 512 / 1048576 / dt, w ? dd(s - 1, s, name, 11) / w : 0,
                dd(s - 1, s, name, 14) / (dt * 1000), util
        }
        print ""
    }
}
"""

def iostat_cmd(samples: int, interval: int, proc_dir: str = "/proc", sys_block_dir: str = "/sys/block") -> str:
    """Builds the get_iostat command: sysstat iostat -x, or the same main columns computed
    from /proc/stat and /proc/diskstats (BusyBox iostat has no await or %util).
    proc_dir and sys_block_dir are there for the tests."""
    # the total cpu line is enough here: per-CPU lines are get_mpstat's
    read_counters = (
        f"grep '^cpu ' {shlex.quote(proc_dir + '/stat')} && cat {shlex.quote(proc_dir + '/diskstats')}"
    )
    proc_header = (
        "# sysstat is not installed (BusyBox iostat, if any, has no await or %util): "
        f"computed from /proc/stat and /proc/diskstats, {samples} report(s) {interval}s apart"
    )
    return (
        "export LC_ALL=C S_TIME_FORMAT=ISO; "
        "if iostat -V 2>&1 | grep -q sysstat; then "
        f"""out=$(iostat -x -m -y {interval} {samples}) || exit; printf '%s\\n' "$out" | {IOSTAT_SYSSTAT_FILTER}; """
        f"else echo {shlex.quote(proc_header)}; echo; "
        f"{proc_sampling_cmd(read_counters, samples, interval, proc_dir)}"
        f"""printf '%s\\n' "$snaps" | awk -v disks="$(ls {shlex.quote(sys_block_dir)} | tr '\\n' ' ')" """
        f"{shlex.quote(IOSTAT_PROC_AWK)}; fi"
    )

@mcp.tool(annotations=READ_ONLY)
def get_iostat(
    host: str,
    user: str,
    samples: int = 3,
    interval: int = 1,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Per-disk I/O over samples x interval seconds (iostat -x): r/s, w/s, await, %util. Finds
    the saturated disk.
    """
    error = sampling_error(samples, interval, timeout)
    if error:
        return {"ok": False, "error": error}
    cmd = iostat_cmd(samples, interval)
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

MPSTAT_SYSSTAT_FILTER = (
    # keeps the banner, one header, the 'all' row of each sample and the whole Average block
    "awk 'NR == 1 { print; next } "
    '$1 == "Average:" { if (!avg++) print ""; print; next } '
    '$2 == "CPU" { if (!hdr++) { print ""; print } next } '
    "$2 == \"all\" { print }'"
)
MPSTAT_PROC_AWK = PROC_CPU_AWK_FUNCTIONS + r"""
$1 == "@" { k++; want_uptime = 1; next }
want_uptime { want_uptime = 0; next }
$1 ~ /^cpu/ {
    name = $1 == "cpu" ? "all" : substr($1, 4)
    if (k == 1) order[++n] = name
    for (i = 2; i <= 11; i++) v[k, name, i] = $i + 0
}
function row(label, name, a, b) {
    if (!cpu_pct(a, b, name)) return
    printf "%-8s %5s %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f\n", label, name,
        p[2], p[3], p[4], p[6], p[7], p[8], p[9], p[10], p[11], p[5]
}
END {
    header = "%-8s %5s    %%usr   %%nice    %%sys %%iowait    %%irq   %%soft  %%steal  %%guest  %%gnice   %%idle\n"
    printf header, "Sample", "CPU"
    for (s = 2; s <= k; s++) row(s - 1, "all", s - 1, s)
    print ""
    printf header, "Average:", "CPU"
    for (j = 1; j <= n; j++) row("Average:", order[j], 1, k)
}
"""

def mpstat_cmd(samples: int, interval: int, proc_dir: str = "/proc") -> str:
    """Builds the get_mpstat command: sysstat mpstat -P ALL, or the same columns computed
    from /proc/stat. proc_dir is there for the tests."""
    read_counters = f"grep '^cpu' {shlex.quote(proc_dir + '/stat')}"
    proc_header = (
        "# sysstat is not installed: computed from /proc/stat, "
        f"{samples} sample(s) {interval}s apart"
    )
    return (
        "export LC_ALL=C S_TIME_FORMAT=ISO; "
        "if mpstat -V 2>&1 | grep -q sysstat; then "
        f"""out=$(mpstat -P ALL {interval} {samples}) || exit; printf '%s\\n' "$out" | {MPSTAT_SYSSTAT_FILTER}; """
        f"else echo {shlex.quote(proc_header)}; "
        f"{proc_sampling_cmd(read_counters, samples, interval, proc_dir)}"
        f"""printf '%s\\n' "$snaps" | awk {shlex.quote(MPSTAT_PROC_AWK)}; fi"""
    )

@mcp.tool(annotations=READ_ONLY)
def get_mpstat(
    host: str,
    user: str,
    samples: int = 3,
    interval: int = 1,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Per-core CPU usage over samples x interval seconds (mpstat -P ALL): a core at 100% or
    high %steal that the totals hide.
    """
    error = sampling_error(samples, interval, timeout)
    if error:
        return {"ok": False, "error": error}
    cmd = mpstat_cmd(samples, interval)
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

BUSYBOX_TOP_HEADER = "# BusyBox: top -b -n 1"
# captured, not piped, so that a failing top is noticed; with the header line it is 30 lines
BUSYBOX_TOP_CMD = (
    "out=$(top -b -n 1) || exit $?; "
    f"""echo {shlex.quote(BUSYBOX_TOP_HEADER)}; printf '%s\\n' "$out" | awk 'NR <= 29'"""
)
# every sample of procps top starts with a "top - ..." line; keep the second sample only
TOP_SECOND_SAMPLE_FILTER = "awk '/^top -/{n++} n==2' | head -n 30"

@mcp.tool(annotations=READ_ONLY)
def get_top(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    A top snapshot: current CPU usage, first 30 lines. Values that look like secrets are
    redacted.
    """
    cmd = busybox_fallback(
        "top -b -n 2 -d 1 -c -w 512", "top", BUSYBOX_TOP_CMD,
        output_filter=TOP_SECOND_SAMPLE_FILTER,
    )
    result = run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)
    return redact_secrets_in_result(result)

CPU_INFO_NO_LSCPU_HEADER = "# lscpu is not installed: summary of /proc/cpuinfo"
# The /proc/cpuinfo lines that describe the CPU rather than one core: x86 names first,
# then the ARM ones (ARM has no "model name"). Each distinct line is printed once.
CPU_INFO_FIELDS = (
    "vendor_id", "model name", "cpu family", "model", "stepping", "microcode", "cache size",
    "physical id", "siblings", "cpu cores", "address sizes",
    "Hardware", "CPU implementer", "CPU architecture", "CPU variant", "CPU part", "CPU revision", "Model",
)
# x86 calls them flags, ARM Features
CPU_INFO_FLAG_FIELDS = ("flags", "Features")
# lscpu 2.38+ no longer prints the current frequency, so it is always taken from
# /proc/cpuinfo, as one line however many CPUs there are. Hosts whose /proc/cpuinfo has
# no "cpu MHz" (most ARM) get no line.
CPU_MHZ_SUMMARY = (
    "awk -F: '/^cpu MHz/ { v = $2 + 0; n++; s += v; if (n == 1 || v < min) min = v; if (v > max) max = v } "
    'END { if (n) printf "CPU MHz now (/proc/cpuinfo): min %.0f, average %.0f, max %.0f over %d CPUs\\n", '
    "min, s / n, max, n }'"
)
CPUINFO_PATH = "/proc/cpuinfo"

def cpu_info_cmd(include_flags: bool, cpuinfo_path: str = CPUINFO_PATH) -> str:
    """Builds the get_cpu_info command: lscpu, or a /proc/cpuinfo summary where lscpu is
    missing (Alpine: it is in util-linux, which BusyBox systems usually lack).
    cpuinfo_path is there for the tests."""
    cpuinfo = shlex.quote(cpuinfo_path)
    fields = CPU_INFO_FIELDS + (CPU_INFO_FLAG_FIELDS if include_flags else ())
    cpuinfo_summary = (
        f"awk -v fields={shlex.quote('|'.join(fields))} "
        "'BEGIN { n = split(fields, f, \"|\"); for (i = 1; i <= n; i++) want[f[i]] = 1 } "
        "{ k = $0; sub(/[ \\t]*:.*/, \"\", k) } (k in want) && !seen[$0]++' "
        f"{cpuinfo}"
    )
    lscpu_print = """printf '%s\\n' "$out\"""" if include_flags else """printf '%s\\n' "$out" | grep -v '^Flags:'"""
    return (
        # C locale: lscpu translates its labels
        "LC_ALL=C; export LC_ALL; "
        f"if command -v lscpu >/dev/null 2>&1; then out=$(lscpu) || exit; {lscpu_print}; "
        f"else echo {shlex.quote(CPU_INFO_NO_LSCPU_HEADER)}; "
        """echo "Architecture: $(uname -m)"; echo "CPU(s): $(grep -c '^processor' """ f"{cpuinfo})\"; "
        f"{cpuinfo_summary} || exit; fi; "
        f"{CPU_MHZ_SUMMARY} {cpuinfo}"
    )

@mcp.tool(annotations=READ_ONLY)
def get_cpu_info(
    host: str,
    user: str,
    include_flags: bool = False,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    CPU model, cores, caches, NUMA, hypervisor and vulnerability mitigations (lscpu).
    """
    if not isinstance(include_flags, bool):
        return {"ok": False, "error": "Invalid value of include_flags, should be Boolean"}
    cmd = cpu_info_cmd(include_flags)
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

LSBLK_NO_UTIL_LINUX_HEADER = (
    "# lsblk (util-linux) is not installed: block devices from /sys/block, "
    "mount points from /proc/mounts and /proc/swaps; device-mapper devices by their dm name, "
    "not nested under the disks they are built on"
)
LSBLK_NO_DEVICES = "no block devices in /sys/block"
# Formats the rows the sysfs walk prints (type name label maj:min rm sectors ro) as lsblk
# does: sizes of 512-byte sectors in K/M/G/T, partitions under their disk, every mount point
# (comma-separated) or [SWAP]. Devices of size 0 (empty loop devices) are left out, as lsblk does.
LSBLK_SYSFS_AWK = r"""
# BusyBox awk: no `in` here, it creates the entry it tests
function add(dev, m) { mp[dev] = (mp[dev] == "") ? m : mp[dev] "," m }
function human(sectors,    v, i, u, s) {
    v = sectors * 512; split("B K M G T P", u, " "); i = 1
    while (v >= 1024 && i < 6) { v /= 1024; i++ }
    s = sprintf("%.1f", v); sub(/\.0$/, "", s)
    return s u[i]
}
BEGIN {
    while ((getline line < mounts) > 0) { split(line, f, " "); add(f[1], f[2]) }
    while ((getline line < swaps) > 0) { split(line, f, " "); if (f[1] != "Filename") add(f[1], "[SWAP]") }
    printf "%-14s %7s %2s %6s %2s %4s %s\n", "NAME", "MAJ:MIN", "RM", "SIZE", "RO", "TYPE", "MOUNTPOINTS"
}
$6 == 0 { next }
{
    n++
    m = mp["/dev/" $2]
    if (m == "" && $1 == "dm") m = mp["/dev/mapper/" $3]
    name = ($1 == "part") ? "`-" $3 : $3
    printf "%-14s %7s %2s %6s %2s %4s %s\n", name, $4, $5, human($6), $7, $1, m
}
END { if (!n) print none }
"""

def lsblk_cmd(sys_block_dir: str = "/sys/block", proc_dir: str = "/proc") -> str:
    """Builds the get_lsblk command: lsblk from util-linux, or the same main columns read
    from /sys/block where lsblk is missing (Alpine: BusyBox has no lsblk).
    A failing lsblk is passed through. sys_block_dir and proc_dir are there for the tests."""
    sysfs_rows = (
        f"for d in {shlex.quote(sys_block_dir)}/*; do n=${{d##*/}}; "
        # ram disks are left out by lsblk too
        'case $n in ram*) continue;; esac; [ -r "$d/size" ] || continue; '
        "t=disk; label=$n; case $n in loop*) t=loop;; esac; "
        '[ -r "$d/dm/name" ] && read -r label < "$d/dm/name" && t=dm; '
        'read -r dev < "$d/dev"; read -r rm < "$d/removable"; read -r size < "$d/size"; read -r ro < "$d/ro"; '
        'echo "$t $n $label $dev $rm $size $ro"; '
        'for p in "$d/$n"*; do [ -r "$p/partition" ] || continue; '
        'read -r dev < "$p/dev"; read -r size < "$p/size"; read -r pro < "$p/ro"; '
        'echo "part ${p##*/} ${p##*/} $dev $rm $size $pro"; done; '
        "done"
    )
    awk_vars = (
        f"-v mounts={shlex.quote(proc_dir + '/mounts')} -v swaps={shlex.quote(proc_dir + '/swaps')} "
        f"-v none={shlex.quote(LSBLK_NO_DEVICES)}"
    )
    return (
        # lsblk keeps the host's locale: in the C locale it draws its tree in ASCII
        "if command -v lsblk >/dev/null 2>&1; then lsblk; "
        f"else echo {shlex.quote(LSBLK_NO_UTIL_LINUX_HEADER)}; "
        # C locale: awk's %.1f could otherwise print a decimal comma
        f"{{ {sysfs_rows}; }} | LC_ALL=C awk {awk_vars} {shlex.quote(LSBLK_SYSFS_AWK)}; fi"
    )

@mcp.tool(annotations=READ_ONLY)
def get_lsblk(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Block devices: disks, partitions, LVM and LUKS, sizes and mount points (lsblk).
    """
    cmd = lsblk_cmd()
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

LSPCI_NO_PCIUTILS_HEADER = (
    "# lspci (pciutils) is not installed: devices from /sys/bus/pci/devices, "
    "class and [vendor:device] IDs only, no vendor or device names"
)
LSPCI_NO_DEVICES = "no PCI devices (this host has no PCI bus, e.g. a VM with virtio-mmio devices)"
PCI_SYSFS_DIR = "/sys/bus/pci/devices"
# The base class of a PCI device (first byte of its class code), named as lspci names it
PCI_BASE_CLASSES = {
    "00": "Unclassified device", "01": "Mass storage controller", "02": "Network controller",
    "03": "Display controller", "04": "Multimedia controller", "05": "Memory controller",
    "06": "Bridge", "07": "Communication controller", "08": "Generic system peripheral",
    "09": "Input device controller", "0a": "Docking station", "0b": "Processor",
    "0c": "Serial bus controller", "0d": "Wireless controller", "0e": "Intelligent controller",
    "0f": "Satellite communications controller", "10": "Encryption controller",
    "11": "Signal processing controller", "12": "Processing accelerators",
    "13": "Non-Essential Instrumentation", "40": "Coprocessor", "ff": "Unassigned class",
}

def lspci_cmd(sysfs_dir: str = PCI_SYSFS_DIR) -> str:
    """Builds the get_lspci command: `lspci -nnk` from pciutils, or one line per device read
    from sysfs where pciutils is missing (Alpine and minimal images; the BusyBox lspci, where
    there is one, lacks -nn and is not used). A failing pciutils lspci is passed through.
    sysfs_dir is there for the tests."""
    class_case = " ".join(
        f"{code}) name={shlex.quote(name)};;" for code, name in PCI_BASE_CLASSES.items()
    )
    sysfs_list = (
        "found=; "
        f"for d in {shlex.quote(sysfs_dir)}/*; do "
        '[ -r "$d/class" ] || continue; found=1; '
        'read -r cls < "$d/class"; read -r ven < "$d/vendor"; read -r dev < "$d/device"; '
        "sub=; "
        'if [ -r "$d/subsystem_vendor" ] && [ -r "$d/subsystem_device" ]; then '
        'read -r sv < "$d/subsystem_vendor"; read -r sd < "$d/subsystem_device"; '
        'sub=" (subsystem [${sv#0x}:${sd#0x}])"; fi; '
        'drv=none; [ -L "$d/driver" ] && drv=$(basename "$(readlink "$d/driver")"); '
        "cls=${cls#0x}; "
        f"case ${{cls%????}} in {class_case} *) name='Unknown class';; esac; "
        'echo "${d##*/} $name [${cls%??}]: [${ven#0x}:${dev#0x}]$sub, driver: $drv"; '
        "done; "
        f'[ -n "$found" ] || echo {shlex.quote(LSPCI_NO_DEVICES)}'
    )
    return (
        # C locale: lspci translates nothing today, but keeps the output the same everywhere
        "LC_ALL=C; export LC_ALL; "
        "if command -v lspci >/dev/null 2>&1 && ! lspci --help 2>&1 | grep -q BusyBox; then lspci -nnk; "
        f"else echo {shlex.quote(LSPCI_NO_PCIUTILS_HEADER)}; {sysfs_list}; fi"
    )

@mcp.tool(annotations=READ_ONLY)
def get_lspci(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    PCI devices with vendor:device IDs and the kernel driver bound (lspci -nnk).
    """
    cmd = lspci_cmd()
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

LSUSB_NO_USBUTILS_HEADER = (
    "# lsusb (usbutils) is not installed: devices from /sys/bus/usb/devices, "
    "names as the devices report them, drivers of their interfaces"
)
LSUSB_NO_DEVICES = "no USB devices (this host has no USB controller, or none is visible)"
USB_SYSFS_DIR = "/sys/bus/usb/devices"

def lsusb_cmd(sysfs_dir: str = USB_SYSFS_DIR) -> str:
    """Builds the get_lsusb command: `lsusb` then `lsusb -t` from usbutils, or one line per
    device read from sysfs where usbutils is missing (Alpine and minimal images; the BusyBox
    lsusb, where there is one, has no names, speeds or drivers and is not used).
    A failing usbutils lsusb is passed through. Serial numbers are never read.
    sysfs_dir is there for the tests."""
    sysfs_list = (
        "found=; "
        f"for d in {shlex.quote(sysfs_dir)}/*; do "
        # interfaces (1-1:1.0) are listed here too; only devices have idVendor
        '[ -r "$d/idVendor" ] || continue; found=1; '
        'read -r bus < "$d/busnum"; read -r num < "$d/devnum"; '
        'read -r ven < "$d/idVendor"; read -r prod < "$d/idProduct"; '
        "name=; "
        'for f in manufacturer product; do [ -r "$d/$f" ] && read -r v < "$d/$f" && name="$name $v"; done; '
        'speed=; [ -r "$d/speed" ] && read -r speed < "$d/speed"; '
        "drivers=; "
        'for i in "$d"/*:*; do [ -L "$i/driver" ] || continue; x=$(basename "$(readlink "$i/driver")"); '
        'case " $drivers " in *" $x "*) ;; *) drivers="${drivers:+$drivers }$x";; esac; done; '
        """printf 'Bus %03d Device %03d: ID %s:%s%s, speed %s Mbit/s, drivers: %s\\n' """
        '"$bus" "$num" "$ven" "$prod" "$name" "${speed:-?}" "${drivers:-none}"; '
        "done; "
        f'[ -n "$found" ] || echo {shlex.quote(LSUSB_NO_DEVICES)}'
    )
    return (
        "LC_ALL=C; export LC_ALL; "
        "if command -v lsusb >/dev/null 2>&1 && ! lsusb --help 2>&1 | grep -q BusyBox; then "
        "lsusb || exit; echo; lsusb -t; "
        f"else echo {shlex.quote(LSUSB_NO_USBUTILS_HEADER)}; {sysfs_list}; fi"
    )

@mcp.tool(annotations=READ_ONLY)
def get_lsusb(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    USB devices and the drivers bound to them (lsusb, lsusb -t).
    """
    cmd = lsusb_cmd()
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

@mcp.tool(annotations=READ_ONLY)
def get_docker_ps_all(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    All docker containers, stopped ones too (docker ps --all).
    """
    cmd = docker_cmd("ps --all")
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

@mcp.tool(annotations=READ_ONLY)
def get_docker_images(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Docker images with tags, digests and sizes.
    """
    # No -a: it only adds untagged intermediate build layers, which are noise for diagnostics
    cmd = docker_cmd("images --digests")
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

@mcp.tool(annotations=READ_ONLY)
def get_docker_logs(
    container: str,
    host: str,
    user: str,
    lines: int = 200,
    since: Optional[str] = None,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    The last `lines` log lines of one docker container (name or ID). Values that look like
    secrets are redacted.
    """
    if not is_valid_container_ref(container):
        return {"ok": False, "error": CONTAINER_ERROR}
    if not is_valid_lines(lines):
        return {"ok": False, "error": LINES_ERROR}

    cmd = docker_cmd(f"logs --tail {lines}")
    if since is not None:
        safe_since = normalize_since_docker(since)
        if safe_since is None:
            return {"ok": False, "error": DOCKER_SINCE_ERROR}
        cmd += f" --since {shlex.quote(safe_since)}"
    # docker replays the container's stderr on stderr; merge to keep the lines in order
    cmd += f" {shlex.quote(container)} 2>&1"
    result = run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)
    return redact_secrets_in_result(result)

@mcp.tool(annotations=READ_ONLY)
def get_docker_stats(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    CPU, memory, network and block I/O of running docker containers (docker stats).
    """
    cmd = docker_cmd("stats --no-stream")
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

# Curated on purpose: a full `docker inspect` dumps .Config.Env, where secrets usually live.
DOCKER_INSPECT_FORMAT = """Name: {{.Name}}
Id: {{.Id}}
Image: {{.Config.Image}} ({{.Image}})
Created: {{.Created}}
Entrypoint: {{json .Config.Entrypoint}}
Cmd: {{json .Config.Cmd}}
State: {{json .State}}
RestartCount: {{.RestartCount}}
RestartPolicy: {{json .HostConfig.RestartPolicy}}
MemoryLimitBytes: {{.HostConfig.Memory}}
NanoCpus: {{.HostConfig.NanoCpus}}
Privileged: {{.HostConfig.Privileged}}
NetworkMode: {{.HostConfig.NetworkMode}}
Networks: {{range $name, $net := .NetworkSettings.Networks}}{{$name}}={{$net.IPAddress}} {{end}}
Ports: {{json .NetworkSettings.Ports}}
Mounts: {{json .Mounts}}
LogDriver: {{.HostConfig.LogConfig.Type}}"""

@mcp.tool(annotations=READ_ONLY)
def get_docker_inspect(
    container: str,
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Key fields of docker inspect for one container: image, cmd, state, exit code, OOMKilled,
    health, restarts, limits, ports, mounts. No environment. Values that look like secrets
    are redacted.
    """
    if not is_valid_container_ref(container):
        return {"ok": False, "error": CONTAINER_ERROR}

    cmd = docker_cmd(
        f"inspect --type container --format {shlex.quote(DOCKER_INSPECT_FORMAT)} "
        f"{shlex.quote(container)}"
    )
    result = run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)
    return redact_secrets_in_result(result)

# ---- Kubernetes: kubectl (cluster level) ----

@mcp.tool(annotations=READ_ONLY)
def get_kubectl_logs(
    pod: str,
    host: str,
    user: str,
    namespace: str = "default",
    container: Optional[str] = None,
    previous: bool = False,
    lines: int = 200,
    since: Optional[str] = None,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    The last `lines` log lines of one pod (kubectl logs); previous=True for the crashed
    instance (CrashLoopBackOff). Values that look like secrets are redacted.
    """
    if not is_valid_dns_subdomain(pod):
        return {"ok": False, "error": K8S_NAME_ERROR}
    if not is_valid_dns_label(namespace):
        return {"ok": False, "error": K8S_NAMESPACE_ERROR}
    if container is not None and not is_valid_dns_label(container):
        return {"ok": False, "error": K8S_CONTAINER_ERROR}
    if not isinstance(previous, bool):
        return {"ok": False, "error": "Invalid value of previous, should be Boolean"}
    if not is_valid_lines(lines):
        return {"ok": False, "error": LINES_ERROR}

    cmd = f"kubectl logs --tail={lines} --namespace={shlex.quote(namespace)}"
    if container is not None:
        cmd += f" --container={shlex.quote(container)}"
    if previous:
        cmd += " --previous"
    if since is not None:
        safe_since = normalize_since_kubernetes(since)
        if safe_since is None:
            return {"ok": False, "error": K8S_SINCE_ERROR}
        # kubectl takes durations and timestamps through different flags
        flag = "--since" if is_go_duration(safe_since) else "--since-time"
        cmd += f" {flag}={shlex.quote(safe_since)}"
    cmd += f" {shlex.quote(pod)}"
    return redact_secrets_in_result(
        run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey))

@mcp.tool(annotations=READ_ONLY)
def get_kubectl_describe(
    resource_type: str,
    name: str,
    host: str,
    user: str,
    namespace: str = "default",
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    kubectl describe of one resource (pod, node, deployment, service, ...; not secrets or
    configmaps): status, conditions, events. Environment values and values that look like
    secrets are redacted.
    """
    safe_type = normalize_k8s_resource_type(resource_type)
    if safe_type is None:
        return {"ok": False, "error": K8S_RESOURCE_TYPE_ERROR}
    if not is_valid_dns_subdomain(name):
        return {"ok": False, "error": K8S_NAME_ERROR}
    if not is_valid_dns_label(namespace):
        return {"ok": False, "error": K8S_NAMESPACE_ERROR}

    cmd = f"kubectl describe {safe_type} {shlex.quote(name)} --namespace={shlex.quote(namespace)}"
    result = run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)
    return redact_secrets_in_result(result, redactor=redact_k8s_describe)

@mcp.tool(annotations=READ_ONLY)
def get_kubectl_events(
    host: str,
    user: str,
    namespace: Optional[str] = None,
    warnings_only: bool = False,
    lines: int = 200,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Recent kubernetes events, all namespaces unless namespace is given. Call first when you
    don't know what is wrong in a cluster. Values that look like secrets are redacted.
    """
    if namespace is not None and not is_valid_dns_label(namespace):
        return {"ok": False, "error": K8S_NAMESPACE_ERROR}
    if not isinstance(warnings_only, bool):
        return {"ok": False, "error": "Invalid value of warnings_only, should be Boolean"}
    if not is_valid_lines(lines):
        return {"ok": False, "error": LINES_ERROR}

    cmd = "kubectl get events --sort-by=.lastTimestamp"
    cmd += " --all-namespaces" if namespace is None else f" --namespace={shlex.quote(namespace)}"
    if warnings_only:
        cmd += " --field-selector=type=Warning"
    cmd = tail_keeping_header(cmd, lines)
    return redact_secrets_in_result(
        run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey))

# ---- Kubernetes: crictl (node level) ----

@mcp.tool(annotations=READ_ONLY)
def get_crictl_ps(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    All CRI containers on a kubernetes node, exited ones too (crictl ps --all).
    """
    cmd = "crictl ps --all"
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

@mcp.tool(annotations=READ_ONLY)
def get_crictl_images(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Images in the node's CRI runtime (crictl images).
    """
    cmd = "crictl images"
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

@mcp.tool(annotations=READ_ONLY)
def get_crictl_imagefsinfo(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Usage of the CRI image filesystem (crictl imagefsinfo), for DiskPressure.
    """
    cmd = "crictl imagefsinfo"
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

@mcp.tool(annotations=READ_ONLY)
def get_crictl_logs(
    container_id: str,
    host: str,
    user: str,
    lines: int = 200,
    since: Optional[str] = None,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    The last `lines` log lines of one CRI container (crictl logs); works with the API server
    down. Values that look like secrets are redacted.
    """
    if not is_valid_container_id(container_id):
        return {"ok": False, "error": "Invalid container_id, should be 12 to 64 lowercase hex characters"}
    if not is_valid_lines(lines):
        return {"ok": False, "error": LINES_ERROR}

    cmd = f"crictl logs --tail={lines}"
    if since is not None:
        safe_since = normalize_since_kubernetes(since)
        if safe_since is None:
            return {"ok": False, "error": K8S_SINCE_ERROR}
        cmd += f" --since={shlex.quote(safe_since)}"
    # crictl replays the container's stderr on stderr; merge to keep the lines in order
    cmd += f" {shlex.quote(container_id)} 2>&1"
    return redact_secrets_in_result(
        run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey))

def redact_env_values(obj: Any) -> Any:
    """Returns a copy of parsed JSON with the values of every 'env' / 'envs' entry replaced
    by '<redacted>'. Variable names are kept: ['A=1'] -> ['A=<redacted>'],
    [{'key': 'A', 'value': '1'}] -> [{'key': 'A', 'value': '<redacted>'}]."""
    def redact_entry(entry: Any) -> Any:
        if isinstance(entry, str):
            return f"{entry.partition('=')[0]}={REDACTED}"
        if isinstance(entry, dict):
            return {k: (v if k in ("key", "name") else REDACTED) for k, v in entry.items()}
        return REDACTED

    if isinstance(obj, dict):
        redacted = {}
        for key, value in obj.items():
            if isinstance(key, str) and key.lower() in ("env", "envs"):
                redacted[key] = [redact_entry(e) for e in value] if isinstance(value, list) else REDACTED
            else:
                redacted[key] = redact_env_values(value)
        return redacted
    if isinstance(obj, list):
        return [redact_env_values(item) for item in obj]
    return obj

def _redact_env_in_json_stdout(result: Dict[str, Any]) -> Dict[str, Any]:
    """Redacts env values in the JSON stdout of a run_ssh_command result.
    Output that cannot be parsed is dropped rather than returned unredacted."""
    data = result.get("data")
    if not data or not data.get("stdout"):
        return result
    try:
        parsed = json.loads(data["stdout"])
    except ValueError:
        data["stdout"] = ""
        result["ok"] = False
        result["error"] = "Output was not valid JSON; it was dropped, since env values could not be redacted."
        return result
    data["stdout"] = json.dumps(redact_env_values(parsed), indent=1)
    return result

@mcp.tool(annotations=READ_ONLY)
def get_crictl_inspect(
    container_id: str,
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    crictl inspect of one container: state, exit reason, image, mounts. Environment values
    are redacted.
    """
    if not is_valid_container_id(container_id):
        return {"ok": False, "error": "Invalid container_id, should be 12 to 64 lowercase hex characters"}

    cmd = f"crictl inspect --output json {shlex.quote(container_id)}"
    result = run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)
    return _redact_env_in_json_stdout(result)

@mcp.tool(annotations=READ_ONLY)
def get_crictl_inspect_image(
    image: str,
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    crictl inspecti of one image: tags, digests, size, entrypoint, layers. Environment
    values are redacted.
    """
    if not is_valid_image_ref(image):
        return {"ok": False, "error": IMAGE_ERROR}

    cmd = f"crictl inspecti --output json {shlex.quote(image)}"
    result = run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)
    return _redact_env_in_json_stdout(result)

# Process names of the cron daemons: Vixie/Debian cron, cronie and BusyBox (crond), fcron, dcron
CRON_DAEMON_NAMES = ("cron", "crond", "fcron", "dcron")

def cron_daemon_check_cmd(proc_dir: str = "/proc") -> str:
    """Builds a command that prints one line saying whether a cron daemon is running, found
    by its process name in /proc/<pid>/comm (no ps needed, so BusyBox works too):
      # cron daemon: running: cron (pid 612)
      # cron daemon: NOT RUNNING (...): scheduled jobs are not executed
      # cron daemon: cannot tell: ...   - a non-root user on a /proc mounted with hidepid
    It always exits 0. proc_dir is there for the tests."""
    names = "|".join(CRON_DAEMON_NAMES)
    proc = shlex.quote(proc_dir)
    hidepid_check = (
        "awk '$2 == \"/proc\" && $4 ~ /(^|,)hidepid=([12]|invisible|noaccess)(,|$)/ { f = 1 } "
        f"END {{ exit !f }}' {shlex.quote(proc_dir + '/mounts')}"
    )
    return (
        f"cron_found=; for d in {proc}/[0-9]*; do "
        # read, not cat: no process per /proc entry. A process can end between the glob and the read.
        '{ read -r c < "$d/comm"; } 2>/dev/null || continue; '
        f'case "$c" in {names}) cron_found="$cron_found $c (pid ${{d##*/}})," ;; esac; done; '
        'if [ -n "$cron_found" ]; then echo "# cron daemon: running:${cron_found%,}"; '
        f'elif [ "$(id -u)" != 0 ] && {hidepid_check}; then '
        "echo '# cron daemon: cannot tell: /proc is mounted with hidepid, so the processes of other users are hidden'; "
        f"else echo '# cron daemon: NOT RUNNING (no {', '.join(CRON_DAEMON_NAMES)} process): "
        "scheduled jobs are not executed'; fi"
    )

CRONTAB_LIST_CMD = (
    "if ! command -v crontab >/dev/null 2>&1; then echo 'crontab is not installed on this host' >&2; exit 127; fi; "
    'out=$(crontab -l 2>&1); rc=$?; '
    """if [ "$rc" -eq 0 ]; then if [ -n "$out" ]; then printf '%s\\n' "$out"; """
    """else echo "# the crontab of the login user ($(id -un)) is empty"; fi; """
    # No crontab is an answer, not a failure: "no crontab for <user>" (Vixie cron, cronie),
    # "can't open '<user>': No such file or directory" (BusyBox). Anything else still fails.
    """else case "$out" in *"no crontab for "*|*"can't open"*"No such file"*) """
    """echo "# no crontab for the login user ($(id -un))" ;; """
    """*) printf '%s\\n' "$out" >&2; exit "$rc" ;; esac; fi"""
)

def crontab_tasks_cmd(proc_dir: str = "/proc") -> str:
    """Builds the get_crontab_tasks command. proc_dir is there for the tests."""
    return f"{cron_daemon_check_cmd(proc_dir)}; {CRONTAB_LIST_CMD}"

@mcp.tool(annotations=READ_ONLY)
def get_crontab_tasks(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    The login user's crontab (crontab -l). All users: get_cron_jobs. Values that look like
    secrets are redacted.
    """
    cmd = crontab_tasks_cmd()
    result = run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)
    return redact_secrets_in_result(result)

CRON_JOBS_MAX_LINES_PER_FILE = 200
CRON_JOBS_PLAIN_NOTE = (
    "# not run as root (no sudo -n / doas -n access): only the cron files the login user "
    "can read are shown; user crontabs usually need root"
)
# Run as one `sh -c` (through sudo -n / doas -n when possible): user crontabs are readable
# by root only, and their directory often cannot even be listed by others. Comments and
# blank lines are left out; environment lines (MAILTO, PATH, ...) stay, they explain
# failing jobs. run-parts directories are listed by script name only.
# Debian: /var/spool/cron/crontabs/<user>; RHEL (cronie): /var/spool/cron/<user>;
# Alpine (BusyBox): /etc/crontabs/<user>, with /var/spool/cron/crontabs a symlink to it -
# a directory is read once however it is reached. The script always exits 0.
# @ROOT@ is a path prefix, empty except in the tests.
CRON_JOBS_SCRIPT = r"""print_file() {
    if [ ! -r "$1" ]; then echo "# $1 is not readable by $(id -un)"; return; fi
    awk -v max=@MAX@ '/^[ \t]*(#|$)/ { next } { n++; if (n <= max) print }
        END { if (n > max) printf "# ... %d more lines not shown\n", n - max; if (!n) print "# (only comments or empty lines)" }' "$1"
}
found=0
for f in @ROOT@/etc/crontab @ROOT@/etc/anacrontab @ROOT@/etc/cron.d/*; do
    [ -f "$f" ] || continue
    found=$((found + 1)); echo "# $f"; print_file "$f"
done
seen=
for dir in @ROOT@/var/spool/cron/crontabs @ROOT@/var/spool/cron @ROOT@/etc/crontabs; do
    [ -d "$dir" ] || continue
    real=$(readlink -f "$dir")
    case " $seen " in *" $real "*) continue ;; esac
    seen="$seen $real"
    for f in "$dir"/*; do
        [ -f "$f" ] || continue
        found=$((found + 1)); echo "# user crontab: ${f##*/} ($f)"; print_file "$f"
    done
done
header=
for d in @ROOT@/etc/cron.hourly @ROOT@/etc/cron.daily @ROOT@/etc/cron.weekly @ROOT@/etc/cron.monthly @ROOT@/etc/cron.yearly @ROOT@/etc/periodic/*; do
    [ -d "$d" ] || continue
    if [ -z "$header" ]; then header=1; echo "# run-parts directories (script names only)"; fi
    names=$(ls -A "$d" 2>/dev/null | grep -v '^\.placeholder$' | tr '\n' ' ')
    names=${names% }
    echo "$d: ${names:-(empty)}"
done
[ "$found" -gt 0 ] || echo "# no crontab files found"
"""

def cron_jobs_cmd(root: str = "", proc_dir: str = "/proc") -> str:
    """Builds the get_cron_jobs command. root and proc_dir are there for the tests."""
    script = (CRON_JOBS_SCRIPT
              .replace("@ROOT@", shlex.quote(root) if root else "")
              .replace("@MAX@", str(CRON_JOBS_MAX_LINES_PER_FILE)))
    return (
        f"{cron_daemon_check_cmd(proc_dir)}; "
        f"{as_root_or_plain(f'sh -c {shlex.quote(script)}', CRON_JOBS_PLAIN_NOTE)}"
    )

@mcp.tool(annotations=READ_ONLY)
def get_cron_jobs(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Every cron job (system crontabs, run-parts scripts, user crontabs): as root for every
    user, else only what the login user can read. Timers: get_systemd_list_timers. Values
    that look like secrets are redacted.
    """
    cmd = cron_jobs_cmd()
    result = run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)
    return redact_secrets_in_result(result)

LISTENING_SOCKETS_PLAIN_NOTE = (
    "# not run as root (no sudo -n / doas -n access): "
    "process names are shown only for the login user's own sockets"
)
LISTENING_SOCKETS_CMD = (
    "if command -v ss >/dev/null 2>&1; then "
    f"{as_root_or_plain('ss -tulpn', LISTENING_SOCKETS_PLAIN_NOTE)}; "
    "elif command -v netstat >/dev/null 2>&1; then "
    "echo '# ss is not installed: netstat -tulnp'; "
    f"{as_root_or_plain('netstat -tulnp', LISTENING_SOCKETS_PLAIN_NOTE)}; "
    "else echo 'neither ss nor netstat is installed on this host' >&2; exit 127; fi"
)

@mcp.tool(annotations=READ_ONLY)
def get_listening_sockets(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Listening TCP and UDP ports with their processes (ss -tulpn).
    """
    cmd = LISTENING_SOCKETS_CMD
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

SOCKET_SUMMARY_TOP_MAX = 200
# netstat state names (ESTABLISHED, TIME_WAIT, FIN_WAIT1, ...) as ss prints them.
# Both socket tools also skip a line they have already seen: netstat reads /proc/net/tcp in
# chunks, and when sockets come and go during the read it can print one twice (seen on
# BusyBox under load). Two identical lines are the same socket: same addresses, same state.
NETSTAT_STATE_AWK = r"""
function ss_state(s) {
    if (s == "ESTABLISHED") s = "ESTAB"
    gsub(/_/, "-", s); sub(/WAIT1$/, "WAIT-1", s); sub(/WAIT2$/, "WAIT-2", s)
    return s
}
"""
SOCKET_SUMMARY_NO_SS_NOTE = "# ss is not installed: counted from netstat -tanp (no ss -s totals)"
# Counts the TCP sockets of `ss -tanp` or `netstat -tanp` (told apart by their rows: netstat
# ones start with tcp/tcp6) so that no raw line leaves the host: sockets by state, then
# connections by state x direction x port x process, then peers of ESTAB connections.
# A connection is inbound when its local port is a listening port (counted by that port),
# else outbound (counted by peer address:port). netstat states are renamed to ss ones.
# "# " lines (the not-run-as-root and no-ss notes) are printed first. Without a header
# line (ss / netstat failed) nothing is printed, so the failure is not dressed up as data.
# Top N is picked in awk: no sort pipe, whose output could overtake awk's own; and no
# `x in arr`, which BusyBox awk gets wrong.
SOCKET_SUMMARY_AWK = NETSTAT_STATE_AWK + r"""
function print_top(c, n,    k, i, bk, best, groups) {
    for (k in c) groups++
    for (i = 1; i <= n; i++) {
        bk = ""
        for (k in c) if (bk == "" || c[k] > best || (c[k] == best && k < bk)) { bk = k; best = c[k] }
        if (bk == "") break
        printf "%5d  %s\n", best, bk
        delete c[bk]
    }
    return groups
}
function addr(peer,    ip, p) {
    ip = peer; sub(/:[^:]*$/, "", ip); gsub(/^\[|\]$/, "", ip); sub(/%.*/, "", ip); sub(/^::ffff:/, "", ip)
    p = peer; sub(/.*:/, "", p)
    pport = p
    return ip
}
function row(    lport) {
    lport = local; sub(/.*:/, "", lport)
    states[state]++
    if (state == "LISTEN") { listen[lport] = 1; listening++; return }
    n++; rs[n] = state; rl[n] = lport; rp[n] = peer; rproc[n] = proc
}
/^# / { note[++nn] = $0; next }
$1 == "State" || $1 == "Proto" { seen = 1; next }
$1 == "Active" { next }
# a socket listed twice (see NETSTAT_STATE_AWK) is counted once
dup[$0]++ { next }
$1 ~ /^tcp/ {
    # BusyBox netstat shows argv[0], which sshd rewrites to "sshd-session: user [priv]"
    state = ss_state($6); local = $4; peer = $5; proc = $7; sub(/^[0-9]+\//, "", proc); sub(/:$/, "", proc)
    if (proc == "") proc = "-"
    row()
    next
}
NF >= 5 {
    state = $1; local = $4; peer = $5; proc = "-"
    if (match($0, /users:\(\("[^"]+"/)) proc = substr($0, RSTART + 9, RLENGTH - 10)
    row()
}
END {
    for (i = 1; i <= nn; i++) print note[i]
    if (!seen) exit
    print "== TCP sockets by state"
    print "count  state"
    print_top(states, 50)
    for (i = 1; i <= n; i++) {
        ip = addr(rp[i])
        if (listen[rl[i]] == 1) where = ":" rl[i]
        else where = (ip ~ /:/) ? "[" ip "]:" pport : ip ":" pport
        conn[sprintf("%-11s %-4s %-22s %s", rs[i], (listen[rl[i]] == 1) ? "in" : "out", where, rproc[i])]++
        if (rs[i] == "ESTAB") peers[ip]++
    }
    for (k in conn) groups++
    for (k in peers) npeers++
    print ""
    printf "== TCP connections by state, direction, port and process: top %d of %d groups (%d connections; %d listening sockets: see get_listening_sockets)\n", top, groups, n, listening
    print "count  state       dir  local port / peer      process"
    print_top(conn, top)
    print ""
    printf "== peers of ESTAB connections: top %d of %d\n", top, npeers
    print "count  peer"
    print_top(peers, top)
}
"""

def tcp_sockets_cmd(no_ss_note: str) -> str:
    """`ss -tanp`, or BusyBox `netstat -tanp` after no_ss_note where ss is missing: every TCP
    socket with its process. -p needs root for other users' sockets: through sudo -n /
    doas -n, else as the login user after a note. Shared by get_socket_summary and
    get_tcp_connections."""
    return (
        "if command -v ss >/dev/null 2>&1; then "
        f"{as_root_or_plain('ss -tanp', LISTENING_SOCKETS_PLAIN_NOTE)}; "
        "elif command -v netstat >/dev/null 2>&1; then "
        f"echo {shlex.quote(no_ss_note)}; "
        f"{as_root_or_plain('netstat -tanp', LISTENING_SOCKETS_PLAIN_NOTE)}; "
        "else echo 'neither ss nor netstat is installed on this host' >&2; exit 127; fi"
    )

def socket_summary_cmd(top: int) -> str:
    """Builds the get_socket_summary command: `ss -s`, then tcp_sockets_cmd counted on the
    host by SOCKET_SUMMARY_AWK. The caller must have validated top."""
    rows = tcp_sockets_cmd(SOCKET_SUMMARY_NO_SS_NOTE)
    return (
        "set -o pipefail; LC_ALL=C; export LC_ALL; "
        # ss -s ends with a blank line of its own
        "if command -v ss >/dev/null 2>&1; then echo '== ss -s'; ss -s || exit; fi; "
        f"{{ {rows}; }} | awk -v top={top} {shlex.quote(SOCKET_SUMMARY_AWK)}"
    )

@mcp.tool(annotations=READ_ONLY)
def get_socket_summary(
    host: str,
    user: str,
    top: int = 20,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    TCP connections counted by state, port, process and peer: leaks (CLOSE-WAIT), port
    exhaustion (TIME-WAIT), dead upstreams (SYN-SENT), floods, full pools.
    """
    if isinstance(top, bool) or not isinstance(top, int) or not 1 <= top <= SOCKET_SUMMARY_TOP_MAX:
        return {"ok": False, "error": f"Invalid value of top, should be an integer from 1 to {SOCKET_SUMMARY_TOP_MAX}"}
    cmd = socket_summary_cmd(top)
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

TCP_CONNECTIONS_NO_SS_NOTE = "# ss is not installed: netstat -tanp"
# the state parameter of get_tcp_connections (ss state names) -> the State column of ss
TCP_STATES = {
    "established": "ESTAB", "syn-sent": "SYN-SENT", "syn-recv": "SYN-RECV",
    "fin-wait-1": "FIN-WAIT-1", "fin-wait-2": "FIN-WAIT-2", "time-wait": "TIME-WAIT",
    "close-wait": "CLOSE-WAIT", "last-ack": "LAST-ACK", "closing": "CLOSING", "listening": "LISTEN",
}
TCP_STATE_ERROR = "Invalid value of state, should be one of: all, " + ", ".join(TCP_STATES)
# "all" and the keys of TCP_STATES (a test keeps the two the same)
TcpState = Annotated[
    Literal["all", "established", "syn-sent", "syn-recv", "fin-wait-1", "fin-wait-2", "time-wait",
            "close-wait", "last-ack", "closing", "listening"],
    BeforeValidator(lowercase_enum_value),
]
TCP_CONNECTIONS_DEFAULT_LINES = 200
# Keeps the rows of `ss -tanp` / `netstat -tanp` in the given state (ss name, "" for all)
# whose local or peer port is the given one ("" for any), the header and the first `lines`
# of them, as the tool printed them. The filter is here, not in ss: `ss state X` drops the
# State column and BusyBox netstat has no filter, so both paths keep their own columns.
# "# " lines (notes) pass through. Without a header line (ss / netstat failed) nothing
# is printed, so the failure is not dressed up as an empty list.
TCP_CONNECTIONS_AWK = NETSTAT_STATE_AWK + r"""
function port_of(a) { sub(/.*:/, "", a); return a }
/^# / { print; next }
$1 == "State" || $1 == "Proto" { header = $0; next }
$1 == "Active" { next }
# a socket listed twice (see NETSTAT_STATE_AWK) is listed once
dup[$0]++ { next }
{
    if ($1 ~ /^tcp/) { st = ss_state($6); l = $4; p = $5 }
    else if (NF >= 5) { st = $1; l = $4; p = $5 }
    else next
    if (state != "" && st != state) next
    if (port != "" && port_of(l) != port && port_of(p) != port) next
    m++
    if (m <= lines) row[m] = $0
}
END {
    if (header == "") exit
    print header
    for (i = 1; i <= m && i <= lines; i++) print row[i]
    if (m == 0) print "# no TCP socket matches"
    else if (m > lines) printf "# showing the first %d of %d matching sockets: narrow with state / port, or raise lines\n", lines, m
}
"""

def tcp_connections_cmd(state: Optional[str], tcp_port: Optional[int], lines: int) -> str:
    """Builds the get_tcp_connections command: tcp_sockets_cmd filtered and capped on the
    host by TCP_CONNECTIONS_AWK. The caller must have validated state (a TCP_STATES key or
    None), tcp_port and lines."""
    awk_vars = (
        f"-v state={shlex.quote(TCP_STATES[state] if state else '')} "
        f"-v port={tcp_port if tcp_port is not None else ''} -v lines={lines}"
    )
    return (
        "set -o pipefail; LC_ALL=C; export LC_ALL; "
        f"{{ {tcp_sockets_cmd(TCP_CONNECTIONS_NO_SS_NOTE)}; }} | awk {awk_vars} {shlex.quote(TCP_CONNECTIONS_AWK)}"
    )

@mcp.tool(annotations=READ_ONLY)
def get_tcp_connections(
    host: str,
    user: str,
    state: Optional[TcpState] = None,
    tcp_port: Optional[int] = None,
    lines: int = TCP_CONNECTIONS_DEFAULT_LINES,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Individual TCP sockets (ss -tanp), filtered by state and tcp_port (local or peer): who
    holds what get_socket_summary counted.
    """
    if state is not None and not isinstance(state, str):
        return {"ok": False, "error": TCP_STATE_ERROR}
    if state is not None and state.lower() == "all":
        state = None
    if state is not None and state.lower() not in TCP_STATES:
        return {"ok": False, "error": TCP_STATE_ERROR}
    if tcp_port is not None and not is_valid_tcp_port(tcp_port):
        return {"ok": False, "error": "Invalid value of tcp_port, should be Integer from 1 to 65535"}
    if not is_valid_lines(lines):
        return {"ok": False, "error": LINES_ERROR}
    cmd = tcp_connections_cmd(state.lower() if state else None, tcp_port, lines)
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

# Step 1, the only part that needs root: for every process whose /proc entry can be read,
# a "P <pid> <name> <executable>" line and an "F <file>" line per file it has mapped as
# executable code (its shared libraries). Kernel threads have no executable and are skipped,
# as is a process that exits half-way. A file replaced or deleted after the process loaded it
# (an upgrade) has the kernel's " (deleted)" mark; it is moved to a last column "deleted",
# so the path stays clean for the package lookup: the process still runs the old code and
# needs a restart. Files only opened (logs, data, sockets: /proc/<pid>/fd) are not read.
PROCESS_EXECUTABLE_FILES_PROC_SCRIPT = r"""for d in /proc/[0-9]*; do
exe=$(readlink "$d/exe" 2>/dev/null) && [ -n "$exe" ] || continue
read -r comm 2>/dev/null < "$d/comm" || continue
files=$(awk '$2 ~ /x/ && index($0, "/") { p = substr($0, index($0, "/")); m = (sub(/ \(deleted\)$/, "", p) ? "\tdeleted" : ""); if (!seen[p m]++) print "F\t" p m }' "$d/maps" 2>/dev/null) || continue
printf 'P\t%s\t%s\t%s' "${d#/proc/}" "$comm" "${exe% (deleted)}"
case $exe in *' (deleted)') printf '\tdeleted' ;; esac
printf '\n'
[ -z "$files" ] || printf '%s\n' "$files"
done"""
PROCESS_EXECUTABLE_FILES_PLAIN_NOTE = (
    "# not run as root (no sudo -n / doas -n access): "
    "only the login user's own processes are listed"
)
# Step 2: every distinct file of step 1, in both spellings of a merged /usr (the kernel
# says /usr/lib/x where the package database may say /lib/x, or the other way round).
PROCESS_EXECUTABLE_FILES_PATHS = (
    r"""awk -F'\t' '{ p = ($1 == "P") ? $4 : $2 } p == "" || seen[p]++ { next } { print p } """
    r"""p ~ /^\/usr\/(s?bin|lib[^\/]*)\// { print substr(p, 5) } """
    r"""p ~ /^\/(s?bin|lib[^\/]*)\// { print "/usr" p }'"""
)
# Keeps the "package<TAB>file" lines (after the "#" line) whose file is in the list before it.
PROCESS_EXECUTABLE_FILES_OWNED = r"""awk -F'\t' '!listed { if ($0 == "#") listed = 1; else want[$0]; next } $2 in want'"""
# apk has no fast "who owns these files": the installed database lists them per package
# (P: package, F: directory, R: file name).
APK_DB_FILES = (
    """awk '/^P:/ { p = substr($0, 3) } /^F:/ { d = substr($0, 3) } """
    f"""/^R:/ {{ print p "\\t/" d "/" substr($0, 3) }}' {APK_DB_PATH}"""
)
PROCESS_EXECUTABLE_FILES_CMD = (
    f"PROC={shlex.quote(PROCESS_EXECUTABLE_FILES_PROC_SCRIPT)}; "
    f"""out=$({as_root_or_plain('sh -c "$PROC"', PROCESS_EXECUTABLE_FILES_PLAIN_NOTE)}) || exit; """
    """printf '%s\\n' "$out"; """
    f"""paths=$(printf '%s\\n' "$out" | {PROCESS_EXECUTABLE_FILES_PATHS}); """
    # dpkg-query -S exits 1 when one of the files has no owner; the others are still printed
    "if command -v dpkg-query >/dev/null 2>&1; then echo '# owners: dpkg-query -S'; "
    """printf '%s\\n' "$paths" | xargs -d '\\n' dpkg-query -S 2>/dev/null; true; """
    "elif command -v rpm >/dev/null 2>&1; then echo '# owners: package, file'; "
    """{ printf '%s\\n#\\n' "$paths"; rpm -qa --qf '[%{=NAME}\\t%{FILENAMES}\\n]'; } | """
    f"{PROCESS_EXECUTABLE_FILES_OWNED}; "
    f"elif [ -r {APK_DB_PATH} ]; then echo '# owners: package, file'; "
    f"""{{ printf '%s\\n#\\n' "$paths"; {APK_DB_FILES}; }} | {PROCESS_EXECUTABLE_FILES_OWNED}; """
    "else echo '# owners: unknown (no dpkg, rpm or apk package database)'; fi"
)

@mcp.tool(annotations=READ_ONLY)
def get_process_executable_files(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    The executable and libraries of every process, with their packages: who loads a library,
    and who needs a restart after an upgrade ('deleted'). Open files: get_open_files.
    """
    cmd = PROCESS_EXECUTABLE_FILES_CMD
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

# A process name is matched against /proc/<pid>/comm: what ps shows as COMM, at most 15
# characters (the kernel cuts longer names: systemd-journald is "systemd-journal"). The kernel
# allows nearly any byte there; this is the set real names use, so that a name never brings
# shell or regex syntax (it is compared as a string on the host, not passed to pgrep).
PROCESS_NAME_MAX = 15
PROCESS_NAME_CHARS = r"A-Za-z0-9._@:+/()\-"
PROCESS_NAME_PATTERN = re.compile(rf"[{PROCESS_NAME_CHARS}]([{PROCESS_NAME_CHARS} ]*[{PROCESS_NAME_CHARS}])?")
PROCESS_NAME_RULES = (
    f"A process name is its COMM, as ps shows it: at most {PROCESS_NAME_MAX} characters "
    "(longer names are cut by the kernel, e.g. 'systemd-journal' for systemd-journald), "
    "ASCII letters, digits and . _ - : / @ + ( ), spaces only inside (e.g. nginx, php-fpm8.2, "
    "kube-apiserver, (sd-pam))."
)

def process_name_error(name: Any) -> Optional[str]:
    """Says what is wrong with a process name, or returns None when it is valid."""
    if not isinstance(name, str):
        return f"Invalid name: it must be a string, got {type(name).__name__}. {PROCESS_NAME_RULES}"
    if name == "":
        return f"Invalid name: it is empty. {PROCESS_NAME_RULES}"
    shown = repr(name[:40]) + ("..." if len(name) > 40 else "")
    if len(name) > PROCESS_NAME_MAX:
        return f"Invalid name {shown}: it is {len(name)} characters long. {PROCESS_NAME_RULES}"
    if not PROCESS_NAME_PATTERN.fullmatch(name):
        bad = sorted(set(re.sub(rf"[{PROCESS_NAME_CHARS} ]", "", name)))
        what = f"it contains {', '.join(repr(c) for c in bad)}" if bad else "it starts or ends with a space"
        return f"Invalid name {shown}: {what}. {PROCESS_NAME_RULES}"
    return None

# At most this many processes are described when name matches several (php-fpm workers).
PROCESS_INFO_MAX_PROCESSES = 5
# The exit code of PROCESS_INFO_SCRIPT for "no such process" and "the PID has another name",
# with the reason on stdout: unlike a sudo refusal, it must not trigger the plain re-run.
PROCESS_INFO_NOT_FOUND = 3
# /proc/<pid>/status fields worth showing; the rest (signal masks, NUMA lists) is noise
PROCESS_INFO_STATUS_FIELDS = (
    "Name", "State", "Tgid", "PPid", "Uid", "Gid", "Threads", "VmPeak", "VmSize", "VmHWM",
    "VmRSS", "RssAnon", "RssFile", "RssShmem", "VmSwap", "voluntary_ctxt_switches",
    "nonvoluntary_ctxt_switches", "CapEff", "NoNewPrivs", "Seccomp", "Cpus_allowed_list",
)
# $1 = pid or '', $2 = name or '': validated by the tool, passed as arguments, never as code.
# Not /proc/<pid>/environ (where secrets are), and of /proc/<pid>/fd only the count.
PROCESS_INFO_SCRIPT = r"""pid=$1; name=$2; max=@MAX@; notfound=@NOTFOUND@
me=$(id -un)
if [ "$(id -u)" = 0 ]; then seen=; else seen=" for $me (not root: other users' processes are hidden if /proc is mounted with hidepid)"; fi
if [ -n "$pid" ]; then
    if ! { IFS= read -r comm < "/proc/$pid/comm"; } 2>/dev/null; then echo "no process with PID $pid$seen"; exit "$notfound"; fi
    if [ -n "$name" ] && [ "$comm" != "$name" ]; then
        echo "PID $pid is '$comm', not '$name': the process may have exited and its PID been given to another one"
        exit "$notfound"
    fi
    pids=$pid
else
    pids=$(for d in /proc/[0-9]*; do { IFS= read -r c < "$d/comm"; } 2>/dev/null || continue; [ "$c" = "$name" ] && echo "${d#/proc/}"; done | sort -n)
    [ -n "$pids" ] || { echo "no process named '$name'$seen"; exit "$notfound"; }
    n=$(printf '%s\n' "$pids" | wc -l | tr -d ' ')
    if [ "$n" -gt "$max" ]; then
        echo "# $n processes are named '$name': the $max with the lowest PIDs are shown"
        pids=$(printf '%s\n' "$pids" | head -n "$max")
    fi
fi
for p in $pids; do
    d=/proc/$p
    { IFS= read -r comm < "$d/comm"; } 2>/dev/null || { echo "=== PID $p: exited"; continue; }
    echo "=== PID $p ($comm)"
    echo "# ps"
    if ps -V 2>&1 | grep -q procps; then
        ps -ww -p "$p" -o pid,ppid,user,stat,ni,etimes,lstart,%cpu,%mem,rss,vsz,nlwp,wchan:32,args
    else
        echo "# BusyBox ps: no %CPU, %MEM, threads or wait channel; ELAPSED is the time since it started"
        ps -o pid,ppid,user,stat,nice,etime,time,rss,vsz,args | awk -v p="$p" 'NR == 1 || $1 == p'
    fi
    echo "# $d/status"
    grep -E '^(@FIELDS@):' "$d/status" 2>/dev/null
    echo "# $d/cgroup (the systemd unit or container the process belongs to)"
    cat "$d/cgroup" 2>/dev/null
    echo "# open file descriptors ($d/fd), to compare with Max open files in limits"
    if fds=$(ls -A "$d/fd" 2>/dev/null); then echo "open: $(printf '%s\n' "$fds" | grep -c .)"; else echo "open: not readable by $me"; fi
    echo "# $d/limits"
    cat "$d/limits" 2>/dev/null || echo "not readable by $me"
    echo "# $d/oom_score, oom_score_adj"
    echo "oom_score: $(cat "$d/oom_score" 2>/dev/null)"
    echo "oom_score_adj: $(cat "$d/oom_score_adj" 2>/dev/null)"
    echo "# $d/io (bytes the process made the disk read and write)"
    cat "$d/io" 2>/dev/null || echo "not readable by $me"
done""".replace("@MAX@", str(PROCESS_INFO_MAX_PROCESSES)).replace(
    "@NOTFOUND@", str(PROCESS_INFO_NOT_FOUND)).replace("@FIELDS@", "|".join(PROCESS_INFO_STATUS_FIELDS))
PROCESS_INFO_PLAIN_NOTE = (
    "# not run as root (no sudo -n / doas -n access): open files and I/O of other users' "
    "processes are not readable"
)

def process_info_cmd(pid: Optional[int], name: Optional[str]) -> str:
    """The command of get_process_info. pid and name must have been validated (is_valid_pid,
    process_name_error); they reach the script as its arguments $1 and $2."""
    # through sudo/doas first; "not found" (exit 3) is an answer, a refusal is not
    return as_root_script_cmd(
        PROCESS_INFO_SCRIPT, ["" if pid is None else str(pid), name or ""],
        PROCESS_INFO_PLAIN_NOTE, (0, PROCESS_INFO_NOT_FOUND),
    )

@mcp.tool(annotations=READ_ONLY)
def get_process_info(
    host: str,
    user: str,
    pid: Optional[int] = None,
    name: Optional[str] = None,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    One process by pid or name (exact, e.g. nginx): ps, status, cgroup, limits, OOM score,
    I/O. Values that look like secrets are redacted.
    """
    if pid is None and name is None:
        return {"ok": False, "error": "Give pid, or name, or both"}
    if pid is not None and not is_valid_pid(pid):
        return {"ok": False, "error": PID_ERROR}
    if name is not None:
        error = process_name_error(name)
        if error:
            return {"ok": False, "error": error}
    cmd = process_info_cmd(pid, name)
    result = run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)
    data = result.get("data")
    if isinstance(data, dict) and data.get("exit_code") == PROCESS_INFO_NOT_FOUND and "error" not in result:
        # the script's reason: "no process with PID 123", "PID 123 is 'bash', not 'nginx': ..."
        lines = (data.get("stdout") or "").strip().splitlines()
        result["error"] = lines[-1] if lines else "Process not found"
    return redact_secrets_in_result(result)

# ---- get_open_files: /proc/<pid>/fd of every process, like lsof ----
# See decision_records/get_open_files.md.
OPEN_FILES_DEFAULT_LINES = 200
# The exit code of OPEN_FILES_SCRIPT for "no such process" and "the PID has another name",
# with the reason on stdout: an answer of the root run, not a refusal (as get_process_info)
OPEN_FILES_NOT_FOUND = 3
OPEN_FILES_PLAIN_NOTE = (
    "# not run as root (no sudo -n / doas -n access): "
    "only the login user's own processes are listed"
)
OPEN_FILES_PATH_ERROR = (
    "Invalid path. Use an absolute path (e.g. '/var/log' or a mount point) without any of "
    "the characters |&;<>()$`{}"
)
# Reads `ls -l` of /proc/<pid>/fd/ directories ("<dir>:" before each when there are several;
# with one, the pid comes in -v pid) and prints, for the selected processes, an "L" line per
# open file to list: pid, command, fd, mode (r, w, rw), "deleted" or "-", path. Then "N <number
# of selected processes>" and, without a path filter, a "C" line counting what is not listed.
# Without a path filter, only files are listed: not sockets, pipes, anon_inodes, /dev, /proc,
# /sys or /memfd: (memory, not disk). The path filter comes in ENVIRON["P"]: awk -v would
# read backslashes in it as escapes.
OPEN_FILES_SCAN_AWK = r"""
function pick(p,   f, c) {
    f = "/proc/" p "/comm"; c = ""
    if ((getline c < f) <= 0 || c == "") c = "-"
    close(f); cur = p; comm = c
    keep = (name == "" || comm == name); if (keep) procs++
}
function kind(t) {
    if (t ~ /^socket:/) return "sockets"
    if (t ~ /^pipe:/) return "pipes"
    if (t ~ /^anon_inode:/) return "anon_inodes"
    if (t ~ /^\/dev\//) return "/dev"
    if (t !~ /^\// || t ~ /^\/memfd:/ || t ~ /^\/(proc|sys)\//) return "other"
    return "files"
}
BEGIN { P = ENVIRON["P"]; if (pid != "") pick(pid) }
!index($0, " -> ") && /\/fd\/?:$/ { d = $0; sub(/\/fd\/?:$/, "", d); sub(/.*\//, "", d); pick(d); next }
keep && index($0, " -> ") {
    i = index($0, " -> "); t = substr($0, i + 4)
    n = split(substr($0, 1, i - 1), a, " "); fd = a[n]
    mode = (substr($1, 2, 1) == "r" ? "r" : "") (substr($1, 3, 1) == "w" ? "w" : "")
    del = "-"; if (sub(/ \(deleted\)$/, "", t)) del = "deleted"
    if (P != "") {
        if (t !~ /^\// || t ~ /^\/memfd:/) next
        if (P != "/" && t != P && index(t, P "/") != 1) next
    } else {
        k = kind(t)
        if (k != "files") { also[k]++; next }
    }
    if (deleted == 1 && del != "deleted") { if (P == "") also["files, not deleted"]++; next }
    print "L\t" cur "\t" comm "\t" fd "\t" (mode == "" ? "-" : mode) "\t" del "\t" t
}
END {
    print "N\t" procs + 0
    if (P != "") exit
    split("files, not deleted|sockets|pipes|anon_inodes|/dev|other", order, "|")
    for (j = 1; j <= 6; j++) if (order[j] in also) line = line (line == "" ? "" : ", ") also[order[j]] " " order[j]
    if (line != "") print "C\t# also open, not listed: " line
}
"""
# Reads the listed rows with "size blocks block-size device inode" from stat -L appended, prints
# the table (at most `lines` rows) and the summary lines. A deleted file held by several
# processes or descriptors is counted once (device and inode), on the filesystem that
# /proc/self/mountinfo names for its device.
OPEN_FILES_REPORT_AWK = r"""
function human(b) {
    if (b >= 1073741824) return sprintf("%.1f GiB", b / 1073741824)
    if (b >= 1048576) return sprintf("%.1f MiB", b / 1048576)
    if (b >= 1024) return sprintf("%.1f KiB", b / 1024)
    return b " B"
}
BEGIN {
    while ((getline m < "/proc/self/mountinfo") > 0) { split(m, a, " "); if (!(a[3] in mnt)) mnt[a[3]] = a[5] }
}
NF >= 7 {
    split($7, s, " "); disk = (s[2] == "-") ? "-" : sprintf("%.0f", s[2] * s[3])
    if (++shown == 1) print "PID\tCOMMAND\tFD\tMODE\tSIZE\tON_DISK\tPATH"
    if (shown <= lines) print $1 "\t" $2 "\t" $3 "\t" $4 "\t" s[1] "\t" disk "\t" $6 ($5 == "deleted" ? "\tdeleted" : "")
    if (deleted == 1 && disk != "-" && !((s[4] ":" s[5]) in seen)) { seen[s[4] ":" s[5]]; files++; sum += disk; fs[s[4]] += disk }
}
END {
    if (total == 0) print "# no open file matches"
    else if (total > lines) print "# showing the first " lines " of " total " matching open files"
    if (files) {
        line = "# deleted files still open: " files " (each counted once), " human(sum) " on disk:"
        sep = " "
        for (d in fs) {
            mm = (int(d / 256) % 4096) ":" (d % 256 + int(d / 1048576) * 256)
            line = line sep ((mm in mnt) ? mnt[mm] : "device " mm) " " human(fs[d]); sep = "; "
        }
        print line
    }
}
"""
# $1 = pid or '', $2 = name or '', $3 = path or '', $4 = 1 for deleted files only, $5 = lines:
# validated by the tool, passed as arguments, never as code. Only names and sizes are read
# (ls -l, stat -L), never the contents. With deleted_only every match is sized (to sort by
# size and total it); otherwise only the rows shown, after sorting by pid and fd.
OPEN_FILES_SCRIPT = r"""pid=$1; name=$2; path=$3; deleted=$4; lines=$5; notfound=@NOTFOUND@
LC_ALL=C; export LC_ALL
tab=$(printf '\t')
if [ -n "$pid" ]; then
    [ -d "/proc/$pid" ] || { echo "no process with PID $pid"; exit "$notfound"; }
    ls "/proc/$pid/fd/" >/dev/null 2>&1 || { echo "cannot read /proc/$pid/fd as $(id -un)"; exit 1; }
    set -- "/proc/$pid/fd/"
else
    set -- /proc/[0-9]*/fd/
fi
scan=$(ls -l "$@" 2>/dev/null | P=$path awk -v pid="$pid" -v name="$name" -v deleted="$deleted" '@SCAN@')
if [ -n "$name" ] && [ "$(printf '%s\n' "$scan" | awk -F'\t' '$1 == "N" { print $2 }')" = 0 ]; then
    if [ -n "$pid" ]; then echo "PID $pid is not '$name': the process may have exited and its PID been given to another one"
    else echo "no process named '$name'"; fi
    exit "$notfound"
fi
rows=$(printf '%s\n' "$scan" | awk -F'\t' '$1 == "L" { print substr($0, 3) }')
total=$(printf '%s\n' "$rows" | grep -c .)
if [ "$deleted" = 1 ]; then shown=$rows; else shown=$(printf '%s\n' "$rows" | sort -t "$tab" -k1,1n -k3,3n | head -n "$lines"); fi
printf '%s\n' "$shown" | while IFS=$tab read -r p c fd mode del f; do
    [ -n "$f" ] || continue
    s=$(stat -L -c '%s %b %B %d %i' "/proc/$p/fd/$fd" 2>/dev/null) || s='- - - - -'
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$p" "$c" "$fd" "$mode" "$del" "$f" "$s"
done | if [ "$deleted" = 1 ]; then
    awk -F'\t' '{ split($7, s, " "); print sprintf("%.0f", (s[2] == "-") ? 0 : s[2] * s[3]) "\t" $0 }' | sort -t "$tab" -k1,1nr -k2,2n -k4,4n | cut -f2-
else cat; fi | awk -F'\t' -v deleted="$deleted" -v lines="$lines" -v total="$total" '@REPORT@'
printf '%s\n' "$scan" | awk -F'\t' '$1 == "C" { print substr($0, 3) }'
""".replace("@NOTFOUND@", str(OPEN_FILES_NOT_FOUND)).replace(
    "@SCAN@", OPEN_FILES_SCAN_AWK.strip()).replace("@REPORT@", OPEN_FILES_REPORT_AWK.strip())

def open_files_cmd(
    pid: Optional[int], name: Optional[str], path: Optional[str], deleted_only: bool, lines: int,
) -> str:
    """The command of get_open_files. Every value must have been validated by the tool; they
    reach OPEN_FILES_SCRIPT as its arguments $1-$5."""
    args = ["" if pid is None else str(pid), name or "", path or "", "1" if deleted_only else "0", str(lines)]
    return as_root_script_cmd(OPEN_FILES_SCRIPT, args, OPEN_FILES_PLAIN_NOTE, (0, OPEN_FILES_NOT_FOUND))

@mcp.tool(annotations=READ_ONLY)
def get_open_files(
    host: str,
    user: str,
    pid: Optional[int] = None,
    name: Optional[str] = None,
    path: Optional[str] = None,
    deleted_only: bool = False,
    lines: int = OPEN_FILES_DEFAULT_LINES,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Open files of processes, like lsof, by pid, name or path. deleted_only=True: deleted
    files still taking space, when du cannot explain a full disk.
    """
    if pid is not None and not is_valid_pid(pid):
        return {"ok": False, "error": PID_ERROR}
    if name is not None:
        error = process_name_error(name)
        if error:
            return {"ok": False, "error": error}
    if path is not None:
        if not isinstance(path, str):
            return {"ok": False, "error": OPEN_FILES_PATH_ERROR}
        # the remote host is Linux whatever this one is; normpath keeps a leading '//'
        path = posixpath.normpath(path)
        if path.startswith("//"):
            path = "/" + path.lstrip("/")
        if not path.startswith("/") or re.search(FORBIDDEN_CHARS, path):
            return {"ok": False, "error": OPEN_FILES_PATH_ERROR}
    if not isinstance(deleted_only, bool):
        return {"ok": False, "error": "Invalid value of deleted_only, should be Boolean"}
    if not is_valid_lines(lines):
        return {"ok": False, "error": LINES_ERROR}
    cmd = open_files_cmd(pid, name, path, deleted_only, lines)
    result = run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)
    data = result.get("data")
    if isinstance(data, dict) and data.get("exit_code") == OPEN_FILES_NOT_FOUND and "error" not in result:
        # the script's reason: "no process with PID 123", "no process named 'nginx'", ...
        lines_out = (data.get("stdout") or "").strip().splitlines()
        result["error"] = lines_out[-1] if lines_out else "Process not found"
    return result

@mcp.tool(annotations=READ_ONLY)
def get_ip_addr(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Network interfaces with state, MAC and addresses (ip addr).
    """
    cmd = "ip addr show"
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

@mcp.tool(annotations=READ_ONLY)
def get_ip_route(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    IPv4 and IPv6 routing tables (ip route).
    """
    # ip route show prints IPv4 only, hence the second call for IPv6
    cmd = "echo '== IPv4 =='; ip route show; echo '== IPv6 =='; ip -6 route show"
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

IP_NEIGH_NO_IP_HEADER = (
    "# ip neigh is not available: IPv4 neighbors from /proc/net/arp "
    "(Flags 0x2 complete, 0x0 incomplete, 0x6 permanent); IPv6 neighbors are not shown"
)
# ip neigh reads the kernel's neighbor table (ARP for IPv4, NDP for IPv6): no root, and
# nothing is sent on the network. Where there is no ip, or a BusyBox ip built without
# neigh, /proc/net/arp still has the IPv4 table; the IPv6 one is only reachable by netlink.
def ip_neigh_cmd(details: bool = False) -> str:
    """Builds the get_ip_neigh command; details adds -s (iproute2 and BusyBox both take it):
    'ref N used A/B/C probes N' per entry, seconds since last used / confirmed / updated."""
    ip = "ip -s" if details else "ip"
    return (
        f"if command -v ip >/dev/null 2>&1 && v4=$({ip} -4 neigh show 2>/dev/null); then "
        "echo '== IPv4 =='; printf '%s\\n' \"${v4:-(no IPv4 neighbors)}\"; "
        f"v6=$({ip} -6 neigh show) || exit; "
        "echo '== IPv6 =='; printf '%s\\n' \"${v6:-(no IPv6 neighbors)}\"; "
        f"else echo {shlex.quote(IP_NEIGH_NO_IP_HEADER)}; cat /proc/net/arp; fi"
    )

@mcp.tool(annotations=READ_ONLY)
def get_ip_neigh(
    host: str,
    user: str,
    details: bool = False,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    The ARP / NDP neighbor table (ip neigh): FAILED or INCOMPLETE is an address that does
    not answer.
    """
    if not isinstance(details, bool):
        return {"ok": False, "error": "Invalid value of details, should be Boolean"}
    cmd = ip_neigh_cmd(details)
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

@mcp.tool(annotations=READ_ONLY)
def get_dns_lookup(
    name: str,
    host: str,
    user: str,
    use_dig: bool = False,
    record_type: DnsRecordType = "A",
    server: Optional[str] = None,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Resolves a name or IP as apps on the host do (getent), and shows /etc/resolv.conf.
    use_dig=True asks DNS directly; record_type and server need it.
    """
    is_ip = is_valid_ip_address(name)
    if not is_ip and not is_valid_hostname(name):
        return {"ok": False, "error": DNS_NAME_ERROR}
    if not isinstance(use_dig, bool):
        return {"ok": False, "error": "Invalid value of use_dig, should be Boolean"}
    safe_type = normalize_dns_record_type(record_type)
    if safe_type is None:
        return {"ok": False, "error": DNS_RECORD_TYPE_ERROR}
    if server is not None and not (is_valid_ip_address(server) or is_valid_hostname(server)):
        return {"ok": False, "error": DNS_SERVER_ERROR}
    if not use_dig and (safe_type != "A" or server is not None):
        return {"ok": False, "error": "record_type and server require use_dig=True"}
    if is_ip and safe_type not in ("A", "PTR"):
        return {"ok": False, "error": "An IP address can only be reverse-resolved: use record_type 'PTR' or omit it"}

    safe_name = shlex.quote(name)
    if use_dig:
        # No +short: it hides the status, so NXDOMAIN, SERVFAIL and an empty answer look the same.
        # +time/+tries keep the worst case (3 nameservers) well under the command timeout.
        lookup = "dig +time=2 +tries=2"
        if server is not None:
            lookup += f" @{shlex.quote(server)}"
        # -x builds the in-addr.arpa / ip6.arpa name and asks for its PTR record
        lookup += f" -x {safe_name}" if is_ip else f" {safe_name} {safe_type}"
        lookup_cmd = (
            "if ! command -v dig >/dev/null 2>&1; then "
            "echo 'dig is not installed on this host, call again with use_dig=False' >&2; exit 127; fi; "
            f"{lookup}"
        )
    else:
        # ahosts follows the same path as getaddrinfo (IPv4 and IPv6); hosts does the reverse lookup
        lookup = f"getent {'hosts' if is_ip else 'ahosts'} {safe_name}"
        lookup_cmd = (
            f'{lookup}; rc=$?; [ "$rc" -eq 0 ] || echo "not resolved (getent exit code $rc)"; exit "$rc"'
        )
    cmd = (
        "echo '== /etc/resolv.conf =='; cat /etc/resolv.conf; "
        f"echo; echo {shlex.quote(f'== {lookup} ==')}; {lookup_cmd}"
    )
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

@mcp.tool(annotations=READ_ONLY)
def check_tcp_connect(
    target_host: str,
    target_port: int,
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Whether a TCP connection from the host to target_host:target_port opens (nc -vz).
    host/port are the SSH connection, not the target.
    """
    if not (is_valid_ip_address(target_host) or is_valid_hostname(target_host)):
        return {"ok": False, "error": TCP_TARGET_ERROR}
    if not is_valid_tcp_port(target_port):
        return {"ok": False, "error": TCP_PORT_ERROR}

    # -z: connect and close without sending data; -v: print the outcome (it goes to stderr);
    # -w: give up after N seconds instead of waiting for the kernel's connect timeout
    cmd = (
        "if ! command -v nc >/dev/null 2>&1; then "
        "echo 'nc is not installed on this host' >&2; exit 127; fi; "
        f"nc -vz -w {TCP_CONNECT_TIMEOUT_S} {shlex.quote(target_host)} {target_port}"
    )
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

# check_http builds the URL from parts, so the caller never gives one: a closed list of
# schemes (curl knows file://, dict://, gopher://, ...), a validated host and port, and a
# path of plain characters with no query string, fragment or %-encoding (see
# decision_records/check_http.md)
HttpScheme = Annotated[Literal["http", "https"], BeforeValidator(lowercase_enum_value)]
HTTP_SCHEMES = enum_values(HttpScheme)
HTTP_SCHEME_ERROR = "Invalid scheme, should be one of: " + ", ".join(HTTP_SCHEMES)
HTTP_PATH_MAX_LENGTH = 512
HTTP_PATH_PATTERN = re.compile(r"/[A-Za-z0-9._~/-]*")
HTTP_PATH_ERROR = (
    f"Invalid path. Use an absolute path of at most {HTTP_PATH_MAX_LENGTH} characters: ASCII "
    "letters, digits and '. _ ~ / -', starting with '/' (e.g. '/healthz'). No query string "
    "('?'), fragment ('#'), %-encoding or '..' segment."
)
# The connect timeout includes DNS: 10 s leaves room for one retry of the resolver, which
# waits 5 s for a lost query (glibc's default)
HTTP_CONNECT_TIMEOUT_S = 10
HTTP_MAX_TIME_S = 20
HTTP_NO_CLIENT_ERROR = "neither curl nor wget is installed on this host"
HTTP_WGET_HEADER = (
    "# curl is not installed: wget --spider (status lines and Location only, no timings)"
)
# BusyBox wget has no option to stop at a redirect
HTTP_BUSYBOX_WGET_NOTE = "# BusyBox wget follows redirects: one status line per hop"
# One "name: value" line per field. Nothing in it needs a newer curl than 7.76 (RHEL 9).
HTTP_CURL_WRITE_OUT = "".join(f"{name}: %{{{name}}}\\n" for name in (
    "http_code", "http_version", "remote_ip", "remote_port", "redirect_url",
    "ssl_verify_result", "time_namelookup", "time_connect", "time_appconnect",
    "time_starttransfer", "time_total",
))
# A redirect target and a Location header are shown without their query string and
# fragment: that is where tokens (OAuth state, signed URLs) go
HTTP_STRIP_QUERY_SED = r"/^redirect_url:/s/[?#].*//; /^ *[Ll]ocation:/s/[?#].*//"
# wget -S prints every response header; keep the status lines, Location and wget's own
# messages (wget: ...), as the other headers can carry secrets (Set-Cookie, tokens)
HTTP_WGET_FILTER_AWK = (
    "awk 'NF && (tolower($0) ~ /^ *location:/ || /^wget: / || !/^ *[A-Za-z0-9-]+: /)'"
)
# Proxy variables change where the request goes; only their names are printed, as a
# proxy URL can hold a password
HTTP_PROXY_NAMES = (
    "p=$(env | awk -F= 'tolower($1) ~ /^(http|https|all|no)_proxy$/ { printf \"%s \", $1 }'); "
    '[ -z "$p" ] || echo "# proxy variables set: $p"'
)

def is_valid_http_path(path: Any) -> bool:
    return (
        isinstance(path, str)
        and len(path) <= HTTP_PATH_MAX_LENGTH
        and HTTP_PATH_PATTERN.fullmatch(path) is not None
        and ".." not in path.split("/")
    )

def http_url(scheme: str, target_host: str, target_port: Optional[int], path: str) -> str:
    """Builds the URL check_http requests; the parts must be validated first."""
    hostpart = f"[{target_host}]" if ":" in target_host else target_host
    portpart = "" if target_port is None else f":{target_port}"
    return f"{scheme}://{hostpart}{portpart}{path}"

def check_http_cmd(url: str) -> str:
    """Builds the check_http command: curl, else wget --spider. The body is never read:
    curl writes it to /dev/null, wget --spider does not fetch it."""
    q = shlex.quote(url)
    curl = (
        # -q first: no ~/.curlrc, which could add -o FILE, -k, -L, a proxy, ...
        "curl -q -sS --fail -o /dev/null --proto =http,https "
        f"--connect-timeout {HTTP_CONNECT_TIMEOUT_S} --max-time {HTTP_MAX_TIME_S} "
        f"-w {shlex.quote(HTTP_CURL_WRITE_OUT)} {q}"
    )
    gnu_wget = (
        # --no-config: no wgetrc; GNU wget stops at a redirect with --max-redirect=0
        f"wget --no-config -S --spider --max-redirect=0 -t 1 -T {HTTP_MAX_TIME_S} {q}"
    )
    busybox_wget = f"wget -S --spider -T {HTTP_MAX_TIME_S} {q}"
    strip = shlex.quote(HTTP_STRIP_QUERY_SED)
    return (
        "LC_ALL=C; export LC_ALL; "
        f"{HTTP_PROXY_NAMES}; "
        f"if command -v curl >/dev/null 2>&1; then out=$({curl}); rc=$?; "
        f"""printf '%s\\n' "$out" | sed {strip}; exit "$rc"; fi; """
        "if command -v wget >/dev/null 2>&1; then "
        f"echo {shlex.quote(HTTP_WGET_HEADER)}; "
        "case \"$(wget --version 2>/dev/null)\" in "
        f"*'GNU Wget'*) out=$({gnu_wget} 2>&1); rc=$? ;; "
        f"*) echo {shlex.quote(HTTP_BUSYBOX_WGET_NOTE)}; out=$({busybox_wget} 2>&1); rc=$? ;; "
        "esac; "
        f"""printf '%s\\n' "$out" | {HTTP_WGET_FILTER_AWK} | sed {strip}; exit "$rc"; fi; """
        f"echo {shlex.quote(HTTP_NO_CLIENT_ERROR)} >&2; exit 127"
    )

@mcp.tool(annotations=READ_ONLY)
def check_http(
    target_host: str,
    host: str,
    user: str,
    scheme: HttpScheme = "https",
    target_port: Optional[int] = None,
    path: str = "/",
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    One GET from the host to an HTTP(S) endpoint, e.g. /healthz (curl): status, timings,
    TLS; no body, no redirects followed. host/port are the SSH connection, not the target.
    """
    if not (is_valid_ip_address(target_host) or is_valid_hostname(target_host)):
        return {"ok": False, "error": TCP_TARGET_ERROR}
    scheme = lowercase_enum_value(scheme)
    if scheme not in HTTP_SCHEMES:
        return {"ok": False, "error": HTTP_SCHEME_ERROR}
    if target_port is not None and not is_valid_tcp_port(target_port):
        return {"ok": False, "error": TCP_PORT_ERROR}
    if not is_valid_http_path(path):
        return {"ok": False, "error": HTTP_PATH_ERROR}
    cmd = check_http_cmd(http_url(scheme, target_host, target_port, path))
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

@mcp.tool(annotations=READ_ONLY)
def get_service_logs_from_journalctl(
    service: str,
    host: str,
    user: str,
    lines: int = 200,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
    since: Optional[str] = None,
) -> Dict[str, Any]:
    """
    The last `lines` journal entries of one systemd service. Values that look like secrets
    are redacted.
    """
    error = systemd_unit_name_error(service, what="service")
    if error:
        return {"ok": False, "error": error}

    if not is_valid_lines(lines):
        return {"ok": False, "error": LINES_ERROR}
    
    lines = max(1, min(lines, 1000))
    safe_service = shlex.quote(service)
    cmd = f"journalctl -xeu {safe_service} -n {lines} --no-pager"
    if since is not None:
        safe_since = normalize_since(since)
        if safe_since is None:
            return {"ok": False, "error": SINCE_ERROR}
        cmd += f" --since {shlex.quote(safe_since)}"
    result = run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)
    return redact_secrets_in_result(result)

def journal_errors_cmd(lines: int, current_boot_only: bool = False, safe_since: Optional[str] = None) -> str:
    """Builds the get_journal_errors command. The arguments must already be validated:
    lines with is_valid_lines, safe_since by normalize_since."""
    cmd = f"journalctl -p warning -n {lines} --no-pager"
    if current_boot_only:
        cmd += " -b"
    if safe_since is not None:
        cmd += f" --since {shlex.quote(safe_since)}"
    return cmd

@mcp.tool(annotations=READ_ONLY)
def get_journal_errors(
    host: str,
    user: str,
    lines: int = 200,
    current_boot_only: bool = False,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
    since: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Recent journal warnings and errors from all units and the kernel. Call first when you
    don't know which service is at fault. Values that look like secrets are redacted.
    """
    if not is_valid_lines(lines):
        return {"ok": False, "error": LINES_ERROR}
    if not isinstance(current_boot_only, bool):
        return {"ok": False, "error": "Invalid value of current_boot_only, should be Boolean"}

    safe_since = None
    if since is not None:
        safe_since = normalize_since(since)
        if safe_since is None:
            return {"ok": False, "error": SINCE_ERROR}
    cmd = journal_errors_cmd(lines, current_boot_only, safe_since)
    result = run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)
    return redact_secrets_in_result(result)

JOURNAL_DISK_USAGE_PLAIN_NOTE = (
    "# not run as root (no sudo -n / doas -n access): "
    "only the journal files the login user can read are counted"
)
# Checked first, with a clear message: Alpine and other hosts without systemd have no journald
JOURNAL_DISK_USAGE_CMD = (
    "if ! command -v journalctl >/dev/null 2>&1; then "
    "echo 'journalctl is not installed on this host' >&2; exit 127; fi; "
    f"{as_root_or_plain('journalctl --disk-usage', JOURNAL_DISK_USAGE_PLAIN_NOTE)}"
)

@mcp.tool(annotations=READ_ONLY)
def get_journalctl_disk_usage(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Disk space the systemd journal takes (journalctl --disk-usage).
    """
    cmd = JOURNAL_DISK_USAGE_CMD
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

BUSYBOX_LAST_HEADER ="# BusyBox: last (short times without the year)"
BUSYBOX_LAST_SINCE_ERROR = "last on this host is the BusyBox one and cannot filter by time; call without since"

def _run_login_history(
    binary: str,
    host: str,
    user: str,
    lines: int,
    since: Optional[str],
    port: int,
    password_env: Optional[str],
    key_path: Optional[str],
    timeout: int,
    accept_new_hostkey: bool,
) -> Dict[str, Any]:
    """Shared body of get_last_logins (last) and get_failed_logins (lastb)."""
    if not is_valid_lines(lines):
        return {"ok": False, "error": LINES_ERROR}

    # -F prints full login/logout times including the year
    cmd = f"{binary} -F -n {lines}"
    if since is not None:
        safe_since = normalize_since(since)
        if safe_since is None:
            return {"ok": False, "error": SINCE_ERROR}
        cmd += f" --since {shlex.quote(safe_since)}"
    if binary == "lastb":
        # btmp is readable by root only
        cmd = as_root(cmd)
    elif since is not None:
        # BusyBox last takes no options at all, so it cannot filter by time
        cmd = busybox_fallback(cmd, binary, f"echo {shlex.quote(BUSYBOX_LAST_SINCE_ERROR)} >&2; exit 2")
    else:
        # plain `last` is newest first too; awk keeps the header row plus `lines` rows
        cmd = busybox_fallback(
            cmd, binary, f"echo {shlex.quote(BUSYBOX_LAST_HEADER)}; set -o pipefail; last | awk 'NR <= {lines + 1}'"
        )
    # Checked first, with a clear message: through sudo a missing program otherwise
    # shows up as the misleading "sudo: a password is required".
    cmd = (
        f"if ! command -v {binary} >/dev/null 2>&1; then "
        f"echo '{binary} is not installed on this host' >&2; exit 127; fi; {cmd}"
    )
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

@mcp.tool(annotations=READ_ONLY)
def get_last_logins(
    host: str,
    user: str,
    lines: int = 50,
    since: Optional[str] = None,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Recent successful logins and reboots (last). Failed ones: get_failed_logins.
    """
    return _run_login_history(
        "last", host, user, lines, since, port, password_env, key_path, timeout, accept_new_hostkey
    )

@mcp.tool(annotations=READ_ONLY)
def get_failed_logins(
    host: str,
    user: str,
    lines: int = 50,
    since: Optional[str] = None,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Recent failed login attempts (lastb), for brute-force checks.
    """
    return _run_login_history(
        "lastb", host, user, lines, since, port, password_env, key_path, timeout, accept_new_hostkey
    )

@mcp.tool(annotations=READ_ONLY)
def get_coredumps(
    host: str,
    user: str,
    command: CoredumpCommand = "list",
    pid: Optional[int] = None,
    lines: int = 50,
    since: Optional[str] = None,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: int = TIMEOUT_DEFAULT_S,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    Core dumps (coredumpctl): command='list' lists them, command='info' shows one (pid, or
    the latest).
    """
    command = lowercase_enum_value(command)
    if not is_valid_coredump_command(command):
        return {"ok": False, "error": COREDUMP_COMMAND_ERROR}
    if pid is not None and not is_valid_pid(pid):
        return {"ok": False, "error": PID_ERROR}
    if not is_valid_lines(lines):
        return {"ok": False, "error": LINES_ERROR}

    cmd = f"coredumpctl {command} --no-pager"
    if since is not None:
        safe_since = normalize_since(since)
        if safe_since is None:
            return {"ok": False, "error": SINCE_ERROR}
        cmd += f" --since {shlex.quote(safe_since)}"
    if pid is not None:
        cmd += f" {pid}"
    elif command == "info":
        cmd += " -1"
    if command == "list":
        # coredumpctl lists oldest first, so the tail keeps the most recent ones
        cmd = tail_keeping_header(cmd, lines)
    return run_ssh_command(host, user, cmd, port, password_env, key_path, timeout, accept_new_hostkey)

# ---- Host overview ----
# Many facts in one tool call: every section is exactly what one existing tool sends (the
# same builder), run one after another over the pooled SSH connection, each in its own
# channel through run_ssh_command, as that tool would. Facts only: no thresholds, no
# findings, no ranking; interpreting them is the caller's job.
# See decision_records/get_host_overview.md.
HOST_OVERVIEW_SECTIONS = (
    # (section, the tool it comes from, the command that tool sends)
    ("hostname", "get_hostname", HOSTNAME_CMD),
    ("os_release", "get_distroname_version", OS_RELEASE_CMD),
    ("kernel", "get_kernel_version", KERNEL_VERSION_CMD),
    ("libc", "get_libc_version", LIBC_VERSION_CMD),
    ("uptime", "get_uptime", UPTIME_CMD),
    ("cpu", "get_cpu_info", cpu_info_cmd(False)),
    ("memory", "get_free_memory", FREE_MEMORY_CMD),
    ("pressure", "get_pressure", PRESSURE_CMD),
    ("disk_free", "get_disk_free", DISK_FREE_CMD),
    ("inode_usage", "get_inode_usage", INODE_USAGE_CMD),
    ("mount_problems", "get_mount_problems", mount_problems_cmd()),
    ("failed_units", "get_systemd_list_failed", SYSTEMD_FAILED_CMD),
    ("top_cpu_processes", "get_ps_aux_top_cpu_consumers", PS_TOP_CPU_CMD),
    ("top_memory_processes", "get_ps_aux_top_mem_consumers", PS_TOP_MEM_CMD),
    ("listening_sockets", "get_listening_sockets", LISTENING_SOCKETS_CMD),
    ("socket_summary", "get_socket_summary", socket_summary_cmd(20)),
    ("journal_errors", "get_journal_errors", journal_errors_cmd(200)),
)
# the sections whose source tool redacts its output, with that tool's patterns
HOST_OVERVIEW_REDACTED_TOOLS = {
    "get_mount_problems": MOUNT_SECRET_PATTERNS,
    "get_ps_aux_top_cpu_consumers": SECRET_PATTERNS,
    "get_ps_aux_top_mem_consumers": SECRET_PATTERNS,
    "get_journal_errors": SECRET_PATTERNS,
}
def tool_default_timeout(tool: str) -> int:
    """The default `timeout` of a tool, so that a section is run as that tool would run it."""
    return inspect.signature(globals()[tool]).parameters["timeout"].default
HOST_OVERVIEW_TIMEOUT_ERROR = TIMEOUT_ERROR + " per section"

@mcp.tool(annotations=READ_ONLY)
def get_host_overview(
    host: str,
    user: str,
    port: int = 22,
    password_env: Optional[str] = None,
    key_path: Optional[str] = None,
    timeout: Optional[int] = None,
    accept_new_hostkey: bool = False,
) -> Dict[str, Any]:
    """
    A first look at a host in one call: OS, kernel, CPU, memory, pressure, disks, mounts,
    failed units, top processes, sockets, journal errors. Each section is the result of the
    tool it names. Values that look like secrets are redacted.
    """
    if timeout is not None and not is_valid_timeout(timeout):
        return {"ok": False, "error": HOST_OVERVIEW_TIMEOUT_ERROR}
    collected_at = datetime.now(timezone.utc).isoformat()
    sections: Dict[str, Any] = {}
    for name, tool, cmd in HOST_OVERVIEW_SECTIONS:
        started = time.monotonic()
        section_timeout = tool_default_timeout(tool) if timeout is None else timeout
        result = run_ssh_command(host, user, cmd, port, password_env, key_path, section_timeout, accept_new_hostkey)
        if tool in HOST_OVERVIEW_REDACTED_TOOLS:
            result = redact_secrets_in_result(result, HOST_OVERVIEW_REDACTED_TOOLS[tool])
        data = result.get("data")
        if not isinstance(data, dict):
            # could not connect or authenticate: every other section would fail the same way
            if not sections:
                return result
            return {"ok": False, "host": host, "collected_at_utc": collected_at,
                    "error": f"Section {name} could not be collected, so the overview stopped there: {result.get('error')}",
                    "data": {"sections": sections}}
        section = {
            "source_tool": tool,
            "ok": result["ok"],
            "exit_code": data["exit_code"],
            "stdout": data["stdout"],
            "stderr": data["stderr"],
            "seconds": round(time.monotonic() - started, 2),
        }
        if data.get("timed_out"):
            section["timed_out"] = True
        if result.get("error"):
            section["error"] = result["error"]
        if "redaction" in result:
            section["redaction_replaced"] = result["redaction"]["replaced"]
        sections[name] = section
    return {"ok": True, "host": host, "collected_at_utc": collected_at,
            "data": {"sections": sections, "redaction_note": REDACTION_NOTE}}
## == END OF TOOLS == ##

## == PROMPTS == ##

# Investigations the user starts (Claude Code: /mcp__<server>__<prompt> HOST USER ...): each
# names the tools to call in order and what to report. Sent only when the user runs one.
# Arguments are strings in MCP; an optional one defaults to "" (Optional[str] fails to render
# under `from __future__ import annotations`).
def prompt_target(host: str, user: str, key_path: str) -> str:
    key = f" with key_path {key_path}" if key_path else ""
    return (f"Use the safe-ssh-mcp tools on host {host} as user {user}{key}. They are read-only: "
            "give any fix as a command for me to run. If a call fails to connect, report the "
            "error; then stop.")

@mcp.prompt()
def triage_host(host: str, user: str, key_path: str = "") -> str:
    """Health check of a host: what is wrong, most severe first."""
    return f"""{prompt_target(host, user, key_path)}

Check the health of the host.
1. get_host_overview.
2. Dig into each problem it shows: failed units: get_systemd_status and
   get_service_logs_from_journalctl; a filesystem nearly full: get_disk_usage and
   get_open_files with deleted_only=true; memory or CPU pressure: get_pressure,
   get_ps_aux_top_mem_consumers, get_ps_aux_top_cpu_consumers; errors in the log:
   get_journal_errors with current_boot_only=true.
3. Report the problems, most severe first, each with the output lines that show it and the
   likely cause; then, in one line, what looked fine."""

@mcp.prompt()
def disk_full(host: str, user: str, path: str = "/", key_path: str = "") -> str:
    """What fills a filesystem, and what is safe to clean."""
    return f"""{prompt_target(host, user, key_path)}

Find what fills the filesystem of {path}.
1. get_disk_free and get_inode_usage: is it space or inodes, and which filesystem.
2. get_disk_usage on {path}, then on its largest directories.
3. get_open_files with deleted_only=true: deleted files still held open, which du cannot see.
4. If logs are large: get_journalctl_disk_usage; if Docker runs: get_docker_images.
5. Report the largest consumers with sizes, which are safe to clean, and the cleanup
   commands."""

@mcp.prompt()
def service_down(host: str, user: str, service: str, key_path: str = "") -> str:
    """Why a systemd service is not running or not answering."""
    return f"""{prompt_target(host, user, key_path)}

Find why the service {service} is not working.
1. get_systemd_status and get_systemd_unit_definition for {service}.
2. get_service_logs_from_journalctl for {service} with since='2 hours ago'; find the first
   error, not the last.
3. If it should listen on a port: get_listening_sockets, then check_tcp_connect or
   check_http to that port from the host itself.
4. If it crashed: get_coredumps; if it was killed: get_dmesg (OOM killer).
5. Report its state, the first error with its log line, the likely cause and the fix."""

@mcp.prompt()
def slow_host(host: str, user: str, key_path: str = "") -> str:
    """Why a host is slow: CPU, memory or disk I/O, and which process."""
    return f"""{prompt_target(host, user, key_path)}

Find why the host is slow.
1. get_uptime (load average) and get_pressure: is the stall CPU, memory or I/O.
2. CPU: get_mpstat and get_ps_aux_top_cpu_consumers. Memory: get_free_memory, get_vmstat,
   get_ps_aux_top_mem_consumers, and get_dmesg for OOM kills. I/O: get_iostat and get_top.
3. Report the bottleneck and the processes behind it, with the numbers."""

@mcp.prompt()
def login_audit(host: str, user: str, key_path: str = "") -> str:
    """Who logs in, who tries to, and what is exposed: SSH, listening services, cron."""
    return f"""{prompt_target(host, user, key_path)}

Review access to the host.
1. get_failed_logins and get_last_logins: sources, users and times.
2. get_sshd_effective_config: PermitRootLogin, PasswordAuthentication, the ports.
3. get_listening_sockets: services reachable from outside (not bound to 127.0.0.1 or ::1).
4. get_cron_jobs: jobs that look out of place.
5. Report what looks suspicious or risky, most serious first; say plainly if nothing does."""

@mcp.prompt()
def network_check(host: str, user: str, target_host: str, target_port: str,
                  key_path: str = "") -> str:
    """Whether a host can reach another host and port, and where it fails."""
    return f"""{prompt_target(host, user, key_path)}

Find whether the host can reach {target_host} on port {target_port}.
1. get_dns_lookup for {target_host} (skip it for an IP address).
2. get_ip_route: the route and interface it would take.
3. check_tcp_connect to {target_host} port {target_port}; for a web port, check_http as well.
4. If it fails: get_tcp_connections with tcp_port={target_port} (stuck SYN-SENT?) and
   get_ip_neigh (the gateway's ARP entry).
5. Report where it fails: name resolution, route, TCP connect or the HTTP answer."""
## == END OF PROMPTS == ##

## == CUSTOM TOOLS == ##

# Tools the operator defines in TOML files in CUSTOM_TOOLS_DIR, read once at startup. Only
# root may be able to change those files and every directory above them (as OpenSSH's
# StrictModes checks authorized_keys), so an agent that runs as the user cannot give itself
# new commands by writing a file. See decision_records/custom_tools.md.
CUSTOM_TOOLS_DIR = "/etc/safe-ssh-mcp/tools.d"
CUSTOM_TOOL_PREFIX = "custom_"
CUSTOM_TOOLS_FILE_MAX_BYTES = 1_000_000
CUSTOM_TOOL_NAME_PATTERN = re.compile(r"[a-z][a-z0-9_]{0,47}")
CUSTOM_PARAM_NAME_PATTERN = re.compile(r"[a-z][a-z0-9_]{0,31}")
# {{name}} in a command is replaced by the value of the parameter `name`. Values are built only
# from characters the shell never treats specially (all in shlex.quote's safe set), so a
# placeholder means the same inside or outside quotes in the command.
CUSTOM_PLACEHOLDER_PATTERN = re.compile(r"\{\{(.*?)\}\}", re.DOTALL)
# type = "name": cannot start with "-", so a value is never read as an option
CUSTOM_NAME_VALUE_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@:+-]*")
CUSTOM_NAME_MAX_LEN = 255
CUSTOM_NAME_DEFAULT_MAX_LEN = 64
# type = "enum": the operator lists the values, so they may start with "-" (an option)
CUSTOM_ENUM_VALUE_PATTERN = re.compile(r"[A-Za-z0-9._@:+=,/-]{1,255}")
CUSTOM_AS_ROOT_PATTERN = re.compile(r"\$\{?AS_ROOT\b")
# The SSH parameters every tool takes; a custom parameter cannot have one of these names
SSH_PARAM_NAMES = ("host", "user", "port", "password_env", "key_path", "timeout", "accept_new_hostkey")
CUSTOM_TOOL_KEYS = ("name", "description", "command", "as_root", "redact", "timeout", "ok_exit_codes", "params")
CUSTOM_PARAM_KEYS = {
    "int": ("type", "description", "default", "min", "max"),
    "enum": ("type", "description", "default", "values"),
    "name": ("type", "description", "default", "max_len"),
}

class CustomToolsError(Exception):
    """A custom tools file that cannot be used; the message says why."""

def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)

def untrusted_mode_error(st: os.stat_result, where: str, trusted_uids: Tuple[int, ...] = (0,)) -> Optional[str]:
    """Why a file or directory with this stat could be changed by someone other than root,
    or None. When the server runs as another user, that user must not be able to write it
    either: an ACL can grant write that the mode bits do not show."""
    if st.st_uid not in trusted_uids:
        return f"{where} is owned by uid {st.st_uid}; it must be owned by root"
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return f"{where} is writable by its group or by others ({stat.filemode(st.st_mode)})"
    if os.geteuid() != st.st_uid and os.access(where, os.W_OK):
        return f"{where} is writable by this user (an ACL?)"
    return None

def untrusted_path_error(path: str, trusted_uids: Tuple[int, ...] = (0,),
                         stat_fn: Callable[[str], os.stat_result] = os.stat) -> Optional[str]:
    """Why path cannot be trusted, or None. Checked like OpenSSH's StrictModes: path, after
    resolving symlinks, and every directory above it up to / must pass untrusted_mode_error;
    whoever can write one of those directories can replace what is below it."""
    current = os.path.realpath(path)
    while True:
        try:
            st = stat_fn(current)
        except OSError as e:
            return f"cannot read {current}: {e.strerror}"
        error = untrusted_mode_error(st, current, trusted_uids)
        if error:
            return error
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent

def read_trusted_file(path: str, trusted_uids: Tuple[int, ...] = (0,)) -> bytes:
    """Reads a file from a directory that untrusted_path_error accepted. The file must be a
    regular file, not a symlink, and pass untrusted_mode_error; it is checked once open, so
    the file checked is the file read."""
    if os.path.islink(path):
        raise CustomToolsError("it is a symbolic link; put the file itself in the directory")
    # O_NONBLOCK: opening a FIFO must not hang the server's start
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise CustomToolsError("it is not a regular file")
        error = untrusted_mode_error(st, path, trusted_uids)
        if error:
            raise CustomToolsError(error)
        data = f.read(CUSTOM_TOOLS_FILE_MAX_BYTES + 1)
    if len(data) > CUSTOM_TOOLS_FILE_MAX_BYTES:
        raise CustomToolsError(f"it is larger than {CUSTOM_TOOLS_FILE_MAX_BYTES} bytes")
    return data

def custom_param_rules(param: Dict[str, Any]) -> str:
    """The values a custom tool parameter accepts, for error messages and the tool description."""
    if param["type"] == "int":
        return f"an integer from {param['min']} to {param['max']}"
    if param["type"] == "enum":
        return "one of: " + ", ".join(param["values"])
    return (f"ASCII letters, digits and . _ @ : + - only, starting with a letter or digit, "
            f"at most {param['max_len']} characters")

def custom_param_error(name: str, param: Dict[str, Any], value: Any) -> Optional[str]:
    """Checks a value of a custom tool parameter; returns the error message or None."""
    if param["type"] == "int":
        ok = _is_int(value) and param["min"] <= value <= param["max"]
    elif param["type"] == "enum":
        ok = isinstance(value, str) and value in param["values"]
    else:
        ok = (isinstance(value, str) and len(value) <= param["max_len"]
              and CUSTOM_NAME_VALUE_PATTERN.fullmatch(value) is not None)
    return None if ok else f"Invalid {name}: {custom_param_rules(param)}"

def _parse_custom_param(name: str, spec: Any, where: str) -> Dict[str, Any]:
    if not CUSTOM_PARAM_NAME_PATTERN.fullmatch(name) or keyword.iskeyword(name):
        raise CustomToolsError(
            f"{where}: parameter name {name!r} must be lowercase ASCII letters, digits and _, "
            "starting with a letter, at most 32 characters, and not a Python keyword")
    if name in SSH_PARAM_NAMES:
        raise CustomToolsError(
            f"{where}: parameter name {name!r} is taken: every tool has the parameters "
            + ", ".join(SSH_PARAM_NAMES))
    where = f"{where}, parameter {name!r}"
    if not isinstance(spec, dict):
        raise CustomToolsError(f"{where} must be a table")
    kind = spec.get("type")
    if kind not in CUSTOM_PARAM_KEYS:
        raise CustomToolsError(f"{where}: type must be one of: " + ", ".join(CUSTOM_PARAM_KEYS))
    unknown = sorted(set(spec) - set(CUSTOM_PARAM_KEYS[kind]))
    if unknown:
        raise CustomToolsError(f"{where}: unknown key(s) {', '.join(unknown)}; a {kind} parameter has: "
                               + ", ".join(CUSTOM_PARAM_KEYS[kind]))
    description = spec.get("description")
    if not isinstance(description, str) or not description.strip():
        raise CustomToolsError(f"{where}: description is required")
    param: Dict[str, Any] = {"type": kind, "description": description.strip()}
    if kind == "int":
        low, high = spec.get("min"), spec.get("max")
        if not (_is_int(low) and _is_int(high) and low <= high):
            raise CustomToolsError(f"{where}: an int parameter needs integers min and max, min <= max")
        param.update(min=low, max=high)
    elif kind == "enum":
        values = spec.get("values")
        if (not isinstance(values, list) or not values or len(set(map(str, values))) != len(values)
                or not all(isinstance(v, str) and CUSTOM_ENUM_VALUE_PATTERN.fullmatch(v) for v in values)):
            raise CustomToolsError(
                f"{where}: an enum parameter needs values, a list of different strings of ASCII "
                "letters, digits and . _ @ : + = , / - (at most 255 characters each)")
        param["values"] = tuple(values)
    else:
        max_len = spec.get("max_len", CUSTOM_NAME_DEFAULT_MAX_LEN)
        if not (_is_int(max_len) and 1 <= max_len <= CUSTOM_NAME_MAX_LEN):
            raise CustomToolsError(f"{where}: max_len must be an integer from 1 to {CUSTOM_NAME_MAX_LEN}")
        param["max_len"] = max_len
    if "default" in spec:
        error = custom_param_error(name, param, spec["default"])
        if error:
            raise CustomToolsError(f"{where}: the default is not valid. {error}")
        param["default"] = spec["default"]
    return param

def _parse_custom_tool(table: Dict[str, Any], where: str, source: str) -> Dict[str, Any]:
    unknown = sorted(set(table) - set(CUSTOM_TOOL_KEYS))
    if unknown:
        raise CustomToolsError(f"{where}: unknown key(s) {', '.join(unknown)}; a tool has: "
                               + ", ".join(CUSTOM_TOOL_KEYS))
    name = table.get("name")
    if not isinstance(name, str) or not CUSTOM_TOOL_NAME_PATTERN.fullmatch(name):
        raise CustomToolsError(f"{where}: name must be lowercase ASCII letters, digits and _, "
                               "starting with a letter, at most 48 characters")
    where = f"tool {name!r}"
    description = table.get("description")
    if not isinstance(description, str) or not description.strip():
        raise CustomToolsError(f"{where}: description is required")
    command = table.get("command")
    if not isinstance(command, str) or not command.strip() or "\x00" in command:
        raise CustomToolsError(f"{where}: command is required (a string without NUL characters)")
    flags = {}
    for flag, default in (("as_root", False), ("redact", True)):
        flags[flag] = table.get(flag, default)
        if not isinstance(flags[flag], bool):
            raise CustomToolsError(f"{where}: {flag} must be true or false")
    timeout = table.get("timeout", TIMEOUT_DEFAULT_S)
    if not is_valid_timeout(timeout):
        raise CustomToolsError(f"{where}: timeout must be an integer from {TIMEOUT_MIN_S} to {TIMEOUT_MAX_S}")
    ok_exit_codes = table.get("ok_exit_codes", [0])
    if not (isinstance(ok_exit_codes, list) and ok_exit_codes
            and all(_is_int(c) and 0 <= c <= 255 for c in ok_exit_codes)):
        raise CustomToolsError(f"{where}: ok_exit_codes must be a list of integers from 0 to 255")
    params_table = table.get("params", {})
    if not isinstance(params_table, dict):
        raise CustomToolsError(f"{where}: params must be a table: [tool.params.NAME]")
    params = {pname: _parse_custom_param(pname, spec, where) for pname, spec in params_table.items()}
    used = [m.group(1) for m in CUSTOM_PLACEHOLDER_PATTERN.finditer(command)]
    for field in used:
        if field not in params:
            raise CustomToolsError(f"{where}: the command has {{{{{field}}}}}, but no parameter "
                                   f"{field!r} is declared ({{{{ and }}}} mark a parameter)")
    unused = [pname for pname in params if pname not in used]
    if unused:
        raise CustomToolsError(f"{where}: parameter(s) not used in the command: {', '.join(unused)}")
    uses_as_root = CUSTOM_AS_ROOT_PATTERN.search(command) is not None
    if flags["as_root"] and not uses_as_root:
        raise CustomToolsError(f"{where}: as_root = true, but the command never uses $AS_ROOT; "
                               "put $AS_ROOT before each program that must run as root")
    if uses_as_root and not flags["as_root"]:
        raise CustomToolsError(f"{where}: the command uses $AS_ROOT, which is set only with as_root = true")
    return {"name": name, "tool_name": CUSTOM_TOOL_PREFIX + name, "description": description.strip(),
            "command": command, "as_root": flags["as_root"], "redact": flags["redact"], "timeout": timeout,
            "ok_exit_codes": tuple(ok_exit_codes), "params": params, "source": source}

def parse_custom_tools(text: str, source: str) -> List[Dict[str, Any]]:
    """Parses and checks a custom tools file (source is its path, shown in the tool
    descriptions). Raises CustomToolsError at the first problem: a file is used whole or not
    at all."""
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise CustomToolsError(f"not valid TOML: {e}") from None
    unknown = sorted(set(doc) - {"tool"})
    if unknown:
        raise CustomToolsError(f"unknown top-level key(s) {', '.join(unknown)}; each tool is a [[tool]] table")
    tables = doc.get("tool", [])
    if not isinstance(tables, list) or not all(isinstance(t, dict) for t in tables):
        raise CustomToolsError("tool must be an array of tables: write each tool as [[tool]]")
    tools: List[Dict[str, Any]] = []
    for index, table in enumerate(tables, 1):
        tool = _parse_custom_tool(table, f"tool #{index}", source)
        if any(t["name"] == tool["name"] for t in tools):
            raise CustomToolsError(f"two tools are named {tool['name']!r}")
        tools.append(tool)
    return tools

def custom_tool_cmd(tool: Dict[str, Any], values: Dict[str, Any]) -> str:
    """Builds a custom tool's command; values must already be checked by custom_param_error."""
    def quoted_value(match: re.Match) -> str:
        # {{name}} -> the value of parameter name, shell-quoted
        return shlex.quote(str(values[match.group(1)]))

    cmd = CUSTOM_PLACEHOLDER_PATTERN.sub(quoted_value, tool["command"])
    return AS_ROOT_PREFIX + cmd if tool["as_root"] else cmd

def custom_tool_description(tool: Dict[str, Any]) -> str:
    lines = [tool["description"], ""]
    for pname, param in tool["params"].items():
        default = f" (default: {param['default']!r})" if "default" in param else ""
        lines.append(f"{pname}: {param['description']}; {custom_param_rules(param)}{default}.")
    lines.append(f"Runs on the host: {tool['command']}")
    lines.append(f"Operator-defined tool from {tool['source']}: not one of safe-ssh-mcp's built-in "
                 "read-only tools.")
    if tool["redact"]:
        lines.append(f"Values that look like secrets are replaced by '{REDACTED}' before the output is "
                     "returned; the \"redaction\" field of the result says how many.")
    return "\n".join(lines)

def make_custom_tool(tool: Dict[str, Any]) -> Callable[..., Dict[str, Any]]:
    """Builds the function of a custom tool: its signature (the tool's parameters, then the
    SSH parameters every tool has) gives FastMCP the input schema."""
    P = inspect.Parameter
    params = []
    for pname, param in tool["params"].items():
        annotation = {"int": int, "name": str}.get(param["type"]) or Literal[param.get("values")]
        params.append(P(pname, P.KEYWORD_ONLY, default=param.get("default", P.empty), annotation=annotation))
    params += [
        P("host", P.KEYWORD_ONLY, annotation=str),
        P("user", P.KEYWORD_ONLY, annotation=str),
        P("port", P.KEYWORD_ONLY, default=22, annotation=int),
        P("password_env", P.KEYWORD_ONLY, default=None, annotation=Optional[str]),
        P("key_path", P.KEYWORD_ONLY, default=None, annotation=Optional[str]),
        P("timeout", P.KEYWORD_ONLY, default=tool["timeout"], annotation=int),
        P("accept_new_hostkey", P.KEYWORD_ONLY, default=False, annotation=bool),
    ]
    signature = inspect.Signature(params, return_annotation=Dict[str, Any])

    def custom_tool(**kwargs: Any) -> Dict[str, Any]:
        bound = signature.bind(**kwargs)
        bound.apply_defaults()
        args = bound.arguments
        for pname, param in tool["params"].items():
            error = custom_param_error(pname, param, args[pname])
            if error:
                logger.error(f"{tool['tool_name']} tool: {error}")
                return {"ok": False, "error": error}
        cmd = custom_tool_cmd(tool, args)
        result = run_ssh_command(args["host"], args["user"], cmd, args["port"], args["password_env"],
                                 args["key_path"], args["timeout"], args["accept_new_hostkey"],
                                 tool["ok_exit_codes"])
        return redact_secrets_in_result(result) if tool["redact"] else result

    custom_tool.__signature__ = signature
    custom_tool.__annotations__ = {p.name: p.annotation for p in params} | {"return": Dict[str, Any]}
    custom_tool.__name__ = custom_tool.__qualname__ = tool["tool_name"]
    custom_tool.__doc__ = custom_tool_description(tool)
    return custom_tool

def _custom_tools_problem(message: str) -> None:
    # stderr is safe, stdout carries MCP; without it the operator would only find out in the log
    logger.error(message)
    print(f"safe-ssh-mcp: {message}", file=sys.stderr)

def load_custom_tools(directory: str = CUSTOM_TOOLS_DIR,
                      trusted_uids: Tuple[int, ...] = (0,)) -> List[Dict[str, Any]]:
    """Reads the *.toml files of directory in name order and returns their tools. Nothing is
    read when the directory is missing, or when someone other than root could change it; a
    file with any problem is skipped whole, and the next file is read."""
    if not hasattr(os, "geteuid"):  # Windows: no owner and mode bits to check
        logger.debug("custom tools: not supported on this platform")
        return []
    # Only a missing directory is silent; os.path.isdir would also hide "Permission denied"
    try:
        is_dir = stat.S_ISDIR(os.stat(directory).st_mode)
    except FileNotFoundError:
        logger.debug(f"custom tools: no directory {directory}")
        return []
    except OSError as e:
        _custom_tools_problem(f"not loading custom tools from {directory}: {e.strerror}")
        return []
    if not is_dir:
        _custom_tools_problem(f"not loading custom tools from {directory}: it is not a directory")
        return []
    error = untrusted_path_error(directory, trusted_uids)
    if error:
        _custom_tools_problem(f"not loading custom tools from {directory}: {error}")
        return []
    try:
        entries = sorted(os.listdir(directory))
    except OSError as e:
        _custom_tools_problem(f"not loading custom tools from {directory}: {e}")
        return []
    tools: List[Dict[str, Any]] = []
    defined_in: Dict[str, str] = {}
    for entry in entries:
        if entry.startswith(".") or not entry.endswith(".toml"):
            continue
        path = os.path.join(directory, entry)
        try:
            data = read_trusted_file(path, trusted_uids)
            file_tools = parse_custom_tools(data.decode("utf-8"), path)
            for tool in file_tools:
                if tool["name"] in defined_in:
                    raise CustomToolsError(f"tool {tool['name']!r} is already defined in {defined_in[tool['name']]}")
        except UnicodeDecodeError:
            _custom_tools_problem(f"skipped custom tools file {path}: it is not UTF-8")
            continue
        except (CustomToolsError, OSError) as e:
            _custom_tools_problem(f"skipped custom tools file {path}: {e}")
            continue
        defined_in.update((tool["name"], path) for tool in file_tools)
        tools.extend(file_tools)
        logger.info(f"custom tools file {path} (sha256 {hashlib.sha256(data).hexdigest()}): "
                    + ", ".join(tool["tool_name"] for tool in file_tools))
    return tools

def register_custom_tools(directory: str = CUSTOM_TOOLS_DIR,
                          trusted_uids: Tuple[int, ...] = (0,)) -> List[str]:
    """Registers the tools of load_custom_tools with the MCP server; returns their names."""
    names = []
    for tool in load_custom_tools(directory, trusted_uids):
        handler = make_custom_tool(tool)
        mcp.tool(name=tool["tool_name"], description=handler.__doc__)(handler)
        names.append(tool["tool_name"])
    return names


def main():
    global ssh_key_passphrase_method, allow_password_env

    # 1. Set up command line arguments
    parser = argparse.ArgumentParser(
        description=f"Safe SSH MCP Server {server_version()}: read-only diagnostics of Linux hosts over SSH.",
        epilog=help_epilog(),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--transport", choices=["stdio", "sse", "streamable-http"], 
                        help="Override transport type (defaults to config file)")
    parser.add_argument("--host", help="Override host binding")
    parser.add_argument("--port", type=int, help="Override port")
    parser.add_argument("--man", nargs="?", const="", metavar="TOOL",
                        help="print the manual page of TOOL and exit; without TOOL, list the pages")
    args = parser.parse_args()
    logger.debug("Parsed start arguments")
    if args.man is not None:
        try:
            text = read_man_page(args.man)
        except ValueError as e:
            parser.error(str(e))
        # through $MANPAGER / $PAGER / less on a terminal, printed as is otherwise
        if args.man:
            pydoc.pager(text)
        else:
            print(text, end="")
        return
    # 2. Load the config file: the first of /etc, next to mcp_ssh.py and ~/.config that
    # exists; the one in ~/.config is created when none does
    config_path = find_config_file() or create_user_config()
    try:
        cfg = load_config(config_path)
    except ConfigError as e:
        parser.error(str(e))
    logger.info(f"config: {config_path or 'none, the built-in defaults'}")

    def setting(name: str) -> str:
        return cfg.get(name, CONFIG_DEFAULTS[name]).strip()

    ssh_key_passphrase_method = setting("ssh_key_passphrase_method").upper()
    if ssh_key_passphrase_method not in SSH_KEY_PASSPHRASE_METHODS:
        parser.error(
            f"Invalid ssh_key_passphrase_method in {config_path}. "
            f"Choose one of: {', '.join(sorted(SSH_KEY_PASSPHRASE_METHODS))}."
        )
    password_env_setting = setting("allow_password_env").lower()
    if password_env_setting not in ("true", "false"):
        parser.error(f"Invalid allow_password_env in {config_path}: true or false.")
    allow_password_env = password_env_setting == "true"
    transport_setting = setting("transport").lower()
    if transport_setting not in TRANSPORTS:
        parser.error(f"Invalid transport in {config_path}: {', '.join(TRANSPORTS)}.")
    port_setting = setting("port")
    if not (re.fullmatch(r"[0-9]{1,5}", port_setting) and 0 < int(port_setting) < 65536):
        parser.error(f"Invalid port in {config_path}: a number from 1 to 65535.")
    # 3. CLI arguments take priority over config file
    transport_type = args.transport or transport_setting
    host = args.host or setting("host")
    port = args.port or int(port_setting)

    # 4. Operator-defined tools from CUSTOM_TOOLS_DIR (decision_records/custom_tools.md)
    register_custom_tools()

    # 5. Boot the server
    if transport_type in ("sse", "streamable-http"):
        # SSE Mode: Print safely to stderr, then start the web server
        print(f"Starting MCP server [{transport_type}] on http://{host}:{port}", file=sys.stderr)
        mcp.run(transport=transport_type, host=host, port=port)
    else:
        # STDIO Mode: Run silently for Cline/Desktop clients
        mcp.run(transport="stdio")

if __name__ == "__main__":
    main()
