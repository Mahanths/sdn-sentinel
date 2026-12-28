import atexit
import builtins
import os
import pathlib
import shlex
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import warnings

import pytest

_PROJECT_ROOT = os.path.realpath(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

_PROTECTED_DB_RELATIVES = (
    "sdnsentinel.db",
    "sdnsentinel_pre_rebuild_backup.db",
    "sdnsentinel_corrupt_backup.db",
    "sdnsentinel_before_cleanup.db",
    "test_sdnsentinel.db",
    "backend.db",
    "sdn_brain.db",
    "sdn.db",
    "packet_forensics.db",
    "soc_state.db",
    "soc_system.db",
    "brain/sdnsentinel.db",
    "brain/sdnsentinel_pre_rebuild_backup.db",
    "brain/sdn_historical.db",
    "brain/packet_forensics.db",
    "data/sentinel.db",
    "db/sdnsentinel.db",
)

_PROTECTED_DB_PATHS = {
    os.path.realpath(os.path.join(_PROJECT_ROOT, rel)) + suffix
    for rel in _PROTECTED_DB_RELATIVES
    for suffix in ("", "-wal", "-shm", "-journal")
}
_PROTECTED_DB_BASENAMES = {os.path.basename(p) for p in _PROTECTED_DB_PATHS}

_REDIRECT_DIRS = (
    ("logs", os.path.realpath(os.path.join(_PROJECT_ROOT, "logs"))),
    ("runtime", os.path.realpath(os.path.join(_PROJECT_ROOT, "runtime"))),
    ("phase4_shadow_logs", os.path.realpath(os.path.join(_PROJECT_ROOT, "phase4", "shadow_logs"))),
)
_IMMUTABLE_PREFIXES = (
    os.path.realpath(os.path.join(_PROJECT_ROOT, "onos-security-app", "src")),
    os.path.realpath(os.path.join(_PROJECT_ROOT, "onos-security-app", "pom.xml")),
    os.path.realpath(os.path.join(_PROJECT_ROOT, "ml_training_v2")),
    os.path.realpath(os.path.join(_PROJECT_ROOT, "models")),
    os.path.realpath(os.path.join(_PROJECT_ROOT, "phase4", "data")),
    os.path.realpath("/home/mahanth-s/sdnproject_wp1_v2_isolated"),
    os.path.realpath("/home/mahanth-s/sdnproject_wp1_4_snapshot_20261126"),
)
_PROTECTED_CREDENTIAL_DIRS = (
    os.path.realpath("/etc/sdn-sentinel"),
)
_ISOLATED_CREDENTIAL_ENV_KEYS = (
    "ONOS_USERNAME",
    "ONOS_PASSWORD",
    "SENTINEL_SYSTEM_API_KEY",
    "SENTINEL_ONOS_BRIDGE_SECRET",
    "SENTINEL_AUTH_SECRET",
    "SENTINEL_OPERATOR_USERS_JSON",
    "SENTINEL_ADMIN_USER",
    "SENTINEL_ADMIN_PASSWORD",
    "SENTINEL_OPERATOR_ROLE",
    "SENTINEL_ONOS_PRINCIPAL_ROLE",
    "SENTINEL_ONOS_API_KEYS_JSON",
)
_PROTECTED_LIVE_LOOPBACK_PORTS = {5000, 8000, 8181, 5173, 6633, 6653, 8101, 9876}
_BLOCKED_MUTATING_SUBPROCESS_BINS = {
    "iptables",
    "ip6tables",
    "ovs-ofctl",
    "systemctl",
    "pkill",
    "killall",
    "karaf",
    "sqlite3",
}
_BLOCKED_LIFECYCLE_SCRIPTS = (
    "stop_project.sh",
    "start_project.sh",
    "stop_sdn.sh",
    "start_sdn.sh",
)
_SHELL_BINS = {"sh", "bash", "dash", "zsh"}
_WRAPPER_BINS = {"sudo", "env", "nohup", "timeout", "nice"}

_ORIGINALS = {
    "sqlite_connect": sqlite3.connect,
    "copy2": shutil.copy2,
    "copy": shutil.copy,
    "copyfile": shutil.copyfile,
    "move": shutil.move,
    "rmtree": shutil.rmtree,
    "rename": os.rename,
    "replace": os.replace,
    "remove": os.remove,
    "unlink": os.unlink,
    "rmdir": os.rmdir,
    "symlink": os.symlink,
    "mkdir": os.mkdir,
    "makedirs": os.makedirs,
    "system": os.system,
    "popen": os.popen,
    "open": builtins.open,
    "write_bytes": pathlib.Path.write_bytes,
    "write_text": pathlib.Path.write_text,
    "sock_connect": socket.socket.connect,
    "sock_connect_ex": socket.socket.connect_ex,
    "subproc_popen": subprocess.Popen,
}

_STATE = {
    "runtime_dir": None,
    "isolated_db": None,
    "canonical_env": {},
    "guards_installed": False,
    "baseline_bindings": {},
}


def _realpath_safe(raw_path, dir_fd=None, follow_leaf_symlink=True):
    """Resolve symlinks even when trailing leaf components do not exist yet."""
    if raw_path is None or isinstance(raw_path, int) or not isinstance(raw_path, (str, bytes, os.PathLike)):
        return None
    path_str = os.fspath(raw_path)
    if isinstance(path_str, bytes):
        path_str = path_str.decode("utf-8", errors="ignore")
    if not path_str:
        return None
    if os.path.isabs(path_str):
        abs_target = os.path.abspath(path_str)
    else:
        if dir_fd is not None and dir_fd != getattr(os, "AT_FDCWD", -100):
            try:
                base_dir = os.readlink(f"/proc/self/fd/{int(dir_fd)}")
            except (OSError, TypeError, ValueError):
                return None
        else:
            base_dir = os.getcwd()
        abs_target = os.path.abspath(os.path.join(base_dir, path_str))
    if not follow_leaf_symlink:
        norm = abs_target.rstrip(os.sep) or os.sep
        parent_dir, leaf = os.path.split(norm)
        if leaf:
            missing = [leaf]
            cur = parent_dir or os.sep
        else:
            missing = []
            cur = norm
    else:
        missing = []
        cur = abs_target
    while not os.path.lexists(cur):
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        missing.append(os.path.basename(cur))
        cur = parent
    resolved_base = os.path.realpath(cur)
    return os.path.join(resolved_base, *reversed(missing)) if missing else resolved_base


def _is_under_real(target_real, prefix_real):
    return target_real == prefix_real or target_real.startswith(prefix_real + os.sep)


def _is_strict_readonly_sqlite_uri(raw_path, uri_flag):
    if not uri_flag or not isinstance(raw_path, str) or not raw_path.startswith("file:"):
        return False
    parsed = urllib.parse.urlparse(raw_path)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    return qs.get("mode", []) == ["ro"]


def _resolve_sqlite_target(raw_path, uri_flag, test_runtime_dir, isolated_db):
    if raw_path is None or isinstance(raw_path, int) or not isinstance(raw_path, (str, bytes, os.PathLike)):
        return None
    path_str = os.fspath(raw_path)
    if isinstance(path_str, bytes):
        path_str = path_str.decode("utf-8", errors="ignore")
    if path_str == ":memory:" or path_str.startswith("file::memory:") or _is_strict_readonly_sqlite_uri(path_str, bool(uri_flag)):
        return None
    candidate = urllib.request.url2pathname(urllib.parse.urlparse(path_str).path) if (uri_flag and path_str.startswith("file:")) else path_str
    real_target = _realpath_safe(candidate)
    if real_target in _PROTECTED_DB_PATHS:
        base = os.path.basename(real_target)
        return isolated_db if base == "sdnsentinel.db" else os.path.join(test_runtime_dir, base)
    return None


def _resolve_mutating_path(
    raw_path, test_runtime_dir, isolated_db, operation_name="write", dir_fd=None, follow_leaf_symlink=True
):
    """Redirect protected DB/log/runtime targets into test_runtime_dir and block immutable trees."""
    real_target = _realpath_safe(raw_path, dir_fd=dir_fd, follow_leaf_symlink=follow_leaf_symlink)
    if real_target is None or _is_under_real(real_target, os.path.realpath(test_runtime_dir)):
        return None
    if real_target in _PROTECTED_DB_PATHS:
        base = os.path.basename(real_target)
        return isolated_db if base == "sdnsentinel.db" else os.path.join(test_runtime_dir, base)
    for tag, root_real in _REDIRECT_DIRS:
        if _is_under_real(real_target, root_real):
            rel = os.path.relpath(real_target, root_real)
            dest = os.path.join(test_runtime_dir, tag) if rel == "." else os.path.join(test_runtime_dir, tag, rel)
            parent = os.path.dirname(dest)
            if parent:
                _ORIGINALS["makedirs"](parent, exist_ok=True)
            return dest
    for imm in _IMMUTABLE_PREFIXES + _PROTECTED_CREDENTIAL_DIRS:
        if _is_under_real(real_target, imm):
            raise PermissionError(f"Blocked test {operation_name} to protected path: {real_target}")
    return None


def _is_loopback_protected_port(address):
    if not isinstance(address, tuple) or len(address) < 2 or address[1] not in _PROTECTED_LIVE_LOOPBACK_PORTS:
        return False
    host = address[0]
    if not isinstance(host, str):
        return False
    low = host.strip().lower()
    return low in {"127.0.0.1", "localhost", "::1", "0.0.0.0", "::"} or low.startswith("127.")


def _tokenize_shell(cmd_str):
    try:
        return shlex.split(cmd_str)
    except ValueError:
        return cmd_str.split()


def _validate_command_tokens(tokens, full_cmd_text):
    """Inspect command executables cleanly without false positives inside python -c source strings."""
    if not tokens:
        return
    # Split on shell command separators while keeping tokens structured
    segments = [[]]
    for tok in tokens:
        if tok in {";", "|", "||", "&&", "&"}:
            if segments[-1]:
                segments.append([])
        else:
            segments[-1].append(tok)

    for seg in segments:
        if not seg:
            continue
        idx = 0
        while idx < len(seg):
            bn = os.path.basename(seg[idx]).lower()
            if bn in _WRAPPER_BINS:
                if bn == "sudo" and "-n" not in seg[idx + 1 :]:
                    raise PermissionError(f"Blocked interactive sudo subprocess in test run: {full_cmd_text}")
                idx += 1
                while idx < len(seg) and seg[idx].startswith("-"):
                    if seg[idx] == "-u" and idx + 1 < len(seg):
                        idx += 2
                    else:
                        idx += 1
                continue
            if bn in _SHELL_BINS:
                if "-c" in seg[idx + 1 :]:
                    c_pos = seg.index("-c", idx + 1)
                    if c_pos + 1 < len(seg):
                        _validate_command_tokens(_tokenize_shell(seg[c_pos + 1]), full_cmd_text)
                break
            if bn in _BLOCKED_MUTATING_SUBPROCESS_BINS:
                raise PermissionError(f"Blocked mutating subprocess binary '{bn}' in test run: {full_cmd_text}")
            seg_low = " ".join(seg[idx:]).lower()
            if bn == "ovs-vsctl" and any(op in seg_low for op in ("add-", "del-", "set ", "destroy ", "clear ")):
                raise PermissionError(f"Blocked mutating ovs-vsctl subprocess in test run: {full_cmd_text}")
            if bn == "ovs-ofctl" and any(op in seg_low for op in ("add-", "mod-", "del-", "replace-")):
                raise PermissionError(f"Blocked mutating ovs-ofctl subprocess in test run: {full_cmd_text}")
            break


def _validate_subprocess_command(args):
    is_seq = isinstance(args, (list, tuple))
    cmd_text = " ".join(str(a) for a in args) if is_seq else str(args)
    low = cmd_text.lower()
    for base in _PROTECTED_DB_BASENAMES:
        if base.lower() in low:
            raise PermissionError(f"Blocked subprocess access to protected database token '{base}': {cmd_text}")
    for script in _BLOCKED_LIFECYCLE_SCRIPTS:
        if script in low:
            raise PermissionError(f"Blocked lifecycle script '{script}' in test run: {cmd_text}")
    tokens = [str(a) for a in args] if is_seq else _tokenize_shell(cmd_text)
    if is_seq and len(tokens) == 1 and (" " in tokens[0] or ";" in tokens[0]):
        tokens = _tokenize_shell(tokens[0])
    _validate_command_tokens(tokens, cmd_text)


def install_runtime_guards(test_runtime_dir, subprocess_mode=False):
    if _STATE["guards_installed"]:
        return
    test_runtime_dir = os.path.realpath(test_runtime_dir)
    isolated_db = os.path.join(test_runtime_dir, "sdnsentinel_isolated.db")
    _ORIGINALS["makedirs"](os.path.join(test_runtime_dir, "logs"), exist_ok=True)
    _ORIGINALS["makedirs"](os.path.join(test_runtime_dir, "runtime"), exist_ok=True)
    _STATE["runtime_dir"] = test_runtime_dir
    _STATE["isolated_db"] = isolated_db

    def _guarded_connect(database, *args, **kwargs):
        redirected = _resolve_sqlite_target(database, kwargs.get("uri", False), test_runtime_dir, isolated_db)
        if redirected is not None and kwargs.get("uri", False):
            kwargs = {**kwargs, "uri": False}
        return _ORIGINALS["sqlite_connect"](redirected or database, *args, **kwargs)

    def _wrap_copy_fn(orig_fn, op_name):
        def _wrapped(src, dst, *args, **kwargs):
            safe_src = _resolve_sqlite_target(src, False, test_runtime_dir, isolated_db) or src
            safe_dst = _resolve_mutating_path(dst, test_runtime_dir, isolated_db, op_name) or dst
            if safe_src != src and not os.path.exists(safe_src):
                with _ORIGINALS["open"](safe_src, "a"):
                    pass
            return orig_fn(safe_src, safe_dst, *args, **kwargs)
        return _wrapped

    def _wrap_two_path_mut(orig_fn, op_name):
        def _wrapped(src, dst, *args, **kwargs):
            safe_src = _resolve_mutating_path(
                src,
                test_runtime_dir,
                isolated_db,
                op_name,
                dir_fd=kwargs.get("src_dir_fd"),
                follow_leaf_symlink=False,
            )
            safe_dst = _resolve_mutating_path(
                dst,
                test_runtime_dir,
                isolated_db,
                op_name,
                dir_fd=kwargs.get("dst_dir_fd"),
                follow_leaf_symlink=False,
            )
            if safe_src is not None or safe_dst is not None:
                kwargs = dict(kwargs)
                if safe_src is not None and "src_dir_fd" in kwargs:
                    kwargs["src_dir_fd"] = None
                if safe_dst is not None and "dst_dir_fd" in kwargs:
                    kwargs["dst_dir_fd"] = None
            return orig_fn(
                safe_src if safe_src is not None else src,
                safe_dst if safe_dst is not None else dst,
                *args,
                **kwargs,
            )
        return _wrapped

    def _wrap_single_path_mut(orig_fn, op_name):
        def _wrapped(path, *args, **kwargs):
            safe_path = _resolve_mutating_path(
                path,
                test_runtime_dir,
                isolated_db,
                op_name,
                dir_fd=kwargs.get("dir_fd"),
                follow_leaf_symlink=False,
            )
            if safe_path is not None and "dir_fd" in kwargs:
                kwargs = dict(kwargs)
                kwargs["dir_fd"] = None
            return orig_fn(safe_path if safe_path is not None else path, *args, **kwargs)
        return _wrapped

    def _guarded_rmtree(path, *args, **kwargs):
        safe_path = _resolve_mutating_path(
            path, test_runtime_dir, isolated_db, "rmtree", follow_leaf_symlink=False
        )
        if safe_path is not None:
            return None if not os.path.exists(safe_path) else _ORIGINALS["rmtree"](safe_path, *args, **kwargs)
        return _ORIGINALS["rmtree"](path, *args, **kwargs)

    def _guarded_open(file, mode="r", *args, **kwargs):
        real_open_target = _realpath_safe(file)
        if real_open_target is not None:
            for cred_dir in _PROTECTED_CREDENTIAL_DIRS:
                if _is_under_real(real_open_target, cred_dir):
                    raise PermissionError(f"Blocked test access to live credential path: {real_open_target}")
        if any(ch in str(mode) for ch in ("w", "a", "x", "+")):
            safe = _resolve_mutating_path(file, test_runtime_dir, isolated_db, f"open({mode})")
            if safe is not None:
                return _ORIGINALS["open"](safe, mode, *args, **kwargs)
        return _ORIGINALS["open"](file, mode, *args, **kwargs)

    def _guarded_popen(args, *pargs, **kwargs):
        _validate_subprocess_command(args)
        env = dict(kwargs.get("env") if kwargs.get("env") is not None else os.environ)
        for k, v in _STATE["canonical_env"].items():
            env.setdefault(k, v)
        return _ORIGINALS["subproc_popen"](args, *pargs, **{**kwargs, "env": env})

    sqlite3.connect = _guarded_connect
    shutil.copy2 = _wrap_copy_fn(_ORIGINALS["copy2"], "copy2")
    shutil.copy = _wrap_copy_fn(_ORIGINALS["copy"], "copy")
    shutil.copyfile = _wrap_copy_fn(_ORIGINALS["copyfile"], "copyfile")
    shutil.move = _wrap_two_path_mut(_ORIGINALS["move"], "move")
    shutil.rmtree = _guarded_rmtree
    os.rename = _wrap_two_path_mut(_ORIGINALS["rename"], "rename")
    os.replace = _wrap_two_path_mut(_ORIGINALS["replace"], "replace")
    os.remove = _wrap_single_path_mut(_ORIGINALS["remove"], "remove")
    os.unlink = _wrap_single_path_mut(_ORIGINALS["unlink"], "unlink")
    os.rmdir = _wrap_single_path_mut(_ORIGINALS["rmdir"], "rmdir")
    def _wrap_symlink(src, dst, *a, **kw):
        safe_dst = _resolve_mutating_path(
            dst,
            test_runtime_dir,
            isolated_db,
            "symlink",
            dir_fd=kw.get("dir_fd"),
            follow_leaf_symlink=False,
        )
        if safe_dst is not None:
            if "dir_fd" in kw:
                kw = dict(kw)
                kw["dir_fd"] = None
            return _ORIGINALS["symlink"](src, safe_dst, *a, **kw)
        return _ORIGINALS["symlink"](src, dst, *a, **kw)

    os.symlink = _wrap_symlink
    os.mkdir = _wrap_single_path_mut(_ORIGINALS["mkdir"], "mkdir")
    os.makedirs = _wrap_single_path_mut(_ORIGINALS["makedirs"], "makedirs")
    os.system = lambda cmd: (_validate_subprocess_command(cmd), _ORIGINALS["system"](cmd))[1]
    os.popen = lambda cmd, *a, **kw: (_validate_subprocess_command(cmd), _ORIGINALS["popen"](cmd, *a, **kw))[1]
    builtins.open = _guarded_open
    pathlib.Path.write_bytes = lambda self, data: _ORIGINALS["write_bytes"](
        pathlib.Path(_resolve_mutating_path(self, test_runtime_dir, isolated_db, "Path.write_bytes") or self), data
    )
    pathlib.Path.write_text = lambda self, data, *a, **kw: _ORIGINALS["write_text"](
        pathlib.Path(_resolve_mutating_path(self, test_runtime_dir, isolated_db, "Path.write_text") or self), data, *a, **kw
    )
    socket.socket.connect = lambda self, addr: (
        (_ for _ in ()).throw(ConnectionRefusedError(f"Blocked test socket connect to protected live port {addr}"))
        if _is_loopback_protected_port(addr)
        else _ORIGINALS["sock_connect"](self, addr)
    )
    socket.socket.connect_ex = lambda self, addr: (
        (_ for _ in ()).throw(ConnectionRefusedError(f"Blocked test socket connect_ex to protected live port {addr}"))
        if _is_loopback_protected_port(addr)
        else _ORIGINALS["sock_connect_ex"](self, addr)
    )
    subprocess.Popen = _guarded_popen
    _STATE["guards_installed"] = True


def _restore_runtime_guards():
    sqlite3.connect = _ORIGINALS["sqlite_connect"]
    shutil.copy2 = _ORIGINALS["copy2"]
    shutil.copy = _ORIGINALS["copy"]
    shutil.copyfile = _ORIGINALS["copyfile"]
    shutil.move = _ORIGINALS["move"]
    shutil.rmtree = _ORIGINALS["rmtree"]
    os.rename = _ORIGINALS["rename"]
    os.replace = _ORIGINALS["replace"]
    os.remove = _ORIGINALS["remove"]
    os.unlink = _ORIGINALS["unlink"]
    os.rmdir = _ORIGINALS["rmdir"]
    os.symlink = _ORIGINALS["symlink"]
    os.mkdir = _ORIGINALS["mkdir"]
    os.makedirs = _ORIGINALS["makedirs"]
    os.system = _ORIGINALS["system"]
    os.popen = _ORIGINALS["popen"]
    builtins.open = _ORIGINALS["open"]
    pathlib.Path.write_bytes = _ORIGINALS["write_bytes"]
    pathlib.Path.write_text = _ORIGINALS["write_text"]
    socket.socket.connect = _ORIGINALS["sock_connect"]
    socket.socket.connect_ex = _ORIGINALS["sock_connect_ex"]
    subprocess.Popen = _ORIGINALS["subproc_popen"]
    _STATE["guards_installed"] = False


def _capture_baseline_bindings():
    b = _STATE["baseline_bindings"]
    if "brain.database" in sys.modules and "brain_db_path" not in b:
        b["brain_db_path"] = sys.modules["brain.database"].DB_PATH
    if "db.database" in sys.modules and "orm_engine" not in b:
        orm = sys.modules["db.database"]
        b["orm_engine"] = orm.engine
        b["orm_session"] = orm.SessionLocal
    if "brain.api_server" in sys.modules and "api_telemetry" not in b:
        b["api_telemetry"] = sys.modules["brain.api_server"].RUNTIME_TELEMETRY


def _restore_module_bindings(canonical):
    _capture_baseline_bindings()
    b = _STATE["baseline_bindings"]
    if "brain.database" in sys.modules:
        sys.modules["brain.database"].DB_PATH = canonical["SDN_DB_PATH"]
    if "db.database" in sys.modules and "orm_engine" in b:
        orm = sys.modules["db.database"]
        orm.engine = b["orm_engine"]
        orm.SessionLocal = b["orm_session"]
    if "brain.api_server" in sys.modules:
        api = sys.modules["brain.api_server"]
        if "orm_engine" in b:
            api.engine = b["orm_engine"]
            api.SessionLocal = b["orm_session"]
        if "api_telemetry" in b:
            api.RUNTIME_TELEMETRY = b["api_telemetry"]


def pytest_configure(config):
    sys.dont_write_bytecode = True
    test_runtime_dir = tempfile.mkdtemp(prefix="sentinel_test_runtime_")
    isolated_db = os.path.join(test_runtime_dir, "sdnsentinel_isolated.db")
    site_guard_dir = os.path.join(test_runtime_dir, "site_guard")
    _ORIGINALS["makedirs"](site_guard_dir, exist_ok=True)

    site_code = (
        "import importlib.util, os\n"
        "_root = os.environ.get('SENTINEL_RUNTIME_DIR')\n"
        f"_conftest = {os.path.join(os.path.dirname(__file__), 'conftest.py')!r}\n"
        "if _root and os.path.exists(_conftest):\n"
        "    _spec = importlib.util.spec_from_file_location('_sentinel_site_guard', _conftest)\n"
        "    _mod = importlib.util.module_from_spec(_spec)\n"
        "    _spec.loader.exec_module(_mod)\n"
        "    _mod._STATE['canonical_env'] = {k: os.environ[k] for k in ('SENTINEL_RUNTIME_DIR','SDN_DB_PATH','DATABASE_URL','SQLITE_DB_PATH','SENTINEL_LOG_DIR','SENTINEL_ENV_FILE','SENTINEL_ONOS_ENV_FILE','PYTHONPATH') if k in os.environ}\n"
        "    _mod.install_runtime_guards(_root, subprocess_mode=True)\n"
    )
    with _ORIGINALS["open"](os.path.join(site_guard_dir, "sitecustomize.py"), "w", encoding="utf-8") as sf:
        sf.write(site_code)

    existing_pp = os.environ.get("PYTHONPATH", "")
    pp_parts = [site_guard_dir, _PROJECT_ROOT] + ([existing_pp] if existing_pp else [])
    canonical_env = {
        "SENTINEL_RUNTIME_DIR": test_runtime_dir,
        "SDN_DB_PATH": isolated_db,
        "DATABASE_URL": f"sqlite:///{isolated_db}",
        "SQLITE_DB_PATH": isolated_db,
        "SENTINEL_LOG_DIR": os.path.join(test_runtime_dir, "logs"),
        "SENTINEL_ENV_FILE": os.path.join(test_runtime_dir, "isolated_sentinel.env"),
        "SENTINEL_ONOS_ENV_FILE": os.path.join(test_runtime_dir, "isolated_onos.env"),
        "PYTHONPATH": os.pathsep.join(pp_parts),
    }
    _STATE["canonical_env"] = canonical_env
    for cred_key in _ISOLATED_CREDENTIAL_ENV_KEYS:
        os.environ.pop(cred_key, None)
    os.environ.update(canonical_env)
    install_runtime_guards(test_runtime_dir, subprocess_mode=False)

    try:
        from brain.database import init_db as _init_isolated_db
        from db.database import Base as _IsolatedBase, engine as _isolated_engine
        import db.models  # noqa: F401

        _init_isolated_db()
        _IsolatedBase.metadata.create_all(bind=_isolated_engine)
        _capture_baseline_bindings()
    except Exception as exc:
        warnings.warn(f"Isolated DB schema bootstrap failed in conftest.py: {exc}", RuntimeWarning)

    def cleanup():
        _restore_runtime_guards()
        tmp_root = os.path.realpath(tempfile.gettempdir())
        real_dir = os.path.realpath(test_runtime_dir)
        if real_dir.startswith(tmp_root + os.sep):
            try:
                _ORIGINALS["rmtree"](real_dir)
            except Exception:
                pass

    atexit.register(cleanup)


@pytest.fixture(autouse=True)
def _prevent_env_and_db_drift():
    """Restore isolated env vars, scrub credential leaks, and restore DB/telemetry bindings around every test."""
    canonical = _STATE["canonical_env"]
    for cred_key in _ISOLATED_CREDENTIAL_ENV_KEYS:
        os.environ.pop(cred_key, None)
    if canonical:
        os.environ.update(canonical)
        _restore_module_bindings(canonical)
    yield
    for cred_key in _ISOLATED_CREDENTIAL_ENV_KEYS:
        os.environ.pop(cred_key, None)
    if canonical:
        os.environ.update(canonical)
        _restore_module_bindings(canonical)
        real_prod_db = os.path.realpath(os.path.join(_PROJECT_ROOT, "sdnsentinel.db"))
        assert os.path.realpath(os.environ["SDN_DB_PATH"]) != real_prod_db
        assert os.environ["DATABASE_URL"] != f"sqlite:///{real_prod_db}"
