#!/usr/bin/env python3
"""Safely provision or migrate an operator account using versioned salted scrypt hashing.

Security guarantees:
- Generates salted slow hash: scrypt$n=16384$r=8$p=1$<salt_hex>$<dk_hex>
- Creates temporary file atomically with mode 0640 via os.open() (no umask TOCTOU window).
- Preserves existing file uid:gid ownership when replacing an existing env file.
- Never hardcodes passwords, never prints plaintext passwords, never logs hashes.
- `--migrate` explicitly removes legacy SENTINEL_<ROLE>_PASSWORD / _PASSWORD_SHA256 entries.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import secrets
import sys
from typing import Dict, Iterable, Optional

VALID_ROLES = ("OPERATOR", "NETWORK_ENGINEER", "SECURITY_ADMIN")
ROLE_PREFIX = {
    "OPERATOR": "SENTINEL_OPERATOR",
    "NETWORK_ENGINEER": "SENTINEL_ENGINEER",
    "SECURITY_ADMIN": "SENTINEL_ADMIN",
}

SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SALT_BYTES = 16


def hash_password_scrypt(plain_pw: str) -> str:
    salt = secrets.token_bytes(SALT_BYTES)
    dk = hashlib.scrypt(
        plain_pw.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return f"scrypt$n={SCRYPT_N}$r={SCRYPT_R}$p={SCRYPT_P}${salt.hex()}${dk.hex()}"


def verify_env_keys(env_path: str) -> Dict[str, object]:
    """Inspect hash format status without exposing any secret values or hashes."""
    if not os.path.exists(env_path):
        return {"exists": False, "env_file": env_path, "accounts": {}}
    kv: Dict[str, str] = {}
    with open(env_path, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if s and not s.startswith("#") and "=" in s:
                k, v = s.split("=", 1)
                kv[k.strip()] = v.strip()
    accounts: Dict[str, str] = {}
    for role, prefix in ROLE_PREFIX.items():
        if not kv.get(f"{prefix}_USER"):
            continue
        if kv.get(f"{prefix}_PASSWORD_HASH", "").startswith("scrypt$"):
            accounts[role] = "scrypt_v1"
        elif kv.get(f"{prefix}_PASSWORD_HASH", "").startswith("pbkdf2_sha256$"):
            accounts[role] = "pbkdf2_sha256_v1"
        elif kv.get(f"{prefix}_PASSWORD_SHA256"):
            accounts[role] = "legacy_unsalted_sha256"
        elif kv.get(f"{prefix}_PASSWORD"):
            accounts[role] = "legacy_plaintext"
        else:
            accounts[role] = "missing_password"
    st = os.stat(env_path)
    return {
        "exists": True,
        "env_file": env_path,
        "mode": oct(st.st_mode & 0o777),
        "uid": st.st_uid,
        "gid": st.st_gid,
        "accounts": accounts,
    }


def update_env_file(
    env_path: str,
    updates: Dict[str, str],
    remove_keys: Optional[Iterable[str]] = None,
) -> None:
    lines: list[str] = []
    orig_stat = None
    if os.path.exists(env_path):
        orig_stat = os.stat(env_path)
        with open(env_path, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()

    remaining = dict(updates)
    drop_set = set(remove_keys or ())
    new_lines: list[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key = stripped.split("=", 1)[0].strip()
            if key in drop_set and key not in remaining:
                continue
            if key in remaining:
                new_lines.append(f"{key}={remaining.pop(key)}")
                continue
        new_lines.append(line)

    for key, val in remaining.items():
        new_lines.append(f"{key}={val}")

    parent = os.path.dirname(os.path.abspath(env_path))
    os.makedirs(parent, exist_ok=True)
    tmp_path = os.path.join(parent, f".{os.path.basename(env_path)}.{os.getpid()}.tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(new_lines) + "\n")
            f.flush()
            os.fsync(f.fileno())
        if orig_stat is not None:
            try:
                os.chown(tmp_path, orig_stat.st_uid, orig_stat.st_gid)
            except PermissionError:
                pass
            # R-A131-04: Explicitly clamp existing file mode to 0600 or 0640 (never leave write-only/world bits).
            target_mode = 0o640 if (orig_stat.st_mode & 0o040) else 0o600
            os.chmod(tmp_path, target_mode)
        else:
            os.chmod(tmp_path, 0o640)
        os.replace(tmp_path, env_path)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description="Provision or migrate versioned scrypt operator account in sentinel.env")
    parser.add_argument("--env-file", default="/etc/sdn-sentinel/sentinel.env")
    parser.add_argument("--username", help="Operator username")
    parser.add_argument("--role", default="SECURITY_ADMIN", choices=VALID_ROLES)
    parser.add_argument("--password-stdin", action="store_true", help="Read password from stdin")
    parser.add_argument("--migrate", action="store_true", help="Remove legacy SENTINEL_<ROLE>_PASSWORD / _PASSWORD_SHA256 keys")
    parser.add_argument("--verify-only", action="store_true", help="Inspect hash format & file mode without modifying file")
    parser.add_argument("--dry-run", action="store_true", help="Validate without modifying env file")
    args = parser.parse_args()

    if args.verify_only:
        print(json.dumps(verify_env_keys(args.env_file), indent=2))
        return 0

    if not args.username or not args.username.strip():
        print("ERROR: --username is required", file=sys.stderr)
        return 1
    username = args.username.strip()

    if args.password_stdin:
        pw = sys.stdin.readline().rstrip("\r\n")
    else:
        pw = getpass.getpass(f"Password for operator '{username}' ({args.role}): ")
        pw2 = getpass.getpass("Confirm password: ")
        if pw != pw2:
            print("ERROR: passwords do not match", file=sys.stderr)
            return 1

    if len(pw) < 4:
        print("ERROR: password/PIN must be at least 4 characters", file=sys.stderr)
        return 1
    if len(pw) < 10:
        print("WARNING: short password/PIN (<10 chars) accepted for local lab use; upgrade before exposing beyond localhost.", file=sys.stderr)

    ver_hash = hash_password_scrypt(pw)
    prefix = ROLE_PREFIX[args.role]
    updates = {
        f"{prefix}_USER": username,
        f"{prefix}_PASSWORD_HASH": ver_hash,
    }
    remove_keys = (f"{prefix}_PASSWORD", f"{prefix}_PASSWORD_SHA256") if args.migrate else ()

    if args.dry_run:
        print(json.dumps({
            "dry_run": True,
            "env_file": args.env_file,
            "keys": sorted(updates.keys()),
            "removed_legacy_keys": list(remove_keys),
            "hash_scheme": "scrypt_v1",
            "role": args.role,
        }))
        return 0

    update_env_file(args.env_file, updates, remove_keys=remove_keys)
    print(f"Configured {args.role} account '{username}' (versioned scrypt hash stored) in {args.env_file}. Restart api_server.py to load.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
