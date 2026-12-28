#!/usr/bin/env bash
# SDN Sentinel — Hardened Canonical Startup Wrapper
# Entry point: sudo ./start_project.sh [orchestrator args...]
# Optional modes: --preflight-only | --status-only | --help
#
# Safety guarantees:
# - Never invokes Mininet cleanup or resets live OVS state/meters (orchestrator uses non-destructive app-only rollback by default).
# - Never deletes or recreates the ONOS container or backup containers.
# - Never deletes databases or runtime forensic artifacts.
# - Never prints secret values (logs env key NAMES only and redacts streams).
# - Never uses broad force-kills against unrelated processes.
# - Keeps all ML requirements active (models_v2, /model_info, traffic_agent, telemetry_agent).

set +x
set -euo pipefail

# ---------------------------------------------------------------------------
# Strict REPO_ROOT resolution (works from any current working directory)
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
if [[ -n "${SENTINEL_REPO_ROOT:-}" ]]; then
    if [[ ! -d "$SENTINEL_REPO_ROOT" ]]; then
        echo "FATAL: SENTINEL_REPO_ROOT does not exist or is not a directory: $SENTINEL_REPO_ROOT" >&2
        exit 2
    fi
    REPO_ROOT="$(cd "$SENTINEL_REPO_ROOT" && pwd -P)"
else
    REPO_ROOT="$SCRIPT_DIR"
fi
cd "$REPO_ROOT"

# ---------------------------------------------------------------------------
# Configurable constants with canonical defaults
# ---------------------------------------------------------------------------
SENTINEL_ENV_FILE="${SENTINEL_ENV_FILE:-/etc/sdn-sentinel/sentinel.env}"
SENTINEL_DPI_DB_PATH="${SENTINEL_DPI_DB_PATH:-/var/lib/sentinel-dpi/packet_forensics.db}"
SENTINEL_APP_USER="${SENTINEL_APP_USER:-mahanth-s}"
SENTINEL_LOG_DIR="${SENTINEL_LOG_DIR:-$REPO_ROOT/logs}"
ONOS_CONTAINER="${ONOS_CONTAINER:-onos}"
ONOS_BACKUP_CONTAINER="${ONOS_BACKUP_CONTAINER:-onos-corrupt-backup}"
DNSMASQ_CONF="${DNSMASQ_CONF:-/etc/dnsmasq.conf}"
DNSMASQ_D_DIR="${DNSMASQ_D_DIR:-/etc/dnsmasq.d}"
DNSMASQ_DROPIN="${DNSMASQ_DROPIN:-/etc/systemd/system/dnsmasq.service.d/10-after-sdn-sentinel.conf}"
ONOS_WAIT_ATTEMPTS="${ONOS_WAIT_ATTEMPTS:-30}"
ONOS_WAIT_INTERVAL="${ONOS_WAIT_INTERVAL:-2}"
AUDIT_WAIT_ATTEMPTS_EXPLICIT="${AUDIT_WAIT_ATTEMPTS+1}"
AUDIT_WAIT_ATTEMPTS="${AUDIT_WAIT_ATTEMPTS:-15}"
AUDIT_WAIT_INTERVAL="${AUDIT_WAIT_INTERVAL:-2}"
DPI_HEARTBEAT_MAX_AGE_S="${DPI_HEARTBEAT_MAX_AGE_S:-15}"

REQUIRED_ENV_KEYS=(
    "ONOS_USERNAME"
    "ONOS_PASSWORD"
    "SENTINEL_SYSTEM_API_KEY"
    "SENTINEL_ONOS_BRIDGE_SECRET"
    "SENTINEL_AUTH_SECRET"
)

REQUIRED_FILES=(
    "venv/bin/python3"
    "config.json"
    "brain/bootstrap/orchestrator.py"
    "brain/api_server.py"
    "brain/dpi_agent.py"
    "brain/traffic_agent.py"
    "brain/telemetry_agent.py"
    "dashboard/package.json"
)

REQUIRED_ML_MODELS=(
    "models_v2/isolation_forest_v2.pkl"
    "models_v2/xgboost_model_v2.pkl"
    "models_v2/scaler_v2.pkl"
    "models_v2/label_encoder_v2.pkl"
)

RUNTIME_OWNERSHIP_FILES=(
    "runtime/sdn_state.json"
    "runtime/onos_ready.json"
    "runtime/report.json"
    "runtime/runtime_status.json"
    "runtime/manifest.json"
    "runtime/capabilities.json"
    "runtime/report.txt"
)

# ---------------------------------------------------------------------------
# Parse CLI flags while preserving "$@" passthrough to orchestrator
# ---------------------------------------------------------------------------
PREFLIGHT_ONLY=0
STATUS_ONLY=0
ORCHESTRATOR_ARGS=()
PASSTHROUGH_ALL=0

usage() {
    cat <<'EOF'
Usage: sudo ./start_project.sh [OPTIONS] [ORCHESTRATOR_ARGS...]

Options:
  --preflight-only   Run read-only pre-flight checks (works non-root) and exit.
  --status-only      Run comprehensive read-only readiness audit and exit.
  -h, --help         Show this help message and exit.
  --                 Pass all remaining arguments verbatim to brain.bootstrap.orchestrator.

All unrecognized arguments are forwarded verbatim to brain.bootstrap.orchestrator.
EOF
}

for arg in "$@"; do
    if (( PASSTHROUGH_ALL == 1 )); then
        ORCHESTRATOR_ARGS+=("$arg")
        continue
    fi
    case "$arg" in
        --preflight-only)
            PREFLIGHT_ONLY=1
            ;;
        --status-only)
            STATUS_ONLY=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            PASSTHROUGH_ALL=1
            ;;
        *)
            ORCHESTRATOR_ARGS+=("$arg")
            ;;
    esac
done

if (( PREFLIGHT_ONLY == 1 && STATUS_ONLY == 1 )); then
    echo "FATAL: --preflight-only and --status-only are mutually exclusive." >&2
    exit 2
fi

# ---------------------------------------------------------------------------
# Helper Python binary (used only for safe stdlib parsing/redaction/probes)
# ---------------------------------------------------------------------------
if [[ -x "$REPO_ROOT/venv/bin/python3" ]]; then
    PY_HELPER="$REPO_ROOT/venv/bin/python3"
elif command -v python3 >/dev/null 2>&1; then
    PY_HELPER="$(command -v python3)"
else
    echo "FATAL: python3 is not available." >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# Centralized timestamped logging & secret redaction
# ---------------------------------------------------------------------------
UTC_TS="$(date -u +%Y%m%dT%H%M%SZ)"
LOG_FILE="${SENTINEL_LOG_DIR}/start_project_${UTC_TS}.log"
mkdir -p "$SENTINEL_LOG_DIR"
if [[ -L "$LOG_FILE" ]]; then
    echo "FATAL: Refusing to write log to symlink: $LOG_FILE" >&2
    exit 1
fi
: >> "$LOG_FILE"
chmod 640 "$LOG_FILE" 2>/dev/null || true

SECRET_VALUES=()
LOADED_ENV_KEYS=()
PRESENT_ENV_KEYS=()
HTTP_CODE="000"
HTTP_BODY=""
PREFLIGHT_FAILURES=0
PREFLIGHT_WARNINGS=0
AUDIT_FAILURES=0
AUDIT_DEGRADED=0

_is_sensitive_key() {
    local k="$1"
    case "$k" in
        ONOS_PASSWORD|SENTINEL_SYSTEM_API_KEY|SENTINEL_ONOS_BRIDGE_SECRET|SENTINEL_AUTH_SECRET|\
        SENTINEL_ADMIN_PASSWORD_HASH|SENTINEL_ENGINEER_PASSWORD_HASH|SENTINEL_OPERATOR_PASSWORD_HASH|\
        *_PASSWORD|*_SECRET|*_TOKEN|*_API_KEY|*_HASH|*_PRIVATE_KEY|*CREDENTIAL*)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

_register_secret_value() {
    local v="$1"
    if [[ -n "$v" && ${#v} -ge 4 ]]; then
        SECRET_VALUES+=("$v")
    fi
}

_register_existing_env_secrets() {
    local k=""
    local v=""
    while IFS= read -r k; do
        [[ -z "$k" ]] && continue
        if _is_sensitive_key "$k"; then
            v="${!k:-}"
            _register_secret_value "$v"
        fi
    done < <(compgen -e)
}

_register_existing_env_secrets

redact_text() {
    local msg="${1:-}"
    local i=0
    local s=""
    for (( i=0; i<${#SECRET_VALUES[@]}; i++ )); do
        s="${SECRET_VALUES[$i]}"
        if [[ -n "$s" && "$msg" == *"$s"* ]]; then
            msg="${msg//"$s"/[REDACTED]}"
        fi
    done
    local prev_nocase=0
    shopt -q nocasematch && prev_nocase=1 || true
    shopt -s nocasematch
    local needs_regex=0
    if [[ "$msg" == *authorization* || "$msg" == *x-api-key* || "$msg" == *password* || "$msg" == *passwd* || "$msg" == *" -p "* || "$msg" == *api_key* || "$msg" == *secret=* || "$msg" == *token=* ]]; then
        needs_regex=1
    fi
    if (( prev_nocase == 0 )); then
        shopt -u nocasematch
    fi
    if (( needs_regex == 1 )); then
        msg="$(printf '%s' "$msg" | sed -E \
            -e 's/([Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn][[:space:]]*[:=][[:space:]]*([Bb][Aa][Ss][Ii][Cc]|[Bb][Ee][Aa][Rr][Ee][Rr])[[:space:]]+)[^[:space:]"'\'',;]+/\1[REDACTED]/g' \
            -e 's/([Xx]-[Aa][Pp][Ii]-[Kk][Ee][Yy][[:space:]]*[:=][[:space:]]*)[^[:space:]"'\'',;]+/\1[REDACTED]/g' \
            -e 's/(\b([Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Pp][Aa][Ss][Ss][Ww][Dd]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Aa][Pp][Ii]_[Kk][Ee][Yy]|[Tt][Oo][Kk][Ee][Nn])[[:space:]]*[:=][[:space:]]*)[^[:space:]"'\'',;]+/\1[REDACTED]/g' \
            -e 's/([[:space:]]-p[[:space:]]+)[^[:space:]"'\'']+/\1[REDACTED]/g')"
    fi
    printf '%s' "$msg"
}

redact_stream() {
    "$PY_HELPER" -u -c '
import base64, os, re, sys

secrets = []
suffixes = ("_PASSWORD", "_SECRET", "_TOKEN", "_API_KEY", "_HASH", "_PRIVATE_KEY")
explicit = {
    "ONOS_PASSWORD",
    "SENTINEL_SYSTEM_API_KEY",
    "SENTINEL_ONOS_BRIDGE_SECRET",
    "SENTINEL_AUTH_SECRET",
    "SENTINEL_ADMIN_PASSWORD_HASH",
    "SENTINEL_ENGINEER_PASSWORD_HASH",
    "SENTINEL_OPERATOR_PASSWORD_HASH",
}
for k, v in os.environ.items():
    if not v or len(v) < 4:
        continue
    if k in explicit or k.endswith(suffixes) or "CREDENTIAL" in k.upper():
        secrets.append(v)
u = os.environ.get("ONOS_USERNAME", "")
p = os.environ.get("ONOS_PASSWORD", "")
if u and p:
    secrets.append(base64.b64encode(f"{u}:{p}".encode("utf-8")).decode("ascii"))
secrets = sorted(set(secrets), key=len, reverse=True)

patterns = [
    (re.compile(r"(?i)(authorization\s*[:=]\s*(?:basic|bearer)\s+)[^\s\"'\'',;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(x-api-key\s*[:=]\s*)[^\s\"'\'',;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(\b(?:password|passwd|secret|api_key|token)\s*[:=]\s*)[^\s\"'\'',;]+"), r"\1[REDACTED]"),
    (re.compile(r"(\s-p\s+)[^\s\"'\'']+"), r"\1[REDACTED]"),
]

try:
    for raw in sys.stdin.buffer:
        line = raw.decode("utf-8", errors="replace")
        for s in secrets:
            if s in line:
                line = line.replace(s, "[REDACTED]")
        for pat, repl in patterns:
            line = pat.sub(repl, line)
        sys.stdout.write(line)
        sys.stdout.flush()
except BrokenPipeError:
    pass
'
}

log_msg() {
    local level="$1"
    shift
    local raw_msg="$*"
    local safe_msg
    safe_msg="$(redact_text "$raw_msg")"
    local ts
    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    local line="${ts} [${level}] ${safe_msg}"
    if [[ ! -L "$LOG_FILE" ]]; then
        printf '%s\n' "$line" >> "$LOG_FILE" 2>/dev/null || true
    fi
    if [[ "$level" == "FAIL" || "$level" == "ERROR" ]]; then
        printf '%s\n' "$line" >&2
    else
        printf '%s\n' "$line"
    fi
}

log_info()     { log_msg "INFO" "$*"; }
log_pass()     { log_msg "PASS" "$*"; }
log_warn()     { log_msg "WARN" "$*"; }
log_degraded() { log_msg "DEGRADED" "$*"; }
log_fail()     { log_msg "FAIL" "$*"; }

pf_pass() { log_pass "[PREFLIGHT] $*"; }
pf_warn() { PREFLIGHT_WARNINGS=$((PREFLIGHT_WARNINGS + 1)); log_warn "[PREFLIGHT] $*"; }
pf_fail() { PREFLIGHT_FAILURES=$((PREFLIGHT_FAILURES + 1)); log_fail "[PREFLIGHT] $*"; }

au_pass()     { log_pass "[AUDIT] $*"; }
au_degraded() { AUDIT_DEGRADED=$((AUDIT_DEGRADED + 1)); log_degraded "[AUDIT] $*"; }
au_fail()     { AUDIT_FAILURES=$((AUDIT_FAILURES + 1)); log_fail "[AUDIT] $*"; }

# ---------------------------------------------------------------------------
# Non-symlink ownership restoration (Requirement 8)
# ---------------------------------------------------------------------------
chown_app_user_nonsymlink() {
    local target="$1"
    local app_group="$2"
    if [[ ! -e "$target" && ! -L "$target" ]]; then
        return 0
    fi
    if [[ -L "$target" ]]; then
        log_warn "Refusing to chown symlink: $target"
        return 0
    fi
    chown -h "${SENTINEL_APP_USER}:${app_group}" "$target" 2>/dev/null || true
}

fix_ownership() {
    if (( EUID != 0 )); then
        return 0
    fi
    if ! id "$SENTINEL_APP_USER" >/dev/null 2>&1; then
        log_warn "SENTINEL_APP_USER '$SENTINEL_APP_USER' not found; skipping ownership fix."
        return 0
    fi
    local app_group
    app_group="$(id -gn "$SENTINEL_APP_USER")"
    local rel=""
    for rel in "${RUNTIME_OWNERSHIP_FILES[@]}"; do
        chown_app_user_nonsymlink "${REPO_ROOT}/${rel}" "$app_group"
    done
    local f=""
    local nullglob_was_set=0
    shopt -q nullglob && nullglob_was_set=1 || true
    shopt -s nullglob
    for f in "${SENTINEL_LOG_DIR}"/start_project_*.log; do
        chown_app_user_nonsymlink "$f" "$app_group"
    done
    if (( nullglob_was_set == 0 )); then
        shopt -u nullglob
    fi
}

on_exit() {
    local rc=$?
    fix_ownership || true
    return "$rc"
}
trap on_exit EXIT

# ---------------------------------------------------------------------------
# Safe privilege check (Requirement 1)
# ---------------------------------------------------------------------------
validate_privileges() {
    if (( PREFLIGHT_ONLY == 1 || STATUS_ONLY == 1 )); then
        if (( EUID == 0 )); then
            log_info "Privilege mode: root (read-only mode)"
        else
            log_info "Privilege mode: non-root (read-only mode enabled)"
        fi
        return 0
    fi
    if (( EUID == 0 )); then
        log_info "Privilege mode: root (EUID=0)"
        return 0
    fi
    if ! command -v sudo >/dev/null 2>&1; then
        log_fail "Not running as root and 'sudo' is unavailable."
        exit 1
    fi
    log_info "Not running as root; validating interactive sudo credentials (sudo -v)..."
    if ! sudo -v; then
        log_fail "Failed to obtain sudo credentials."
        exit 1
    fi
    log_pass "Privilege check passed (sudo credentials cached)."
}

# ---------------------------------------------------------------------------
# Safe env loader (NO shell source/eval, preserves literal $ in hashes)
# ---------------------------------------------------------------------------
_trim_ws() {
    local s="$1"
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"
    printf '%s' "$s"
}

load_env_file_safe() {
    LOADED_ENV_KEYS=()
    PRESENT_ENV_KEYS=()

    if [[ ! -f "$SENTINEL_ENV_FILE" ]]; then
        pf_fail "Env file missing: $SENTINEL_ENV_FILE"
        return 1
    fi
    if [[ ! -r "$SENTINEL_ENV_FILE" ]]; then
        pf_fail "Env file unreadable: $SENTINEL_ENV_FILE"
        return 1
    fi

    local perms=""
    perms="$(stat -c '%a' "$SENTINEL_ENV_FILE" 2>/dev/null || echo "")"
    if [[ -n "$perms" ]]; then
        local other_perm="${perms: -1}"
        if [[ "$other_perm" != "0" ]]; then
            pf_warn "Env file $SENTINEL_ENV_FILE is world-accessible (mode $perms); recommend 0640."
        fi
    fi

    local raw_line="" line="" key="" val="" first_ch="" last_ch=""
    while IFS= read -r raw_line || [[ -n "$raw_line" ]]; do
        raw_line="${raw_line%$'\r'}"
        line="$(_trim_ws "$raw_line")"
        [[ -z "$line" || "$line" == \#* ]] && continue
        if [[ "$line" == export[[:space:]]* ]]; then
            line="$(_trim_ws "${line#export }")"
        fi
        [[ "$line" != *=* ]] && continue
        key="$(_trim_ws "${line%%=*}")"
        val="$(_trim_ws "${line#*=}")"
        if [[ ! "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
            pf_warn "Ignoring invalid env key syntax in $SENTINEL_ENV_FILE."
            continue
        fi
        if (( ${#val} >= 2 )); then
            first_ch="${val:0:1}"
            last_ch="${val: -1}"
            if [[ ( "$first_ch" == '"' && "$last_ch" == '"' ) || ( "$first_ch" == "'" && "$last_ch" == "'" ) ]]; then
                val="${val:1:${#val}-2}"
            fi
        fi
        LOADED_ENV_KEYS+=("$key")
        if [[ -z "${!key:-}" ]]; then
            printf -v "$key" '%s' "$val"
            export "$key"
        fi
        if _is_sensitive_key "$key"; then
            _register_secret_value "${!key:-}"
            _register_secret_value "$val"
        fi
    done < "$SENTINEL_ENV_FILE"

    # Register base64 ONOS Basic token in memory for redaction only (never printed)
    if [[ -n "${ONOS_USERNAME:-}" && -n "${ONOS_PASSWORD:-}" ]]; then
        local b64=""
        b64="$("$PY_HELPER" -c '
import base64, os, sys
u = os.environ.get("ONOS_USERNAME", "")
p = os.environ.get("ONOS_PASSWORD", "")
if u and p:
    sys.stdout.write(base64.b64encode(f"{u}:{p}".encode("utf-8")).decode("ascii"))
' 2>/dev/null || true)"
        _register_secret_value "$b64"
    fi

    if (( ${#LOADED_ENV_KEYS[@]} > 0 )); then
        log_info "Loaded env key names from $SENTINEL_ENV_FILE: ${LOADED_ENV_KEYS[*]}"
    else
        pf_warn "No env keys parsed from $SENTINEL_ENV_FILE"
    fi

    local req_key="" missing_keys=()
    for req_key in "${REQUIRED_ENV_KEYS[@]}"; do
        if [[ -n "${!req_key:-}" ]]; then
            PRESENT_ENV_KEYS+=("$req_key")
        else
            missing_keys+=("$req_key")
        fi
    done

    if (( ${#missing_keys[@]} > 0 )); then
        pf_fail "Missing required env key names: ${missing_keys[*]}"
    else
        pf_pass "All required env key names present: ${REQUIRED_ENV_KEYS[*]}"
    fi

    # Warn if no operator/engineer/admin role hash is provisioned
    local roles_found=()
    local role=""
    for role in ADMIN ENGINEER OPERATOR; do
        local u_var="SENTINEL_${role}_USER"
        local h_var="SENTINEL_${role}_PASSWORD_HASH"
        if [[ -n "${!u_var:-}" && -n "${!h_var:-}" ]]; then
            roles_found+=("$role")
        elif [[ -n "${!u_var:-}" || -n "${!h_var:-}" ]]; then
            pf_warn "Incomplete role credential pair for $role (expected both ${u_var} and ${h_var})."
        fi
    done
    if (( ${#roles_found[@]} == 0 )); then
        pf_warn "No SENTINEL_{ADMIN,ENGINEER,OPERATOR}_{USER,PASSWORD_HASH} pair provisioned."
    else
        pf_pass "Role auth accounts provisioned (names only): ${roles_found[*]}"
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Curl helper (injects auth strictly via stdin -K -, never argv!)
# ---------------------------------------------------------------------------
curl_get_with_status() {
    local url="$1"
    local auth_mode="${2:-none}"
    local timeout_s="${3:-4}"
    HTTP_CODE="000"
    HTTP_BODY=""
    local cfg=""
    local raw=""
    local rc=0

    case "$auth_mode" in
        onos)
            local b64=""
            b64="$("$PY_HELPER" -c '
import base64, os, sys
u = os.environ.get("ONOS_USERNAME", "")
p = os.environ.get("ONOS_PASSWORD", "")
if not (u and p):
    sys.exit(1)
sys.stdout.write(base64.b64encode(f"{u}:{p}".encode("utf-8")).decode("ascii"))
' 2>/dev/null)" || return 1
            cfg="header = \"Authorization: Basic ${b64}\""
            ;;
        api_key)
            local escaped_key=""
            escaped_key="$("$PY_HELPER" -c '
import os, sys
k = os.environ.get("SENTINEL_SYSTEM_API_KEY", "")
if not k:
    sys.exit(1)
sys.stdout.write(k.replace("\\", "\\\\").replace("\"", "\\\""))
' 2>/dev/null)" || return 1
            cfg="header = \"X-API-Key: ${escaped_key}\""
            ;;
        none)
            cfg=""
            ;;
        *)
            return 1
            ;;
    esac

    set +e
    if [[ -n "$cfg" ]]; then
        raw="$(printf '%s\n' "$cfg" | curl -sS --max-time "$timeout_s" -K - -w $'\n__HTTP_CODE__:%{http_code}' "$url" 2>/dev/null)"
        rc=$?
    else
        raw="$(curl -sS --max-time "$timeout_s" -w $'\n__HTTP_CODE__:%{http_code}' "$url" 2>/dev/null)"
        rc=$?
    fi
    set -e

    if [[ "$raw" == *$'\n__HTTP_CODE__:'* ]]; then
        HTTP_CODE="${raw##*$'\n__HTTP_CODE__:'}"
        HTTP_CODE="${HTTP_CODE%%[^0-9]*}"
        HTTP_BODY="${raw%$'\n__HTTP_CODE__:'*}"
    elif [[ "$raw" == __HTTP_CODE__:* ]]; then
        HTTP_CODE="${raw#__HTTP_CODE__:}"
        HTTP_CODE="${HTTP_CODE%%[^0-9]*}"
        HTTP_BODY=""
    else
        HTTP_CODE="000"
        HTTP_BODY=""
    fi
    if (( rc != 0 )) && [[ "$HTTP_CODE" == "000" ]]; then
        return 0
    fi
    [[ -z "$HTTP_CODE" ]] && HTTP_CODE="000"
    return 0
}

# ---------------------------------------------------------------------------
# JSON & SQLite & ONOS log inspection helpers
# ---------------------------------------------------------------------------
json_valid_file() {
    "$PY_HELPER" -c '
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    json.load(f)
' "$1" >/dev/null 2>&1
}

check_onos_mount_and_heap() {
    # Returns 0 and prints "STATUS|RUNNING|MOUNT_OK|HEAP_OK|LOG_MOUNT_SRC"
    local mounts_json="" env_lines="" running=""
    if ! docker inspect "$ONOS_CONTAINER" >/dev/null 2>&1; then
        echo "MISSING|false|false|false|"
        return 1
    fi
    running="$(docker inspect -f '{{.State.Running}}' "$ONOS_CONTAINER" 2>/dev/null || echo "false")"
    mounts_json="$(docker inspect -f '{{json .Mounts}}' "$ONOS_CONTAINER" 2>/dev/null || echo "[]")"
    env_lines="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$ONOS_CONTAINER" 2>/dev/null | grep -E '^(JAVA_OPTS|ONOS_OPTS)=' || true)"

    "$PY_HELPER" -c '
import json, sys
running = sys.argv[1].strip().lower() == "true"
mounts_raw = sys.argv[2]
env_raw = sys.argv[3]
mount_ok = False
log_src = ""
try:
    mounts = json.loads(mounts_raw) if mounts_raw.strip() else []
except Exception:
    mounts = []
for m in mounts:
    if not isinstance(m, dict):
        continue
    mtype = str(m.get("Type", "")).lower()
    src = str(m.get("Source", "")).strip()
    dst = str(m.get("Destination", "")).strip()
    if mtype == "bind" and src and ("data/db" in dst):
        mount_ok = True
    if mtype == "bind" and src and ("data/log" in dst):
        log_src = src
heap_ok = False
for line in env_raw.splitlines():
    if line.startswith(("JAVA_OPTS=", "ONOS_OPTS=")):
        if "Xmx3g" in line or "Xmx4g" in line:
            heap_ok = True
print(f"OK|{str(running).lower()}|{str(mount_ok).lower()}|{str(heap_ok).lower()}|{log_src}")
' "$running" "$mounts_json" "$env_lines"
}

check_onos_app_active() {
    # Returns 0 if HTTP 200 and state == ACTIVE; prints "CODE|STATE"
    if ! curl_get_with_status "http://127.0.0.1:8181/onos/v1/applications/org.sdnsentinel.security" "onos" 4; then
        echo "NOAUTH|MISSING_CREDS"
        return 1
    fi
    local app_state=""
    if [[ "$HTTP_CODE" == "200" ]]; then
        app_state="$(printf '%s' "$HTTP_BODY" | "$PY_HELPER" -c '
import json, sys
try:
    d = json.load(sys.stdin)
    print(str(d.get("state", "UNKNOWN")).upper())
except Exception:
    print("INVALID_JSON")
' 2>/dev/null || echo "INVALID_JSON")"
        echo "${HTTP_CODE}|${app_state}"
        [[ "$app_state" == "ACTIVE" ]] && return 0
        return 1
    fi
    echo "${HTTP_CODE}|UNAVAILABLE"
    return 1
}

check_onos_log_signatures() {
    # Reads docker logs (and optional karaf.log from data/log bind mount)
    # Prints "ATOMIX_896_NPE=<n>|INDEX_104=<n>"
    local log_mount_src="${1:-}"
    local extra_log=""
    if [[ -n "$log_mount_src" && -r "${log_mount_src}/karaf.log" ]]; then
        extra_log="${log_mount_src}/karaf.log"
    fi
    docker logs "$ONOS_CONTAINER" 2>&1 | "$PY_HELPER" -c '
import re, sys

atomix_npe = 0
index_104 = 0
re_npe = re.compile(r"NullPointerException")
re_atomix_896 = re.compile(r"(?i)(atomix|consistentmap|raft|partition|storage).*\.java:896\)|io\.atomix.*:896\b")
re_inline_atomix_896 = re.compile(r"(?i)NullPointerException.*(?:atomix|consistentmap).*:896\b")
re_idx104 = re.compile(
    r"(?i)(?:(?:IndexOutOfBoundsException|ArrayIndexOutOfBoundsException|KryoException|BufferUnderflowException).*"
    r"(?:\bIndex[: ]+104\b|\b104\b.*out of bounds|\bclass\s*id[: ]+104\b|\bID[: ]+104\b))"
    r"|(?:\bIndex[: ]+104\b\s+out of bounds)"
    r"|(?:INDEX_104)"
)

def scan(lines):
    global atomix_npe, index_104
    npe_window = 0
    for line in lines:
        if "ATOMIX_896_NPE" in line or re_inline_atomix_896.search(line):
            atomix_npe += 1
            npe_window = 0
        elif re_npe.search(line):
            npe_window = 15
        elif npe_window > 0:
            npe_window -= 1
            if re_atomix_896.search(line):
                atomix_npe += 1
                npe_window = 0
        if re_idx104.search(line):
            index_104 += 1

scan(raw.decode("utf-8", errors="replace") for raw in sys.stdin.buffer)
extra = sys.argv[1] if len(sys.argv) > 1 else ""
if extra:
    try:
        with open(extra, "r", encoding="utf-8", errors="replace") as f:
            scan(f)
    except OSError:
        pass
print(f"ATOMIX_896_NPE={atomix_npe}|INDEX_104={index_104}")
' "$extra_log"
}

check_dpi_db_readonly() {
    # Strictly read-only SQLite check (PRAGMA integrity_check + dpi_stats heartbeat freshness)
    # Prints "OK|integrity|age_s" or "FAIL|reason|"
    "$PY_HELPER" -c '
import os, sqlite3, sys, time
from urllib.parse import quote

db_path = sys.argv[1]
max_age = float(sys.argv[2])
if not os.path.isfile(db_path):
    print("FAIL|missing|")
    sys.exit(1)
if os.path.getsize(db_path) <= 0:
    print("FAIL|empty|")
    sys.exit(1)
if not os.access(db_path, os.R_OK):
    print("FAIL|unreadable|")
    sys.exit(1)
uri = "file:" + quote(db_path) + "?mode=ro"
try:
    conn = sqlite3.connect(uri, uri=True, timeout=3.0)
except Exception as e:
    print(f"FAIL|open_error:{type(e).__name__}|")
    sys.exit(1)
try:
    row = conn.execute("PRAGMA integrity_check").fetchone()
    integrity = str(row[0]).strip().lower() if row else "unknown"
    if integrity != "ok":
        print(f"FAIL|integrity:{integrity}|")
        sys.exit(1)
    srow = conn.execute("SELECT updated_at FROM dpi_stats WHERE id = 1").fetchone()
    if not srow or srow[0] is None:
        print("FAIL|dpi_stats_missing|")
        sys.exit(1)
    age = time.time() - float(srow[0])
    if age < -5.0:
        print(f"FAIL|heartbeat_future_skew:{age:.2f}|")
        sys.exit(1)
    if age > max_age:
        print(f"FAIL|heartbeat_stale:{age:.2f}s>{max_age:.0f}s|")
        sys.exit(1)
    print(f"OK|ok|{max(0.0, age):.2f}")
except Exception as e:
    print(f"FAIL|query_error:{type(e).__name__}|")
    sys.exit(1)
finally:
    conn.close()
' "$SENTINEL_DPI_DB_PATH" "$DPI_HEARTBEAT_MAX_AGE_S"
}

check_dnsmasq_config_binding() {
    # Returns 0 if interface=ovs-router is configured and no conflicting bind exists
    "$PY_HELPER" -c '
import glob, os, sys

conf = sys.argv[1]
conf_d = sys.argv[2]
files = []
if os.path.isfile(conf):
    files.append(conf)
if os.path.isdir(conf_d):
    skip_suffixes = (".dpkg-dist", ".dpkg-old", ".dpkg-new")
    for name in sorted(os.listdir(conf_d)):
        if name.endswith(skip_suffixes):
            continue
        p = os.path.join(conf_d, name)
        if os.path.isfile(p):
            files.append(p)
if not files:
    print("FAIL|no_dnsmasq_config")
    sys.exit(1)
ifaces = []
has_conflict = False
except_ovs_router = False
for p in files:
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("interface="):
                    val = line.split("=", 1)[1].strip()
                    if val:
                        ifaces.append(val)
                elif line.startswith("except-interface="):
                    val = line.split("=", 1)[1].strip()
                    if val == "ovs-router":
                        except_ovs_router = True
                elif line.startswith("listen-address="):
                    val = line.split("=", 1)[1].strip()
                    if val not in ("10.10.10.1", "127.0.0.1"):
                        has_conflict = True
    except OSError:
        continue
if except_ovs_router:
    print("FAIL|except_interface_ovs_router")
    sys.exit(1)
if has_conflict:
    print("FAIL|disallowed_listen_address")
    sys.exit(1)
if ifaces == ["ovs-router"] or (ifaces and set(ifaces) == {"ovs-router"}):
    print("OK|ovs-router")
    sys.exit(0)
joined = ",".join(ifaces) if ifaces else "none"
print("FAIL|unexpected_interfaces:" + joined)
sys.exit(1)
' "$DNSMASQ_CONF" "$DNSMASQ_D_DIR"
}

check_dnsmasq_dropin() {
    if [[ ! -f "$DNSMASQ_DROPIN" ]]; then
        echo "MISSING"
        return 1
    fi
    if ! grep -Eq '^[[:space:]]*After=.*sdn-sentinel\.service' "$DNSMASQ_DROPIN" 2>/dev/null; then
        echo "BAD_ORDERING"
        return 1
    fi
    echo "OK"
    return 0
}

ovs_router_has_ip() {
    command -v ip >/dev/null 2>&1 || return 1
    ip -4 addr show dev ovs-router 2>/dev/null | grep -Fq "inet 10.10.10.1/24"
}

in_sdn_sentinel_cgroup() {
    if [[ -r /proc/self/cgroup ]] && grep -q "sdn-sentinel\.service" /proc/self/cgroup 2>/dev/null; then
        return 0
    fi
    return 1
}

check_dnsmasq_runtime_bind() {
    # Verify UDP :67 listener (if visible via ss) is strictly bound to ovs-router / 10.10.10.1
    if ! command -v ss >/dev/null 2>&1; then
        echo "SKIP|no_ss"
        return 0
    fi
    local lines=""
    lines="$(ss -uln 2>/dev/null | grep -E ':67[[:space:]]' || true)"
    if [[ -z "$lines" ]]; then
        echo "FAIL|no_udp_67_listener"
        return 1
    fi
    local bad=""
    bad="$(printf '%s\n' "$lines" | grep -vE '(ovs-router:67|10\.10\.10\.1:67)' || true)"
    if [[ -n "$bad" ]]; then
        echo "FAIL|wildcard_or_foreign_udp_67"
        return 1
    fi
    echo "OK|ovs-router_only"
    return 0
}

count_dpi_agent_procs() {
    if ! command -v pgrep >/dev/null 2>&1; then
        echo "0"
        return 0
    fi
    local cnt=""
    cnt="$(pgrep -fc '[b]rain/dpi_agent\.py' 2>/dev/null || true)"
    [[ -z "$cnt" ]] && cnt="0"
    echo "$cnt"
}

proc_running() {
    local pattern="$1"
    command -v pgrep >/dev/null 2>&1 || return 1
    pgrep -f "$pattern" >/dev/null 2>&1
}

run_ovs_vsctl() {
    if (( EUID == 0 )); then
        ovs-vsctl "$@"
    elif ovs-vsctl --timeout=2 br-exists s1 >/dev/null 2>&1; then
        ovs-vsctl "$@"
    elif command -v sudo >/dev/null 2>&1 && sudo -n ovs-vsctl --timeout=2 br-exists s1 >/dev/null 2>&1; then
        sudo -n ovs-vsctl "$@"
    else
        ovs-vsctl "$@"
    fi
}

run_ovs_ofctl() {
    if (( EUID == 0 )); then
        ovs-ofctl "$@"
    elif ovs-ofctl -O OpenFlow13 dump-flows s1 >/dev/null 2>&1; then
        ovs-ofctl "$@"
    elif command -v sudo >/dev/null 2>&1 && sudo -n ovs-ofctl -O OpenFlow13 dump-flows s1 >/dev/null 2>&1; then
        sudo -n ovs-ofctl "$@"
    else
        ovs-ofctl "$@"
    fi
}

# ---------------------------------------------------------------------------
# Requirement 3: Pre-flight validation
# ---------------------------------------------------------------------------
check_ports_preflight() {
    local listeners=""
    if command -v ss >/dev/null 2>&1; then
        listeners="$(ss -tlnp 2>/dev/null || true)"
    fi

    local port=""
    for port in 5000 5173 6653 8181; do
        local port_lines=""
        port_lines="$(printf '%s\n' "$listeners" | grep -E ":${port}[[:space:]]" || true)"
        if [[ -z "$port_lines" ]]; then
            log_info "[PREFLIGHT] Port $port currently free."
            continue
        fi
        case "$port" in
            5000)
                curl_get_with_status "http://127.0.0.1:5000/healthz" "none" 3 || true
                if [[ "$HTTP_CODE" == "200" ]] || printf '%s' "$port_lines" | grep -qE 'api_server|python'; then
                    if [[ "$HTTP_CODE" == "200" ]]; then
                        pf_pass "Port 5000 already served by Sentinel Backend API (idempotent reuse)."
                    else
                        pf_warn "Port 5000 occupied by Python process not returning /healthz 200 (may restart via orchestrator)."
                    fi
                    if printf '%s' "$port_lines" | grep -qE '(0\.0\.0\.0:5000|\[::\]:5000|\*:5000)'; then
                        pf_warn "Port 5000 currently bound to wildcard address; restart via start_project.sh will apply API_HOST=127.0.0.1."
                    fi
                else
                    pf_fail "Port 5000 conflict: non-project listener detected!"
                fi
                ;;
            5173)
                curl_get_with_status "http://127.0.0.1:5173/health" "none" 3 || true
                local dash_proxy_code="$HTTP_CODE"
                curl_get_with_status "http://127.0.0.1:5173/" "none" 3 || true
                local dash_root_code="$HTTP_CODE"
                if [[ "$dash_root_code" == "200" && "$dash_proxy_code" == "200" ]] || printf '%s' "$port_lines" | grep -qE 'vite|node'; then
                    pf_pass "Port 5173 already served by Sentinel Dashboard (idempotent reuse)."
                elif [[ "$dash_root_code" == "200" ]]; then
                    pf_warn "Port 5173 returns 200 on / but /health proxy returned HTTP ${dash_proxy_code} (check backend/proxy)."
                else
                    pf_fail "Port 5173 conflict: non-project listener detected!"
                fi
                ;;
            6653|8181)
                pf_pass "Port $port already listening (idempotent ONOS listener reuse)."
                ;;
        esac
    done
}

run_preflight() {
    log_info "=== Phase 1: Pre-flight Validation ==="
    log_info "REPO_ROOT=$REPO_ROOT"
    log_info "SENTINEL_ENV_FILE=$SENTINEL_ENV_FILE"
    log_info "SENTINEL_DPI_DB_PATH=$SENTINEL_DPI_DB_PATH"
    log_info "LOG_FILE=$LOG_FILE"

    # 1. Required project files
    local rel=""
    for rel in "${REQUIRED_FILES[@]}"; do
        local full="${REPO_ROOT}/${rel}"
        if [[ "$rel" == "venv/bin/python3" ]]; then
            if [[ -x "$full" ]]; then
                pf_pass "Required executable present: $rel"
            else
                pf_fail "Missing or non-executable required file: $rel"
            fi
        elif [[ ! -s "$full" || ! -r "$full" ]]; then
            pf_fail "Missing, empty, or unreadable required file: $rel"
        elif [[ "$rel" == *.json ]]; then
            if json_valid_file "$full"; then
                pf_pass "Required JSON valid: $rel"
            else
                pf_fail "Invalid JSON in required file: $rel"
            fi
        else
            pf_pass "Required file present: $rel"
        fi
    done

    # 2. Required ML model files (ML IS REQUIRED — never skip or bypass)
    for rel in "${REQUIRED_ML_MODELS[@]}"; do
        local full="${REPO_ROOT}/${rel}"
        if [[ -s "$full" && -r "$full" ]]; then
            pf_pass "Required ML model non-empty: $rel"
        else
            pf_fail "Missing or empty required ML model file: $rel"
        fi
    done

    local opt_dir=""
    for opt_dir in "models/v3" "ml_training_v2/models"; do
        local opt_full="${REPO_ROOT}/${opt_dir}"
        if [[ -d "$opt_full" ]]; then
            local cnt=""
            cnt="$(find "$opt_full" -maxdepth 1 -type f -size +0c 2>/dev/null | wc -l | tr -d ' ')"
            pf_pass "Auxiliary ML artifact directory present: $opt_dir (${cnt} non-empty files)"
        else
            pf_warn "Auxiliary ML artifact directory absent: $opt_dir"
        fi
    done

    # 3. Safe env file loading & key-name verification (NEVER print values!)
    load_env_file_safe || true

    # 4. ONOS container safety guard (protects against controller.py recreating/wiping onos!)
    local onos_log_src=""
    if ! command -v docker >/dev/null 2>&1; then
        pf_fail "docker CLI not available — cannot verify ONOS container safety guard."
    else
        local guard_out=""
        guard_out="$(check_onos_mount_and_heap || true)"
        local g_status="" g_running="" g_mount="" g_heap=""
        IFS='|' read -r g_status g_running g_mount g_heap onos_log_src <<< "$guard_out"
        if [[ "$g_status" != "OK" ]]; then
            pf_fail "ABORT GUARD: ONOS container '$ONOS_CONTAINER' does NOT exist! Refusing to let controller.py create an unmounted container."
        else
            if [[ "$g_mount" != "true" ]]; then
                pf_fail "ABORT GUARD: ONOS container '$ONOS_CONTAINER' missing persistent bind mount containing 'data/db'!"
            else
                pf_pass "ONOS container '$ONOS_CONTAINER' has persistent data/db bind mount."
            fi
            if [[ "$g_heap" != "true" ]]; then
                pf_fail "ABORT GUARD: ONOS container '$ONOS_CONTAINER' missing Xmx3g/Xmx4g in JAVA_OPTS/ONOS_OPTS! Refusing to proceed (prevents destructive recreate)."
            else
                pf_pass "ONOS container '$ONOS_CONTAINER' configured with Xmx3g/Xmx4g heap."
            fi
        fi

        # Confirm backup container exists untouched
        if docker inspect "$ONOS_BACKUP_CONTAINER" >/dev/null 2>&1; then
            local bk_running=""
            bk_running="$(docker inspect -f '{{.State.Running}}' "$ONOS_BACKUP_CONTAINER" 2>/dev/null || echo "false")"
            if [[ "${bk_running,,}" == "false" ]]; then
                pf_pass "Backup container '$ONOS_BACKUP_CONTAINER' exists untouched (stopped)."
            else
                pf_warn "Backup container '$ONOS_BACKUP_CONTAINER' exists but is unexpectedly running; leaving untouched."
            fi
        else
            pf_warn "Backup container '$ONOS_BACKUP_CONTAINER' not found (leaving Docker state untouched)."
        fi

        # If safe guard passed, handle stopped state & ONOS REST readiness
        if [[ "$g_status" == "OK" && "$g_mount" == "true" && "$g_heap" == "true" ]]; then
            if [[ "$g_running" != "true" ]]; then
                if (( PREFLIGHT_ONLY == 1 )); then
                    pf_warn "ONOS container '$ONOS_CONTAINER' is stopped (preflight-only will not start it)."
                else
                    log_info "Starting stopped ONOS container '$ONOS_CONTAINER' via docker start (preserving mounts & heap)..."
                    if docker start "$ONOS_CONTAINER" >/dev/null 2>&1; then
                        pf_pass "Started existing ONOS container '$ONOS_CONTAINER'."
                        g_running="true"
                    else
                        pf_fail "Failed to start existing ONOS container '$ONOS_CONTAINER'."
                    fi
                fi
            else
                pf_pass "ONOS container '$ONOS_CONTAINER' is running."
            fi

            if [[ "$g_running" == "true" ]]; then
                local max_tries="$ONOS_WAIT_ATTEMPTS"
                if (( PREFLIGHT_ONLY == 1 )); then
                    max_tries=1
                fi
                local attempt=1 onos_ok=0 onos_res="" onos_code="" onos_state=""
                while (( attempt <= max_tries )); do
                    onos_res="$(check_onos_app_active || true)"
                    IFS='|' read -r onos_code onos_state <<< "$onos_res"
                    if [[ "$onos_code" == "200" && "$onos_state" == "ACTIVE" ]]; then
                        onos_ok=1
                        break
                    fi
                    if [[ "$onos_code" == "401" || "$onos_code" == "403" || "$onos_code" == "NOAUTH" ]]; then
                        break
                    fi
                    if (( attempt < max_tries )); then
                        sleep "$ONOS_WAIT_INTERVAL"
                    fi
                    attempt=$((attempt + 1))
                done
                if (( onos_ok == 1 )); then
                    pf_pass "ONOS REST 200 and org.sdnsentinel.security is ACTIVE."
                elif [[ "$onos_code" == "401" || "$onos_code" == "403" ]]; then
                    pf_fail "ONOS REST authentication failed (HTTP ${onos_code}). Check ONOS_USERNAME/ONOS_PASSWORD."
                elif [[ "$onos_code" == "NOAUTH" ]]; then
                    pf_fail "ONOS credentials missing; cannot verify org.sdnsentinel.security."
                else
                    pf_fail "ONOS REST/app not ready (HTTP=${onos_code}, state=${onos_state}) after ${attempt} attempt(s)."
                fi
            fi
        fi
    fi

    # 5. Port & duplicate listener check
    check_ports_preflight

    # Read-only status checks for DPI & dnsmasq when in --preflight-only mode
    if (( PREFLIGHT_ONLY == 1 )); then
        if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sentinel-dpi.service 2>/dev/null; then
            pf_pass "sentinel-dpi.service is active."
        else
            pf_warn "sentinel-dpi.service is not active (preflight-only will not start it)."
        fi
        local dpi_cnt=""
        dpi_cnt="$(count_dpi_agent_procs)"
        if (( dpi_cnt > 1 )); then
            pf_warn "Multiple dpi_agent.py processes detected (count=${dpi_cnt})."
        fi
        local dpi_res="" d_st="" d_int="" d_age=""
        dpi_res="$(check_dpi_db_readonly || true)"
        IFS='|' read -r d_st d_int d_age <<< "$dpi_res"
        if [[ "$d_st" == "OK" ]]; then
            pf_pass "DPI DB integrity_check=ok and heartbeat fresh (age=${d_age}s <= ${DPI_HEARTBEAT_MAX_AGE_S}s)."
        else
            pf_fail "DPI DB read-only check failed (${d_int}) at $SENTINEL_DPI_DB_PATH."
        fi

        local dropin_st=""
        dropin_st="$(check_dnsmasq_dropin || true)"
        if [[ "$dropin_st" == "OK" ]]; then
            pf_pass "dnsmasq drop-in present and ordered After=sdn-sentinel.service."
        else
            pf_warn "dnsmasq drop-in issue ($dropin_st): $DNSMASQ_DROPIN"
        fi
        if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet dnsmasq.service 2>/dev/null; then
            pf_pass "dnsmasq.service is active."
        else
            pf_warn "dnsmasq.service is not active (preflight-only will not start it)."
        fi
    fi

    log_info "Pre-flight summary: failures=${PREFLIGHT_FAILURES} warnings=${PREFLIGHT_WARNINGS}"
    if (( PREFLIGHT_FAILURES > 0 )); then
        log_fail "Pre-flight validation FAILED (${PREFLIGHT_FAILURES} mandatory failure(s)). Aborting safely."
        return 1
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Requirement 4: Ensure sentinel-dpi.service active (NO duplicate dpi_agent.py)
# ---------------------------------------------------------------------------
ensure_dpi_service() {
    log_info "=== Phase 2: Ensuring sentinel-dpi.service & Forensic DB ==="
    if ! command -v systemctl >/dev/null 2>&1; then
        log_fail "systemctl unavailable; cannot manage sentinel-dpi.service."
        return 1
    fi
    if systemctl is-active --quiet sentinel-dpi.service 2>/dev/null; then
        log_pass "sentinel-dpi.service already active (not spawning duplicate dpi_agent.py)."
    else
        if (( EUID == 0 )); then
            log_info "Starting sentinel-dpi.service via systemctl (never launching raw dpi_agent.py)..."
            systemctl start sentinel-dpi.service
        else
            log_info "Starting sentinel-dpi.service via sudo systemctl..."
            sudo systemctl start sentinel-dpi.service
        fi
        local i=1 active=0
        while (( i <= 6 )); do
            if systemctl is-active --quiet sentinel-dpi.service 2>/dev/null; then
                active=1
                break
            fi
            sleep 1
            i=$((i + 1))
        done
        if (( active != 1 )); then
            log_fail "sentinel-dpi.service failed to reach active state."
            return 1
        fi
        log_pass "sentinel-dpi.service started cleanly."
    fi

    local dpi_cnt=""
    dpi_cnt="$(count_dpi_agent_procs)"
    if (( dpi_cnt > 1 )); then
        log_warn "Detected ${dpi_cnt} dpi_agent.py processes (expected <= 1 managed by sentinel-dpi.service)."
    fi

    # Bounded poll for read-only DB integrity_check + heartbeat freshness
    local try=1 dpi_ok=0 dpi_res="" d_st="" d_int="" d_age=""
    while (( try <= 10 )); do
        dpi_res="$(check_dpi_db_readonly || true)"
        IFS='|' read -r d_st d_int d_age <<< "$dpi_res"
        if [[ "$d_st" == "OK" ]]; then
            dpi_ok=1
            break
        fi
        if [[ "$d_int" == integrity:* ]]; then
            break
        fi
        sleep 1
        try=$((try + 1))
    done
    if (( dpi_ok == 1 )); then
        log_pass "DPI DB verified read-only (integrity_check=ok, heartbeat age=${d_age}s <= ${DPI_HEARTBEAT_MAX_AGE_S}s)."
        return 0
    fi
    log_fail "DPI DB verification failed (${d_int}) at $SENTINEL_DPI_DB_PATH."
    return 1
}

# ---------------------------------------------------------------------------
# Requirement 5: Ensure acyclic dnsmasq.service is active (no deadlock!)
# ---------------------------------------------------------------------------
ensure_dnsmasq_service() {
    log_info "=== Phase 3: Ensuring Acyclic dnsmasq.service ==="
    local dropin_st=""
    dropin_st="$(check_dnsmasq_dropin || true)"
    if [[ "$dropin_st" == "OK" ]]; then
        log_pass "Acyclic drop-in verified: $DNSMASQ_DROPIN (After=sdn-sentinel.service)."
    else
        log_warn "dnsmasq drop-in check returned '$dropin_st' ($DNSMASQ_DROPIN)."
    fi

    local cfg_st=""
    cfg_st="$(check_dnsmasq_config_binding || true)"
    if [[ "$cfg_st" == OK\|* ]]; then
        log_pass "dnsmasq config strictly bound to ovs-router."
    else
        log_warn "dnsmasq config binding check returned '$cfg_st'."
    fi

    if ! command -v systemctl >/dev/null 2>&1; then
        log_fail "systemctl unavailable; cannot manage dnsmasq.service."
        return 1
    fi

    if systemctl is-active --quiet dnsmasq.service 2>/dev/null; then
        log_pass "dnsmasq.service already active (no restart issued — avoiding callback deadlock)."
        return 0
    fi

    if in_sdn_sentinel_cgroup; then
        log_warn "Running inside sdn-sentinel.service cgroup; deferring dnsmasq start to systemd ordering (no deadlock)."
        return 0
    fi

    if ovs_router_has_ip; then
        log_info "ovs-router holds 10.10.10.1/24; starting inactive dnsmasq.service cleanly..."
        if (( EUID == 0 )); then
            systemctl start dnsmasq.service
        else
            sudo systemctl start dnsmasq.service
        fi
        if systemctl is-active --quiet dnsmasq.service 2>/dev/null; then
            log_pass "dnsmasq.service started cleanly."
        else
            log_fail "dnsmasq.service failed to start."
            return 1
        fi
    else
        log_warn "ovs-router does not yet hold 10.10.10.1/24; orchestrator Layer 1 will bring up ovs-router first."
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Requirement 9: Comprehensive Readiness Audit
# ---------------------------------------------------------------------------
run_readiness_audit_once() {
    AUDIT_FAILURES=0
    AUDIT_DEGRADED=0

    # 1. OVS bridge s1, controller, fail_mode=secure, baseline NORMAL flow
    local ovs_ok=1 ovs_reasons=()
    if ! command -v ovs-vsctl >/dev/null 2>&1; then
        ovs_ok=0
        ovs_reasons+=("ovs-vsctl_missing")
    else
        if ! run_ovs_vsctl br-exists s1 >/dev/null 2>&1; then
            ovs_ok=0
            ovs_reasons+=("bridge_s1_missing")
        else
            local ctrl="" fm=""
            ctrl="$(run_ovs_vsctl get-controller s1 2>/dev/null | tr -d '\r' || echo "")"
            fm="$(run_ovs_vsctl get Bridge s1 fail_mode 2>/dev/null | tr -d '"\r' || echo "")"
            if [[ "$ctrl" != "tcp:127.0.0.1:6653" ]]; then
                ovs_ok=0
                ovs_reasons+=("controller=${ctrl:-none}")
            fi
            if [[ "$fm" != "secure" ]]; then
                ovs_ok=0
                ovs_reasons+=("fail_mode=${fm:-none}")
            fi
            if command -v ovs-ofctl >/dev/null 2>&1; then
                local flows=""
                flows="$(run_ovs_ofctl -O OpenFlow13 dump-flows s1 2>/dev/null || echo "")"
                if ! printf '%s\n' "$flows" | grep -q 'actions=NORMAL'; then
                    ovs_ok=0
                    ovs_reasons+=("normal_flow_missing")
                fi
            else
                ovs_ok=0
                ovs_reasons+=("ovs-ofctl_missing")
            fi
        fi
    fi
    if (( ovs_ok == 1 )); then
        au_pass "OVS bridge s1: controller=tcp:127.0.0.1:6653, fail_mode=secure, baseline NORMAL flow present"
    else
        au_fail "OVS bridge s1: ${ovs_reasons[*]}"
    fi

    # 2. ONOS container + mount + app ACTIVE + health/details UP + ATOMIX_896_NPE==0 + INDEX_104==0
    local onos_ok=1 onos_reasons=() onos_log_src=""
    if ! command -v docker >/dev/null 2>&1; then
        onos_ok=0
        onos_reasons+=("docker_missing")
    else
        local g_out="" g_st="" g_run="" g_mnt="" g_heap=""
        g_out="$(check_onos_mount_and_heap || true)"
        IFS='|' read -r g_st g_run g_mnt g_heap onos_log_src <<< "$g_out"
        if [[ "$g_st" != "OK" || "$g_run" != "true" ]]; then
            onos_ok=0
            onos_reasons+=("container_not_running")
        fi
        if [[ "$g_mnt" != "true" ]]; then
            onos_ok=0
            onos_reasons+=("missing_data_db_mount")
        fi
        if [[ "$g_heap" != "true" ]]; then
            onos_ok=0
            onos_reasons+=("missing_Xmx3g_or_Xmx4g")
        fi

        local app_res="" app_code="" app_state=""
        app_res="$(check_onos_app_active || true)"
        IFS='|' read -r app_code app_state <<< "$app_res"
        if [[ "$app_code" != "200" || "$app_state" != "ACTIVE" ]]; then
            onos_ok=0
            onos_reasons+=("app=${app_code}:${app_state}")
        fi

        if curl_get_with_status "http://127.0.0.1:8181/onos/sdnsentinel/health/details" "onos" 4; then
            if [[ "$HTTP_CODE" != "200" ]]; then
                onos_ok=0
                onos_reasons+=("health_details_http=${HTTP_CODE}")
            else
                local overall=""
                overall="$(printf '%s' "$HTTP_BODY" | "$PY_HELPER" -c '
import json, sys
try:
    d = json.load(sys.stdin)
    print(str(d.get("overall", "UNKNOWN")).upper())
except Exception:
    print("INVALID_JSON")
' 2>/dev/null || echo "INVALID_JSON")"
                if [[ "$overall" != "UP" ]]; then
                    onos_ok=0
                    onos_reasons+=("overall=${overall}")
                fi
            fi
        else
            onos_ok=0
            onos_reasons+=("health_details_noauth")
        fi

        local sig_out=""
        sig_out="$(check_onos_log_signatures "$onos_log_src" || echo "ATOMIX_896_NPE=-1|INDEX_104=-1")"
        local npe_cnt="" idx_cnt=""
        npe_cnt="${sig_out#ATOMIX_896_NPE=}"
        npe_cnt="${npe_cnt%%|*}"
        idx_cnt="${sig_out##*INDEX_104=}"
        if [[ "$npe_cnt" != "0" || "$idx_cnt" != "0" ]]; then
            onos_ok=0
            onos_reasons+=("log_errors:ATOMIX_896_NPE=${npe_cnt},INDEX_104=${idx_cnt}")
        fi
    fi
    if (( onos_ok == 1 )); then
        au_pass "ONOS: running, persistent mount, org.sdnsentinel.security=ACTIVE, overall=UP, ATOMIX_896_NPE=0, INDEX_104=0"
    else
        au_fail "ONOS: ${onos_reasons[*]}"
    fi

    # 3. dnsmasq.service active & strictly bound to ovs-router
    local dm_ok=1 dm_reasons=()
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet dnsmasq.service 2>/dev/null; then
        local dm_cfg="" dm_bind=""
        dm_cfg="$(check_dnsmasq_config_binding || true)"
        if [[ "$dm_cfg" != OK\|* ]]; then
            dm_ok=0
            dm_reasons+=("config:${dm_cfg}")
        fi
        dm_bind="$(check_dnsmasq_runtime_bind || true)"
        if [[ "$dm_bind" == FAIL\|* ]]; then
            dm_ok=0
            dm_reasons+=("runtime:${dm_bind}")
        fi
    else
        dm_ok=0
        dm_reasons+=("inactive")
    fi
    if (( dm_ok == 1 )); then
        au_pass "dnsmasq.service: active and strictly bound to ovs-router"
    else
        au_fail "dnsmasq.service: ${dm_reasons[*]}"
    fi

    # 4. sentinel-dpi.service active & read-only DB integrity_check=ok + heartbeat fresh
    local dpi_ok=1 dpi_reasons=()
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sentinel-dpi.service 2>/dev/null; then
        local dpi_res="" d_st="" d_int="" d_age=""
        dpi_res="$(check_dpi_db_readonly || true)"
        IFS='|' read -r d_st d_int d_age <<< "$dpi_res"
        if [[ "$d_st" != "OK" ]]; then
            dpi_ok=0
            dpi_reasons+=("db:${d_int}")
        fi
        local dpi_cnt=""
        dpi_cnt="$(count_dpi_agent_procs)"
        if (( dpi_cnt > 1 )); then
            au_degraded "sentinel-dpi.service: duplicate dpi_agent.py processes detected (count=${dpi_cnt})"
        fi
    else
        dpi_ok=0
        dpi_reasons+=("inactive")
    fi
    if (( dpi_ok == 1 )); then
        au_pass "sentinel-dpi.service: active, DB integrity_check=ok, heartbeat fresh (${d_age}s)"
    else
        au_fail "sentinel-dpi.service: ${dpi_reasons[*]}"
    fi

    # 5. FastAPI backend (/ready 200, /health READY, /sdn/status sdn_ready=true) + meter metrics
    local api_ok=1 api_reasons=() meter_summary=""
    curl_get_with_status "http://127.0.0.1:5000/ready" "none" 4 || true
    if [[ "$HTTP_CODE" != "200" ]]; then
        api_ok=0
        api_reasons+=("/ready=${HTTP_CODE}")
    fi
    curl_get_with_status "http://127.0.0.1:5000/health" "none" 4 || true
    local h_status="UNKNOWN"
    if [[ "$HTTP_CODE" != "200" ]]; then
        api_ok=0
        api_reasons+=("/health=${HTTP_CODE}")
    else
        h_status="$(printf '%s' "$HTTP_BODY" | "$PY_HELPER" -c '
import json, sys
try:
    d = json.load(sys.stdin)
    print(str(d.get("status", "UNKNOWN")).upper())
except Exception:
    print("INVALID_JSON")
' 2>/dev/null || echo "INVALID_JSON")"
        if [[ "$h_status" != "READY" ]]; then
            api_ok=0
            api_reasons+=("/health.status=${h_status}")
        fi
    fi
    curl_get_with_status "http://127.0.0.1:5000/sdn/status" "none" 4 || true
    if [[ "$HTTP_CODE" != "200" ]]; then
        api_ok=0
        api_reasons+=("/sdn/status=${HTTP_CODE}")
    else
        local sdn_parsed=""
        sdn_parsed="$(printf '%s' "$HTTP_BODY" | "$PY_HELPER" -c '
import json, sys
try:
    d = json.load(sys.stdin)
    sr = str(bool(d.get("sdn_ready"))).lower()
    mot = d.get("meter_objects_total")
    fwm = d.get("flows_with_meters")
    pmo = d.get("pending_meter_ops")
    unr = d.get("unreferenced_meters")
    print(f"{sr}|{mot}|{fwm}|{pmo}|{unr}")
except Exception:
    print("invalid|None|None|None|None")
' 2>/dev/null || echo "invalid|None|None|None|None")"
        local sr="" mot="" fwm="" pmo="" unr=""
        IFS='|' read -r sr mot fwm pmo unr <<< "$sdn_parsed"
        meter_summary="meter_objects_total=${mot}, flows_with_meters=${fwm}, pending_meter_ops=${pmo}, unreferenced_meters=${unr}"
        if [[ "$sr" != "true" ]]; then
            api_ok=0
            api_reasons+=("sdn_ready=${sr}")
        fi
        if [[ "$pmo" != "0" && "$pmo" != "None" ]]; then
            au_degraded "FastAPI meters: pending_meter_ops=${pmo} (${meter_summary})"
        fi
        if [[ "$unr" != "0" && "$unr" != "None" ]]; then
            au_degraded "FastAPI meters: unreferenced_meters=${unr} (${meter_summary})"
        fi
    fi
    if (( api_ok == 1 )); then
        au_pass "FastAPI backend: /ready=200, /health=READY, /sdn/status sdn_ready=true (${meter_summary})"
    else
        au_fail "FastAPI backend: ${api_reasons[*]}"
    fi

    # 6. ML readiness (MANDATORY): /model_info + traffic_agent.py + telemetry_agent.py
    local ml_ok=1 ml_reasons=()
    curl_get_with_status "http://127.0.0.1:5000/model_info" "none" 4 || true
    if [[ "$HTTP_CODE" != "200" ]]; then
        ml_ok=0
        ml_reasons+=("/model_info=${HTTP_CODE}")
    else
        local mi_res=""
        mi_res="$(printf '%s' "$HTTP_BODY" | "$PY_HELPER" -c '
import json, sys
try:
    d = json.load(sys.stdin)
    md = d.get("metadata") or {}
    ifo = bool((md.get("isolation_forest") or {}).get("loaded"))
    xgb = bool((md.get("xgboost") or {}).get("loaded"))
    print(f"{str(ifo).lower()}|{str(xgb).lower()}")
except Exception:
    print("false|false")
' 2>/dev/null || echo "false|false")"
        local if_loaded="" xgb_loaded=""
        IFS='|' read -r if_loaded xgb_loaded <<< "$mi_res"
        if [[ "$if_loaded" != "true" ]]; then
            ml_ok=0
            ml_reasons+=("isolation_forest.loaded=${if_loaded}")
        fi
        if [[ "$xgb_loaded" != "true" ]]; then
            ml_ok=0
            ml_reasons+=("xgboost.loaded=${xgb_loaded}")
        fi
    fi
    if ! proc_running '[b]rain/traffic_agent\.py'; then
        ml_ok=0
        ml_reasons+=("traffic_agent_not_running")
    fi
    if ! proc_running '[b]rain/telemetry_agent\.py'; then
        ml_ok=0
        ml_reasons+=("telemetry_agent_not_running")
    fi
    if (( ml_ok == 1 )); then
        au_pass "ML pipeline: isolation_forest.loaded=true, xgboost.loaded=true, traffic_agent.py & telemetry_agent.py running"
    else
        au_fail "ML pipeline: ${ml_reasons[*]}"
    fi

    # 7. Dashboard: 127.0.0.1:5173 -> 200, /health proxy -> 200, /api/dpi/stats unauth -> 401
    local dash_ok=1 dash_reasons=()
    if command -v ss >/dev/null 2>&1; then
        local d_listen=""
        d_listen="$(ss -tln 2>/dev/null | grep -E ':5173[[:space:]]' || true)"
        if [[ -z "$d_listen" ]]; then
            dash_ok=0
            dash_reasons+=("port_5173_not_listening")
        elif ! printf '%s\n' "$d_listen" | grep -q '127\.0\.0\.1:5173'; then
            dash_ok=0
            dash_reasons+=("not_bound_to_127.0.0.1:5173")
        fi
    fi
    curl_get_with_status "http://127.0.0.1:5173/" "none" 4 || true
    if [[ "$HTTP_CODE" != "200" ]]; then
        dash_ok=0
        dash_reasons+=("/=${HTTP_CODE}")
    fi
    curl_get_with_status "http://127.0.0.1:5173/health" "none" 4 || true
    if [[ "$HTTP_CODE" != "200" ]]; then
        dash_ok=0
        dash_reasons+=("/health=${HTTP_CODE}")
    fi
    curl_get_with_status "http://127.0.0.1:5173/api/dpi/stats" "none" 4 || true
    if [[ "$HTTP_CODE" != "401" ]]; then
        dash_ok=0
        dash_reasons+=("/api/dpi/stats_unauth=${HTTP_CODE}(expected_401)")
    fi
    if (( dash_ok == 1 )); then
        au_pass "Dashboard: 127.0.0.1:5173=200, /health proxy=200, /api/dpi/stats unauth=401"
    else
        au_fail "Dashboard: ${dash_reasons[*]}"
    fi

    # 8. /api/reconcile/status (X-API-Key strictly in-memory via curl -K - stdin; ZERO printing)
    local rec_ok=1 rec_reasons=() rec_meters=""
    if ! curl_get_with_status "http://127.0.0.1:5000/api/reconcile/status" "api_key" 6; then
        rec_ok=0
        rec_reasons+=("SENTINEL_SYSTEM_API_KEY_missing")
    elif [[ "$HTTP_CODE" != "200" ]]; then
        rec_ok=0
        rec_reasons+=("http=${HTTP_CODE}")
    else
        local rec_parsed=""
        rec_parsed="$(printf '%s' "$HTTP_BODY" | "$PY_HELPER" -c '
import json, sys
try:
    d = json.load(sys.stdin)
    in_sync = bool(d.get("in_sync"))
    discs = d.get("discrepancies") or []
    onos = d.get("onos") or {}
    ovs = d.get("ovs") or {}
    mot = onos.get("meter_objects_total")
    fwm = onos.get("flows_with_meters")
    pmo = onos.get("pending_meter_ops")
    unr = onos.get("unreferenced_meters")
    ovs_m = ovs.get("meter_count")
    disc_txt = ",".join(str(x) for x in discs[:5])
    print(f"{str(in_sync).lower()}|{len(discs)}|{mot}|{fwm}|{pmo}|{unr}|{ovs_m}|{disc_txt}")
except Exception:
    print("false|-1|None|None|None|None|None|invalid_json")
' 2>/dev/null || echo "false|-1|None|None|None|None|None|parse_error")"
        local r_sync="" r_dcnt="" r_mot="" r_fwm="" r_pmo="" r_unr="" r_ovs_m="" r_dtxt=""
        IFS='|' read -r r_sync r_dcnt r_mot r_fwm r_pmo r_unr r_ovs_m r_dtxt <<< "$rec_parsed"
        rec_meters="meter_objects_total=${r_mot}, flows_with_meters=${r_fwm}, pending_meter_ops=${r_pmo}, unreferenced_meters=${r_unr}, ovs_meter_count=${r_ovs_m}"
        if [[ "$r_sync" != "true" || "$r_dcnt" != "0" ]]; then
            rec_ok=0
            rec_reasons+=("in_sync=${r_sync}, discrepancies=${r_dcnt}${r_dtxt:+ (${r_dtxt})}")
        fi
        if [[ "$r_pmo" != "0" && "$r_pmo" != "None" ]]; then
            au_degraded "Reconcile meters: pending_meter_ops=${r_pmo}"
        fi
        if [[ "$r_unr" != "0" && "$r_unr" != "None" ]]; then
            au_degraded "Reconcile meters: unreferenced_meters=${r_unr}"
        fi
    fi
    if (( rec_ok == 1 )); then
        au_pass "Reconcile status: in_sync=true, discrepancies=0 (${rec_meters})"
    else
        au_fail "Reconcile status: ${rec_reasons[*]}${rec_meters:+ (${rec_meters})}"
    fi

    return $(( AUDIT_FAILURES > 0 ? 1 : 0 ))
}

run_readiness_audit() {
    local attempts="$1"
    local interval="$2"
    log_info "=== Readiness Audit (max_attempts=${attempts}, interval=${interval}s) ==="
    local try=1 rc=1
    while (( try <= attempts )); do
        log_info "--- Audit attempt ${try}/${attempts} ---"
        set +e
        run_readiness_audit_once
        rc=$?
        set -e
        if (( rc == 0 )); then
            break
        fi
        if (( try < attempts )); then
            sleep "$interval"
        fi
        try=$((try + 1))
    done

    log_info "Readiness audit summary: failures=${AUDIT_FAILURES} degraded=${AUDIT_DEGRADED}"
    if (( rc != 0 )); then
        log_fail "Readiness audit FAILED (${AUDIT_FAILURES} mandatory component failure(s))."
        return 1
    fi
    if (( AUDIT_DEGRADED > 0 )); then
        log_degraded "Readiness audit passed mandatory checks with ${AUDIT_DEGRADED} degraded notice(s)."
    else
        log_pass "Readiness audit PASSED — all mandatory components healthy."
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Main execution flow
# ---------------------------------------------------------------------------
main() {
    log_info "SDN Sentinel start_project.sh starting (pid=$$, utc=${UTC_TS})"

    # Mode: --preflight-only (read-only, works non-root)
    if (( PREFLIGHT_ONLY == 1 )); then
        validate_privileges
        run_preflight
        exit $?
    fi

    # Mode: --status-only (read-only comprehensive audit, works non-root)
    if (( STATUS_ONLY == 1 )); then
        validate_privileges
        load_env_file_safe || true
        local status_attempts=1
        if [[ -n "$AUDIT_WAIT_ATTEMPTS_EXPLICIT" ]]; then
            status_attempts="$AUDIT_WAIT_ATTEMPTS"
        fi
        run_readiness_audit "$status_attempts" "$AUDIT_WAIT_INTERVAL"
        exit $?
    fi

    # Canonical startup mode
    validate_privileges

    if ! run_preflight; then
        exit 1
    fi

    if ! ensure_dpi_service; then
        log_fail "Aborting before orchestrator: sentinel-dpi.service / DB health gate failed."
        exit 1
    fi

    if ! ensure_dnsmasq_service; then
        log_fail "Aborting before orchestrator: dnsmasq.service gate failed."
        exit 1
    fi

    # Requirement 6: Export canonical runtime environment variables
    export SENTINEL_ENV_FILE
    export SENTINEL_DPI_DB_PATH="${SENTINEL_DPI_DB_PATH:-/var/lib/sentinel-dpi/packet_forensics.db}"
    export WEB_CONCURRENCY=1
    export API_PORT=5000
    export API_HOST=127.0.0.1
    export SENTINEL_APP_USER="${SENTINEL_APP_USER:-mahanth-s}"
    export SENTINEL_IN_SYSTEMD=0
    # Default: attach physical ingress (enx00e04c3a1890) to s1 on startup.
    # Pass SENTINEL_ATTACH_PHYSICAL_INGRESS=0 explicitly to run in isolated INTERNAL_ONLY mode.
    export SENTINEL_ATTACH_PHYSICAL_INGRESS="${SENTINEL_ATTACH_PHYSICAL_INGRESS:-1}"
    export PYTHONPATH=.

    log_info "=== Phase 4: Exporting Canonical Runtime Config & Running Orchestrator ==="
    log_info "Exported: SENTINEL_ENV_FILE=$SENTINEL_ENV_FILE SENTINEL_DPI_DB_PATH=$SENTINEL_DPI_DB_PATH WEB_CONCURRENCY=$WEB_CONCURRENCY API_PORT=$API_PORT API_HOST=$API_HOST SENTINEL_APP_USER=$SENTINEL_APP_USER SENTINEL_IN_SYSTEMD=$SENTINEL_IN_SYSTEMD SENTINEL_ATTACH_PHYSICAL_INGRESS=$SENTINEL_ATTACH_PHYSICAL_INGRESS"

    # Requirement 7: Invoke brain.bootstrap.orchestrator "$@" honestly (never mask failures!)
    local orch_cmd=("$REPO_ROOT/venv/bin/python3" -u -m brain.bootstrap.orchestrator "${ORCHESTRATOR_ARGS[@]+"${ORCHESTRATOR_ARGS[@]}"}")
    local orch_rc=0
    set +e
    "${orch_cmd[@]}" 2>&1 | redact_stream | tee -a "$LOG_FILE"
    orch_rc="${PIPESTATUS[0]}"
    set -e

    # Requirement 8: Fix non-symlink ownership right after orchestrator finishes
    fix_ownership

    if (( orch_rc != 0 )); then
        log_fail "======================================================================"
        log_fail "PARTIAL-STARTUP FAILURE SUMMARY"
        log_fail "  Orchestrator exit code : ${orch_rc}"
        log_fail "  Log file               : ${LOG_FILE}"
        log_fail "  Safety guarantee       : start_project.sh did NOT delete DBs, ONOS, backups, or OVS meters."
        log_fail "======================================================================"
        exit "$orch_rc"
    fi
    log_pass "brain.bootstrap.orchestrator exited cleanly (rc=0)."

    # Requirement 9: Post-orchestrator comprehensive readiness audit
    if ! run_readiness_audit "$AUDIT_WAIT_ATTEMPTS" "$AUDIT_WAIT_INTERVAL"; then
        exit 1
    fi

    exit 0
}

main
