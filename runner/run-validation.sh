#!/usr/bin/env bash
# run-validation.sh (#7) — execute the Cloud.gov Oracle 19c STIG overlay profile
# against a target Oracle DB via CINC Auditor + oracledb_session (oraquery backend).
#
# Required env (injected at runtime, never baked into the image):
#   DB_USER, DB_PASSWORD, DB_HOST, DB_SERVICE
# Optional:
#   DB_PORT — defaulted by the shared helper to match the TLS posture: 1521
#     (plaintext) for a local dev target, 2484 (TCPS) for a remote target unless
#     ORAQUERY_TLS=disable was explicitly requested. An explicit DB_PORT wins.
#
# When VCAP_SERVICES is present, the single aws-rds binding (whose credentials
# db_name (or name) is "ORCL") is used to fill any unset DB_* values; explicit
# DB_* env vars still take precedence. If no such binding exists, the script
# fails closed rather than guessing another database. If MORE THAN ONE aws-rds
# binding exists, the script fails closed too — the runner supports exactly one
# (see db-connect.sh; a future multi-binding use case adds selection then).
#
# TLS (see oraquery; #16 / #20): oraquery drives TLS from ORAQUERY_TLS, NOT from
# the port, and defaults to verified TLS (verify-ca), failing closed without a
# PEM CA bundle (ORAQUERY_CA_BUNDLE). The runner image bakes the AWS GovCloud RDS
# root CA and defaults ORAQUERY_CA_BUNDLE to it (#23), so verified TLS to a live
# brokered RDS works out of the box on TCPS 2484. To keep the LOCAL dev DB (gvenzl
# 23ai on plain 1521) working, this script defaults ORAQUERY_TLS=disable ONLY when
# it is unset AND the target is loopback/local; any other target keeps oraquery's
# fail-closed verify-ca default. A TLS mode aimed at plaintext port 1521 is refused.
#
# Fidelity: local runs target Oracle 23ai Free (gvenzl) — NOT 19c/SE2/RDS. This
# proves the check LOGIC runs; RDS/version-specific behavior is deferred to the
# live proof (aws-broker#558). Do not treat this output as compliance evidence.
#
# Options: --json also writes a timestamped JSON report to OUT_DIR (default /out),
#   including summary.profile and summary.test counts from the CLI summary,
#   labeled <service>-<instance-label> by default so different ORCL databases don't
#   collide (instance-label = CF instance_name / DB_INSTANCE_NAME, else the RDS
#   host's first DNS label; override the whole thing with RUN_LABEL), plus a
#   <report>.meta.json sidecar recording the connection coordinates (instance_name/
#   host/port/service/user/tls; password omitted);
# --controls "ID [ID...]" (or the CONTROLS env) runs only the named control(s).
# --input-file PATH (or INPUT_FILE=PATH) appends a site input file after the
#   generated defaults and rds-inputs.yml, so site allowlists can override/extend them.
# --skip-customer-controls (or SKIP_CUSTOMER_CONTROLS=1) skips customer-
#   responsibility controls; default runs all. See ../docs/RESPONSIBILITY.md.

set -euo pipefail

# Shared connection discovery (env/VCAP → DB_* + TLS mode). Sourced so this
# script and db-query.sh cannot drift on how they reach the database.
LOG_PREFIX=run-validation
export LOG_PREFIX  # consumed by the sourced lib/db-connect.sh (SC2034)
# shellcheck source=lib/db-connect.sh disable=SC1091
. "$(dirname "$0")/lib/db-connect.sh"

# --- CLI args --------------------------------------------------------------
JSON_OUTPUT="${JSON_OUTPUT:-}"
CONTROLS="${CONTROLS:-}"
INPUT_FILE="${INPUT_FILE:-}"
# Responsibility posture (see ../docs/RESPONSIBILITY.md). Default = run all;
# --skip-customer-controls / SKIP_CUSTOMER_CONTROLS sets the profile input below.
SKIP_CUSTOMER_CONTROLS="${SKIP_CUSTOMER_CONTROLS:-}"
while [ "$#" -gt 0 ]; do
    case "$1" in
        --json)
            JSON_OUTPUT=1
            ;;
        --skip-customer-controls)
            SKIP_CUSTOMER_CONTROLS=1
            ;;
        --all)
            SKIP_CUSTOMER_CONTROLS=0  # explicit alias for the default
            ;;
        --controls | --control)
            shift
            [ "$#" -gt 0 ] || { echo "run-validation: --controls requires a value" >&2; exit 2; }
            CONTROLS="${CONTROLS:+$CONTROLS }$1"
            ;;
        --controls=*)
            CONTROLS="${CONTROLS:+$CONTROLS }${1#--controls=}"
            ;;
        --input-file)
            shift
            [ "$#" -gt 0 ] || { echo "run-validation: --input-file requires a value" >&2; exit 2; }
            INPUT_FILE="$1"
            ;;
        --input-file=*)
            INPUT_FILE="${1#--input-file=}"
            ;;
        *)
            echo "run-validation: unknown argument '${1}'" >&2
            exit 2
            ;;
    esac
    shift
done

# Normalize to a strict true/false the profile input expects (default false).
case "${SKIP_CUSTOMER_CONTROLS}" in
    1 | true | TRUE | yes | YES) SKIP_CUSTOMER_CONTROLS=true ;;
    *) SKIP_CUSTOMER_CONTROLS=false ;;
esac

export PATH="/opt/cinc-auditor/embedded/bin:/usr/local/bin:${PATH}"
ORAQUERY_BIN=/usr/local/bin/oraquery

# Resolve DB_* (from env and, on Cloud.gov, VCAP_SERVICES) and the TLS mode.
# Fails closed on a missing coordinate or an absent ORCL binding.
resolve_db_connection

echo "run-validation: CINC Auditor $(cinc-auditor version 2>/dev/null || inspec version 2>/dev/null || echo '?')"
echo "run-validation: target ${DB_HOST}:${DB_PORT}/${DB_SERVICE} as ${DB_USER} (TLS mode: ${ORAQUERY_TLS:-verify-ca})"
echo "run-validation: instance ${DB_INSTANCE_NAME:-<none>} (CF service-instance from VCAP)"
if [ "$SKIP_CUSTOMER_CONTROLS" = true ]; then
    echo "run-validation: posture: PLATFORM-only (skipping customer-responsibility controls)" >&2
else
    echo "run-validation: posture: --all (running customer-responsibility controls too)" >&2
fi

# Inputs the overlay/baseline profile expects. oracledb_session shells out to the
# pure-Go wrapper via sqlplus_bin. skip_customer_responsibility_controls drives the
# responsibility gate in controls/overlay.rb.
#
# allowed_audit_users (SV-270510, AU-9): the overlay inspec.yml defaults this to
# the Oracle built-in audit roles + the RDSADMIN platform account. RDS runs
# unified auditing in mixed mode, so SV-270510 assesses the AUDSYS (unified) store;
# the broker-provisioned application user holds RDS-default grants there (its name
# is per-instance, not known until connect time), so append the connecting DB_USER
# — it is an authorized audit-store grantee on a brokered RDS. This does NOT weaken
# the check: any OTHER grantee outside the list is still a finding. Site-authorized
# accounts (DBAs/auditors) can be added via an input file passed after this one.
#
# Oracle stores grantees as UPPERCASE identifiers in DBA_TAB_PRIVS, and the check's
# `should be_in` match is case-sensitive; uppercase DB_USER so a lower/mixed-case
# connect user (e.g. from VCAP_SERVICES) still matches its uppercased grantee.
#
# allowed_dbadmin_users (SV-270519/527/529/556, CM-5(6)/AC-6): accounts authorized
# to hold directly-assigned administrative privileges AFTER the baseline queries
# exclude the Oracle-supplied predefined accounts/roles (the STIG's '<list of
# nonapplicable accounts>'). On a brokered RDS instance the remaining authorized
# admins are the AWS/Oracle platform accounts (RDSADMIN, SYSRAC) plus the
# broker-provisioned application user (per-instance name, uppercased DB_USER).
# Seed those three so a stock brokered instance passes; any OTHER grantee outside
# the list is still a finding.
#
# allowed_users_dba_role (SV-270533): accounts authorized to hold an application-
# administration (DBA) role by default. Same brokered-RDS seed — the broker app
# user + platform accounts; site-authorized DBAs appended via an input file.
# Both allowlists can be extended via an input file passed after this one.
#
# allowed_dbaobject_owners (SV-270518, CM-5(6)): the baseline asserts EVERY
# DBA_OBJECTS owner is allowlisted, so this MUST include the broker DB_USER —
# otherwise the control fails once that user owns its first object. Same
# dynamic-seed pattern as the three allowlists above (platform members +
# uppercased DB_USER); seeded here rather than in rds-inputs.yml because a
# committed file cannot interpolate DB_USER. Any other owner is still a finding.
#
# Constant AWS RDS allowlists/policies live in rds-inputs.yml and are merged with
# this dynamic input file. Site-specific overrides can be appended with --input-file.
DB_USER_UC="$(printf '%s' "${DB_USER}" | tr '[:lower:]' '[:upper:]')"

# Pre-provisioned object owners on a stock brokered RDS instance (SV-270518);
# single source of truth. Emitted into /tmp/inputs.yml below with the DB_USER.
RDS_OBJECT_OWNERS=(
    SYS SYSTEM DBSNMP APPQOSSYS DBSFWUSER REMOTE_SCHEDULER_AGENT PUBLIC
    CTXSYS AUDSYS GSMADMIN_INTERNAL RDSADMIN OUTLN ORACLE_OCM XDB
)

cat >/tmp/inputs.yml <<EOF
user: '${DB_USER}'
password: '${DB_PASSWORD}'
host: '${DB_HOST}'
service: '${DB_SERVICE}'
port: ${DB_PORT}
sqlplus_bin: '${ORAQUERY_BIN}'
skip_customer_responsibility_controls: ${SKIP_CUSTOMER_CONTROLS}
allowed_audit_users:
  - EXECUTE_CATALOG_ROLE
  - AUDIT_ADMIN
  - AUDIT_VIEWER
  - RDSADMIN
  - '${DB_USER_UC}'
allowed_dbadmin_users:
  - RDSADMIN
  - SYSRAC
  - '${DB_USER_UC}'
allowed_users_dba_role:
  - RDSADMIN
  - SYSRAC
  - '${DB_USER_UC}'
allowed_dbaobject_owners:
EOF
for _owner in "${RDS_OBJECT_OWNERS[@]}"; do
    printf "  - %s\n" "$_owner" >>/tmp/inputs.yml
done
printf "  - '%s'\n" "$DB_USER_UC" >>/tmp/inputs.yml

# CINC Auditor is invoked as `cinc-auditor` (falls back to `inspec` if aliased).
AUDITOR=cinc-auditor
command -v "$AUDITOR" >/dev/null 2>&1 || AUDITOR=inspec

# Profile source: the image's build-time-vendored copy at /profile by default;
# `make retest` overrides it with a read-only mount of the working tree so control
# edits are picked up without an image rebuild.
PROFILE_SOURCE="${PROFILE_SOURCE:-/profile}"

RDS_INPUT_FILE="${RDS_INPUT_FILE:-${PROFILE_SOURCE}/rds-inputs.yml}"
[ -r "$RDS_INPUT_FILE" ] || { echo "run-validation: cannot read RDS_INPUT_FILE ${RDS_INPUT_FILE}" >&2; exit 1; }

# --- Input-file precedence (CINC Auditor 7) --------------------------------
# Pass the files as ONE --input-file flag, not repeated flags. On auditor:7,
# repeated flags REPLACE the input set wholesale (a key a later file omits reverts
# to the profile default, silently wiping user/password + allowlists); a single
# flag MERGES per key (later file wins a shared key, unique keys survive).
# Order: dynamic /tmp/inputs.yml, then rds-inputs.yml, then any site --input-file
# (so a shared key resolves site > rds > dynamic).
input_files=(/tmp/inputs.yml "$RDS_INPUT_FILE")
if [ -n "$INPUT_FILE" ]; then
    [ -r "$INPUT_FILE" ] || { echo "run-validation: cannot read INPUT_FILE ${INPUT_FILE}" >&2; exit 1; }
    input_files+=("$INPUT_FILE")
fi

exec_args=(exec "$PROFILE_SOURCE" --input-file "${input_files[@]}")

# Always print the CLI report; with --json, also write a timestamped, labeled
# JSON report so local runs can be saved/compared. Preserve CINC's exit status
# unless capturing or adding the requested JSON summary fails.
reporter_args=(--reporter cli)

if [ -n "$JSON_OUTPUT" ]; then
    command -v jq >/dev/null 2>&1 || {
        echo "run-validation: jq is required for the JSON summary" >&2
        exit 1
    }
    OUT_DIR="${OUT_DIR:-/out}"
    # On brokered RDS the service is ALWAYS "ORCL", so labeling reports by
    # DB_SERVICE alone collides across different databases. Default the label to
    # <service>-<instance-label>, where the instance label is the CF service-
    # INSTANCE name (e.g. ORCL-test-oracle-tls). It comes from VCAP instance_name
    # (or DB_INSTANCE_NAME); with neither set (local/ad-hoc) it falls back to the
    # RDS endpoint's first DNS label. See db_instance_label in db-connect.sh.
    # An explicit RUN_LABEL still wins.
    RUN_LABEL="${RUN_LABEL:-${DB_SERVICE}-$(db_instance_label)}"
    RUN_LABEL="$(printf '%s' "$RUN_LABEL" | tr -c 'A-Za-z0-9._-' '_')"
    timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
    JSON_PATH="${OUT_DIR}/validation-${RUN_LABEL}-${timestamp}.json"

    mkdir -p "$OUT_DIR" || {
        echo "run-validation: cannot create OUT_DIR ${OUT_DIR}" >&2
        exit 1
    }

    reporter_args+=(json:"$JSON_PATH")
    echo "run-validation: JSON report path: ${JSON_PATH}" >&2
    # Stable machine marker parsed by `make report-cloudgov` to fetch the exact
    # report over cf ssh. This is a CONTRACT — do not reword or drop it without
    # updating the sed in the Makefile's report-cloudgov recipe.
    printf 'JSON_REPORT_PATH=%s\n' "$JSON_PATH" >&2

    # Sidecar metadata: the CINC/InSpec JSON does NOT record which database it ran
    # against (its platform block is the SCANNER host — Ubuntu — not the Oracle
    # target). Write a companion <report>.meta.json capturing the connection
    # coordinates so a saved report is self-describing and two ORCL reports are
    # unambiguously distinguishable. The PASSWORD is deliberately OMITTED (never
    # written to disk). This is a sidecar, not a mutation of CINC's own output.
    # Every string field is JSON-escaped (_dbc_json_escape) so a value containing a
    # double-quote or backslash — e.g. an operator-set DB_INSTANCE_NAME, or an
    # unusual db_user — cannot produce invalid JSON. skip_customer_responsibility_
    # controls is a bare boolean (true/false), so it is emitted unquoted, not escaped.
    META_PATH="${JSON_PATH%.json}.meta.json"
    cat >"$META_PATH" <<EOF
{
  "report": "$(_dbc_json_escape "$(basename "$JSON_PATH")")",
  "timestamp_utc": "$(_dbc_json_escape "${timestamp}")",
  "instance_name": "$(_dbc_json_escape "${DB_INSTANCE_NAME:-}")",
  "db_host": "$(_dbc_json_escape "${DB_HOST}")",
  "db_port": "$(_dbc_json_escape "${DB_PORT}")",
  "db_service": "$(_dbc_json_escape "${DB_SERVICE}")",
  "db_user": "$(_dbc_json_escape "${DB_USER}")",
  "instance_label": "$(_dbc_json_escape "$(db_instance_label)")",
  "host_label": "$(_dbc_json_escape "$(db_host_label "$DB_HOST")")",
  "tls_mode": "$(_dbc_json_escape "${ORAQUERY_TLS:-verify-ca}")",
  "skip_customer_responsibility_controls": ${SKIP_CUSTOMER_CONTROLS}
}
EOF
    echo "run-validation: metadata sidecar: ${META_PATH}" >&2
fi

exec_args+=("${reporter_args[@]}")

if [ -n "$CONTROLS" ]; then
    # shellcheck disable=SC2206  # deliberate word-split: one CINC arg per control
    controls_list=($CONTROLS)
    exec_args+=(--controls "${controls_list[@]}")
    echo "run-validation: control filter → ${CONTROLS}" >&2
fi

# A read-only mounted profile still needs a writable dependency cache; keep that
# write off the mount. The baked /profile is already vendored and needs no cache.
if [ "$PROFILE_SOURCE" != "/profile" ]; then
    VENDOR_CACHE="${VENDOR_CACHE:-${HOME:-/home/scanner}/.inspec/cache}"
    mkdir -p "$VENDOR_CACHE"
    exec_args+=(--vendor-cache "$VENDOR_CACHE")
fi

echo "run-validation: profile ${PROFILE_SOURCE}"

if [ -z "$JSON_OUTPUT" ]; then
    exec "$AUDITOR" "${exec_args[@]}"
fi

# Use the CLI's own totals rather than reinterpreting control results (including
# inherited controls and mixed pass/skip results). tee keeps stdout visible.
# Private temporary files can contain report data; remove them on every exit.
cli_output="$(mktemp "${OUT_DIR}/.validation-cli.XXXXXX")"
summary_output=""
trap 'rm -f -- "$cli_output" ${summary_output:+"$summary_output"}' EXIT
set +e
"$AUDITOR" "${exec_args[@]}" | tee "$cli_output"
report_status=("${PIPESTATUS[@]}")
set -e
if [ "${report_status[1]}" -ne 0 ]; then
    echo "run-validation: could not capture the CLI summary" >&2
    exit 1
fi
# 100/101 are normal CINC findings/skips, and still need a JSON summary.
case "${report_status[0]}" in
    0 | 100 | 101) ;;
    *) exit "${report_status[0]}" ;;
esac

summary_output="$(mktemp "${OUT_DIR}/.validation-summary.XXXXXX")"
if ! jq -e --rawfile cli "$cli_output" '
    def totals($text; $pattern):
        [$text | scan($pattern) | map(tonumber)] as $matches
        | if ($matches | length) != 1 then
            error("expected exactly one CLI summary of each kind")
          else
            $matches[0] | {success: .[0], failure: .[1], skipped: .[2]}
          end;
    # CINC may colorize stdout, even when a JSON reporter is also enabled.
    ($cli | gsub("\u001b\\[[0-9;]*m"; "")) as $plain
    | if type != "object" then error("expected a JSON report object") else . end
    | .summary = {
        profile: totals($plain; "(?m)^Profile Summary: ([0-9]+) successful controls?, ([0-9]+) control failures?, ([0-9]+) controls? skipped\\r?$"),
        test: totals($plain; "(?m)^Test Summary: ([0-9]+) successful, ([0-9]+) failures?, ([0-9]+) skipped\\r?$")
      }
' "$JSON_PATH" >"$summary_output"; then
    echo "run-validation: could not add the CLI summary to the JSON report" >&2
    exit 1
fi
mv -- "$summary_output" "$JSON_PATH"
exit "${report_status[0]}"
