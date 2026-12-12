#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
SERVER=${PRISM_SERVER:-https://127.0.0.1:8443}
BUILD_DIR=${PRISM_BUILD_DIR:-$ROOT_DIR/build}
LOGIN_JSON=${PRISM_LOGIN_JSON:-$SCRIPT_DIR/login.json}
INSECURE=0
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: upload_all_modules.sh [options]

Upload every module DLL under <build-dir>/modules to the Prism teamserver.

Options:
  --server URL       Teamserver URL (default: $PRISM_SERVER or https://127.0.0.1:8443)
  --build-dir DIR    Build directory (default: $PRISM_BUILD_DIR or ./build)
  --login-json FILE  JSON credentials file (default: teamserver/scripts/login.json)
  --insecure         Skip TLS certificate verification for self-signed certificates
  --dry-run          List modules without authenticating or uploading
  -h, --help         Show this help

Environment:
  PRISM_SERVER, PRISM_BUILD_DIR, PRISM_LOGIN_JSON can set the defaults.

Requires: curl and jq.
EOF
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

while (($#)); do
    case "$1" in
        --server)
            (($# >= 2)) || die "--server requires a URL"
            SERVER=$2
            shift 2
            ;;
        --build-dir)
            (($# >= 2)) || die "--build-dir requires a directory"
            BUILD_DIR=$2
            shift 2
            ;;
        --login-json)
            (($# >= 2)) || die "--login-json requires a file"
            LOGIN_JSON=$2
            shift 2
            ;;
        --insecure)
            INSECURE=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown option: $1"
            ;;
    esac
done

command -v curl >/dev/null 2>&1 || die "curl is required"
command -v jq >/dev/null 2>&1 || die "jq is required"

BUILD_DIR=$(CDPATH= cd -- "$BUILD_DIR" 2>/dev/null && pwd) || die "build directory not found: $BUILD_DIR"
MODULES_DIR="$BUILD_DIR/modules"
[ -d "$MODULES_DIR" ] || die "module directory not found: $MODULES_DIR"

declare -a TLS_ARGS=()
if ((INSECURE)); then
    TLS_ARGS+=(--insecure)
fi

declare -a MODULES=()
while IFS= read -r -d '' dll; do
    MODULES+=("$dll")
done < <(find "$MODULES_DIR" -type f -name '*.dll' -print0 | sort -z)

((${#MODULES[@]} > 0)) || die "no module DLLs found under $MODULES_DIR"

printf 'server:  %s\n' "$SERVER"
printf 'modules: %s\n' "$MODULES_DIR"
printf 'found:   %d module(s)\n' "${#MODULES[@]}"

if ((DRY_RUN)); then
    for dll in "${MODULES[@]}"; do
        relative=${dll#"$MODULES_DIR"/}
        printf '  %s\n' "$relative"
    done
    exit 0
fi

[ -f "$LOGIN_JSON" ] || die "login file not found: $LOGIN_JSON"

login_response=$(curl "${TLS_ARGS[@]}" --fail --silent --show-error \
    -X POST "$SERVER/api/auth/login" \
    -H 'Content-Type: application/json' \
    --data-binary "@$LOGIN_JSON") || die "authentication request failed"

token=$(printf '%s' "$login_response" | jq -r '
    if type == "array" then .[0].token // empty else .token // empty end
')
[ -n "$token" ] || die "authentication response did not contain a token"

uploaded=0
failed=0
skipped=0

for dll in "${MODULES[@]}"; do
    relative=${dll#"$MODULES_DIR"/}
    category=${relative%%/*}
    remainder=${relative#*/}
    name=${remainder%%/*}
    expected="$name/$name.dll"

    # The server's module store requires category/name/name.dll. Reject files
    # with an ambiguous path instead of uploading them under the wrong name.
    if [[ "$remainder" != "$expected" || ! "$category" =~ ^[A-Za-z0-9_-]+$ || ! "$name" =~ ^[A-Za-z0-9_-]+$ ]]; then
        printf '  [skip] %s (expected category/name/name.dll)\n' "$relative" >&2
        skipped=$((skipped + 1))
        continue
    fi

    http_code=$(curl "${TLS_ARGS[@]}" --silent --show-error \
        -o /dev/null -w '%{http_code}' \
        -X POST "$SERVER/api/modules/upload?name=$name&category=$category" \
        -H "Authorization: Bearer $token" \
        -H 'Content-Type: application/octet-stream' \
        --data-binary "@$dll") || http_code=000

    if [ "$http_code" = 201 ]; then
        printf '  [ok]   %s/%s\n' "$category" "$name"
        uploaded=$((uploaded + 1))
    else
        printf '  [fail] %s/%s (HTTP %s)\n' "$category" "$name" "$http_code" >&2
        failed=$((failed + 1))
    fi
done

printf '\nUploaded: %d  Failed: %d  Skipped: %d\n' "$uploaded" "$failed" "$skipped"
((failed == 0))
