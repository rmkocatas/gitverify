#!/usr/bin/env bash
# gitverify-sandbox.sh - Automated Docker sandbox for GitVerify
# Usage: ./scripts/gitverify-sandbox.sh <archive-path>
# Output: JSON to stdout, progress to stderr
set -euo pipefail

# ── Configuration ─────────────────────────────────────────────────
GITVERIFY_TIMEOUT="${GITVERIFY_TIMEOUT:-120}"
GITVERIFY_MEMORY="${GITVERIFY_MEMORY:-512m}"
GITVERIFY_CPU="${GITVERIFY_CPU:-0.5}"
GITVERIFY_IMAGE="gitverify-node:20-slim"
BASE_IMAGE="node:20-slim"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONTAINER_NAME=""
HOST_TMP=""
START_TIME=""
TIMED_OUT="false"

# ── Helpers ───────────────────────────────────────────────────────
log() { printf '[gitverify] %s\n' "$*" >&2; }

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\t'/\\t}"
  s="${s//$'\r'/\\r}"
  # Strip remaining control chars (0x00-0x1F except those already handled)
  s="$(printf '%s' "$s" | tr -d '\000-\010\013\014\016-\037')"
  printf '%s' "$s"
}

emit_error_json() {
  local msg
  msg="$(json_escape "$1")"
  printf '{"schema_version":"1.0.0","timestamp":"%s","error":"%s","risk_score":null,"verdict":null}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$msg"
  exit 1
}

elapsed_seconds() {
  local now
  now="$(date +%s)"
  echo $(( now - START_TIME ))
}

# ── Cleanup (runs on ANY exit) ────────────────────────────────────
cleanup() {
  log "Cleaning up..."
  if [ -n "$CONTAINER_NAME" ]; then
    docker kill "$CONTAINER_NAME" >/dev/null 2>&1 || true
    docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
  fi
  if [ -n "$HOST_TMP" ] && [ -d "$HOST_TMP" ]; then
    rm -rf "$HOST_TMP"
  fi
  # Kill background timeout watcher if still running
  if [ -n "${TIMEOUT_PID:-}" ]; then
    kill "$TIMEOUT_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

# ── Timeout watcher ───────────────────────────────────────────────
start_timeout_watcher() {
  (
    sleep "$GITVERIFY_TIMEOUT"
    log "TIMEOUT: ${GITVERIFY_TIMEOUT}s exceeded - killing container"
    docker kill "$CONTAINER_NAME" >/dev/null 2>&1 || true
  ) &
  TIMEOUT_PID=$!
}

# ── Prerequisites ─────────────────────────────────────────────────
check_prereqs() {
  if ! command -v docker >/dev/null 2>&1; then
    emit_error_json "Docker is not installed. Install from https://docker.com/products/docker-desktop"
  fi
  if ! docker info >/dev/null 2>&1; then
    emit_error_json "Docker is not running. Start Docker Desktop and try again."
  fi
}

# ── Image preparation ─────────────────────────────────────────────
prepare_image() {
  if docker image inspect "$GITVERIFY_IMAGE" >/dev/null 2>&1; then
    log "Using cached image $GITVERIFY_IMAGE"
    return 0
  fi

  log "Pulling base image $BASE_IMAGE..."
  if ! docker pull "$BASE_IMAGE" >/dev/null 2>&1; then
    emit_error_json "Failed to pull $BASE_IMAGE. Check your network connection."
  fi

  log "Installing monitoring tools into image (one-time setup)..."
  local setup_container="gitverify-setup-$$"
  docker run -d --name "$setup_container" "$BASE_IMAGE" tail -f /dev/null >/dev/null
  docker exec "$setup_container" bash -c '
    apt-get update -qq 2>/dev/null &&
    apt-get install -y -qq tcpdump procps inotify-tools 2>/dev/null
  ' >/dev/null 2>&1 || log "Warning: Some monitoring tools failed to install (reduced monitoring)"
  docker commit "$setup_container" "$GITVERIFY_IMAGE" >/dev/null
  docker rm -f "$setup_container" >/dev/null 2>&1
  log "Image $GITVERIFY_IMAGE ready"
}

# ── Container creation (hardened) ─────────────────────────────────
create_container() {
  CONTAINER_NAME="gitverify-sandbox-$(date +%s)-$$"
  log "Creating hardened container: $CONTAINER_NAME"

  docker run -d \
    --name "$CONTAINER_NAME" \
    --network=bridge \
    --memory="$GITVERIFY_MEMORY" \
    --cpus="$GITVERIFY_CPU" \
    --pids-limit=256 \
    --cap-drop=ALL \
    --cap-add=NET_RAW \
    --security-opt=no-new-privileges \
    --read-only \
    --tmpfs /tmp:rw,nosuid,size=256m \
    --tmpfs /sandbox:rw,nosuid,size=512m \
    --tmpfs /root:rw,nosuid,size=64m \
    --tmpfs /var:rw,nosuid,size=256m \
    "$GITVERIFY_IMAGE" tail -f /dev/null >/dev/null

  if [ $? -ne 0 ]; then
    emit_error_json "Failed to create Docker container. Check Docker is running properly."
  fi
  log "Container created"
}

# ── Monitoring setup ──────────────────────────────────────────────
setup_monitoring() {
  log "Setting up in-container monitoring..."
  docker cp "$SCRIPT_DIR/sandbox-internal-monitor.sh" "$CONTAINER_NAME:/tmp/monitor.sh"
  docker exec "$CONTAINER_NAME" chmod +x /tmp/monitor.sh
  docker exec "$CONTAINER_NAME" /tmp/monitor.sh start
  log "Monitors active (filesystem, network, processes)"
}

# ── Package install ───────────────────────────────────────────────
copy_and_install() {
  local archive_path="$1"
  local archive_name
  archive_name="$(basename "$archive_path")"

  log "Copying archive into container..."
  docker cp "$archive_path" "$CONTAINER_NAME:/sandbox/$archive_name"

  log "Extracting archive..."
  docker exec "$CONTAINER_NAME" bash -c "
    cd /sandbox
    mkdir -p package-contents
    tar -xzf '$archive_name' -C package-contents --strip-components=1 2>/dev/null ||
    tar -xzf '$archive_name' -C package-contents 2>/dev/null || true
  "

  # Check if there's a package.json to install
  local has_pkg
  has_pkg="$(docker exec "$CONTAINER_NAME" bash -c '
    [ -f /sandbox/package-contents/package.json ] && echo "yes" || echo "no"
  ')"

  local install_log=""
  local exit_code=0

  if [ "$has_pkg" = "yes" ]; then
    log "Running npm install inside container (this is sandboxed)..."
    install_log="$(docker exec "$CONTAINER_NAME" bash -c '
      cd /sandbox/package-contents
      npm install 2>&1
    ' 2>&1)" || exit_code=$?
    log "npm install finished (exit code: $exit_code)"
  else
    install_log="No package.json found - skipping npm install"
    log "$install_log"
  fi

  # Store results for later collection
  printf '%s' "$install_log" > "$HOST_TMP/install.log"
  echo "$exit_code" > "$HOST_TMP/exit_code.txt"
}

# ── Result collection ─────────────────────────────────────────────
collect_results() {
  log "Stopping monitors and collecting results..."

  # Stop monitors inside container
  docker exec "$CONTAINER_NAME" /tmp/monitor.sh stop 2>/dev/null || true
  sleep 1

  # Copy monitoring data from container to host
  mkdir -p "$HOST_TMP/monitor"
  docker cp "$CONTAINER_NAME:/tmp/gitverify-monitor/." "$HOST_TMP/monitor/" 2>/dev/null || true

  log "Results collected"
}

# ── Main ──────────────────────────────────────────────────────────
main() {
  local archive_path="${1:-}"

  if [ -z "$archive_path" ]; then
    emit_error_json "Usage: gitverify-sandbox.sh <archive-path>"
  fi

  if [ ! -f "$archive_path" ]; then
    emit_error_json "Archive not found: $archive_path"
  fi

  START_TIME="$(date +%s)"

  # Create host-side temp dir
  HOST_TMP="$(mktemp -d 2>/dev/null || mktemp -d -t gitverify)"

  check_prereqs
  prepare_image
  create_container
  start_timeout_watcher
  setup_monitoring

  # Run install (catch timeout)
  local install_ok="true"
  if ! copy_and_install "$archive_path"; then
    install_ok="false"
  fi

  # Check if container was killed (timeout)
  if ! docker inspect "$CONTAINER_NAME" >/dev/null 2>&1; then
    TIMED_OUT="true"
    log "Container was killed (likely timeout)"
  fi

  # Collect whatever data we have
  if [ "$TIMED_OUT" = "false" ]; then
    collect_results
  fi

  # Kill timeout watcher - we're done
  if [ -n "${TIMEOUT_PID:-}" ]; then
    kill "$TIMEOUT_PID" 2>/dev/null || true
    unset TIMEOUT_PID
  fi

  local duration
  duration="$(elapsed_seconds)"
  local exit_code="0"
  [ -f "$HOST_TMP/exit_code.txt" ] && exit_code="$(cat "$HOST_TMP/exit_code.txt")"
  local install_log=""
  [ -f "$HOST_TMP/install.log" ] && install_log="$(cat "$HOST_TMP/install.log")"

  # Run analysis on collected results
  log "Analyzing results..."
  if [ -x "$SCRIPT_DIR/sandbox-analyze-results.sh" ]; then
    "$SCRIPT_DIR/sandbox-analyze-results.sh" \
      "$HOST_TMP/monitor" \
      "$archive_path" \
      "$CONTAINER_NAME" \
      "$duration" \
      "$TIMED_OUT" \
      "$exit_code" \
      "$install_log"
  else
    # Fallback: emit minimal JSON if analyzer not found
    local escaped_log
    escaped_log="$(json_escape "$install_log")"
    printf '{
  "schema_version": "1.0.0",
  "timestamp": "%s",
  "duration_seconds": %s,
  "timed_out": %s,
  "container_name": "%s",
  "archive_path": "%s",
  "exit_code": %s,
  "error": null,
  "install_log": "%s",
  "network_connections": [],
  "processes": [],
  "file_access": [],
  "risk_findings": [],
  "risk_score": 0,
  "risk_score_uncapped": 0,
  "verdict": "SAFE",
  "monitoring": {"network_capture": false, "process_polling": false, "filesystem_audit": false}
}\n' \
      "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
      "$duration" \
      "$TIMED_OUT" \
      "$(json_escape "$CONTAINER_NAME")" \
      "$(json_escape "$archive_path")" \
      "$exit_code" \
      "$escaped_log"
  fi

  log "Done (${duration}s)"
}

main "$@"
