#!/usr/bin/env bash
# sandbox-analyze-results.sh - Analyzes Docker sandbox results, outputs JSON
# Usage: sandbox-analyze-results.sh <monitor-dir> <archive-path> <container-name> <duration> <timed-out> <exit-code> <install-log>
# Output: JSON to stdout
set -euo pipefail

# ── Args ──────────────────────────────────────────────────────────
MONITOR_DIR="${1:-}"
ARCHIVE_PATH="${2:-}"
CONTAINER_NAME="${3:-}"
DURATION="${4:-0}"
TIMED_OUT="${5:-false}"
EXIT_CODE="${6:-0}"
INSTALL_LOG="${7:-}"

# ── Allowlisted domains (connections here are expected) ───────────
ALLOWED_DOMAINS=(
  "registry.npmjs.org"
  "registry.yarnpkg.com"
  "github.com"
  "api.github.com"
  "raw.githubusercontent.com"
  "objects.githubusercontent.com"
  "codeload.github.com"
  "npmjs.com"
  "unpkg.com"
  "cdnjs.cloudflare.com"
  "cdn.jsdelivr.net"
  "esm.sh"
)

# Known-good processes that npm/node legitimately spawns
EXPECTED_PROCESSES=(
  "node" "npm" "npx" "sh" "bash" "tar" "gzip" "gunzip"
  "tcpdump" "inotifywait" "ps" "sleep" "monitor.sh" "tail"
  "git" "which" "env" "dirname" "basename" "mkdir" "rm" "cp" "mv" "ls" "cat"
  "sed" "awk" "grep" "sort" "uniq" "wc" "head" "id" "uname"
)

# Sensitive paths that should never be read by packages
SENSITIVE_PATHS=(
  "/root/.npmrc"
  "/root/.yarnrc"
  "/root/.ssh"
  "/root/.aws"
  "/root/.gitconfig"
  "/root/.gnupg"
  "/root/.config"
  "/etc/passwd"
  "/etc/shadow"
)

# ── Scoring (matches SKILL.md canonical table) ────────────────────
RISK_SCORE=0
RISK_SCORE_UNCAPPED=0

add_risk() {
  local points="$1"
  RISK_SCORE_UNCAPPED=$(( RISK_SCORE_UNCAPPED + points ))
  RISK_SCORE=$(( RISK_SCORE_UNCAPPED > 10 ? 10 : RISK_SCORE_UNCAPPED ))
}

# ── Safe JSON helpers (NO eval, NO backtick expansion) ────────────
json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\t'/\\t}"
  s="${s//$'\r'/\\r}"
  s="$(printf '%s' "$s" | tr -d '\000-\010\013\014\016-\037')"
  printf '%s' "$s"
}

# ── Arrays for JSON output ────────────────────────────────────────
NETWORK_JSON=""
PROCESS_JSON=""
FILE_ACCESS_JSON=""
FINDINGS_JSON=""
NET_CAPTURE="false"
PROC_POLL="false"
FS_AUDIT="false"

append_network() {
  local ip="$1" host="$2" port="$3" count="$4" expected="$5"
  local entry
  entry="$(printf '{"destination_ip":"%s","destination_host":"%s","port":%s,"packet_count":%s,"expected":%s}' \
    "$(json_escape "$ip")" "$(json_escape "$host")" "$port" "$count" "$expected")"
  if [ -n "$NETWORK_JSON" ]; then
    NETWORK_JSON="${NETWORK_JSON},${entry}"
  else
    NETWORK_JSON="$entry"
  fi
}

append_process() {
  local pid="$1" user="$2" cmd="$3" args="$4" expected="$5"
  local entry
  entry="$(printf '{"pid":%s,"user":"%s","command":"%s","args":"%s","expected":%s}' \
    "$pid" "$(json_escape "$user")" "$(json_escape "$cmd")" "$(json_escape "$args")" "$expected")"
  if [ -n "$PROCESS_JSON" ]; then
    PROCESS_JSON="${PROCESS_JSON},${entry}"
  else
    PROCESS_JSON="$entry"
  fi
}

append_file_access() {
  local action="$1" path="$2" severity="$3" expected="$4"
  local entry
  entry="$(printf '{"action":"%s","path":"%s","severity":"%s","expected":%s}' \
    "$(json_escape "$action")" "$(json_escape "$path")" "$(json_escape "$severity")" "$expected")"
  if [ -n "$FILE_ACCESS_JSON" ]; then
    FILE_ACCESS_JSON="${FILE_ACCESS_JSON},${entry}"
  else
    FILE_ACCESS_JSON="$entry"
  fi
}

append_finding() {
  local id="$1" severity="$2" points="$3" title="$4" detail="$5"
  local entry
  entry="$(printf '{"id":"%s","severity":"%s","points":%s,"title":"%s","detail":"%s"}' \
    "$(json_escape "$id")" "$(json_escape "$severity")" "$points" \
    "$(json_escape "$title")" "$(json_escape "$detail")")"
  if [ -n "$FINDINGS_JSON" ]; then
    FINDINGS_JSON="${FINDINGS_JSON},${entry}"
  else
    FINDINGS_JSON="$entry"
  fi
}

# ── Analysis: Network ─────────────────────────────────────────────
analyze_network() {
  local parsed_file="$MONITOR_DIR/network-parsed.txt"
  if [ ! -f "$parsed_file" ]; then
    # Try raw pcap with tcpdump on host
    local pcap_file="$MONITOR_DIR/network.pcap"
    if [ -f "$pcap_file" ] && command -v tcpdump >/dev/null 2>&1; then
      tcpdump -nn -r "$pcap_file" 2>/dev/null > "$parsed_file" || true
    fi
  fi

  if [ ! -f "$parsed_file" ] || [ ! -s "$parsed_file" ]; then
    return
  fi
  NET_CAPTURE="true"

  # Extract unique destination IPs and port pairs
  # tcpdump output format: "HH:MM:SS.xxx IP src.port > dst.port: ..."
  local -A seen_destinations=()

  while IFS= read -r line; do
    # Match IPv4 destinations: "IP x.x.x.x.port > y.y.y.y.port:"
    if [[ "$line" =~ [[:space:]]([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\.([0-9]+)[[:space:]]*\>[[:space:]]*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\.([0-9]+) ]]; then
      local dst_ip="${BASH_REMATCH[3]}"
      local dst_port="${BASH_REMATCH[4]}"
      local key="${dst_ip}:${dst_port}"

      if [ -z "${seen_destinations[$key]+x}" ]; then
        seen_destinations["$key"]=1
      else
        seen_destinations["$key"]=$(( ${seen_destinations[$key]} + 1 ))
      fi
    fi
  done < "$parsed_file"

  for key in "${!seen_destinations[@]}"; do
    local ip="${key%%:*}"
    local port="${key##*:}"
    local count="${seen_destinations[$key]}"

    # Try reverse DNS (best-effort, don't block on it)
    local host=""
    if command -v host >/dev/null 2>&1; then
      host="$(host "$ip" 2>/dev/null | head -1 | grep -oP 'pointer \K[^.]+(\.[^.]+)+' || true)"
    fi

    # Check if destination is expected
    local is_expected="false"
    for allowed in "${ALLOWED_DOMAINS[@]}"; do
      if [[ "$host" == *"$allowed"* ]]; then
        is_expected="true"
        break
      fi
    done

    # Private/local IPs are expected
    if [[ "$ip" =~ ^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.|127\.) ]]; then
      is_expected="true"
    fi

    append_network "$ip" "$host" "$port" "$count" "$is_expected"

    if [ "$is_expected" = "false" ]; then
      add_risk 4
      append_finding "NET_UNKNOWN_SERVER" "HIGH" "4" \
        "Unknown server contact" \
        "Package connected to $ip:$port ($host) - not in allowlist"
    fi
  done
}

# ── Analysis: Processes ───────────────────────────────────────────
analyze_processes() {
  local proc_file="$MONITOR_DIR/processes.log"
  if [ ! -f "$proc_file" ] || [ ! -s "$proc_file" ]; then
    return
  fi
  PROC_POLL="true"

  # Deduplicate process commands (ignore timestamps and PIDs for dedup)
  local -A seen_commands=()

  while IFS= read -r line; do
    # Skip timestamp lines
    [[ "$line" =~ ^=== ]] && continue
    [ -z "$line" ] && continue

    # Parse: PID PPID USER COMMAND [ARGS...]
    read -r pid ppid user cmd_line <<< "$line" 2>/dev/null || continue
    [ -z "$cmd_line" ] && continue

    # Extract base command name
    local cmd_base
    cmd_base="$(basename "${cmd_line%% *}" 2>/dev/null || echo "$cmd_line")"

    # Dedup by command line
    [ -n "${seen_commands[$cmd_line]+x}" ] && continue
    seen_commands["$cmd_line"]=1

    # Check if expected
    local is_expected="false"
    for expected_cmd in "${EXPECTED_PROCESSES[@]}"; do
      if [ "$cmd_base" = "$expected_cmd" ]; then
        is_expected="true"
        break
      fi
    done

    append_process "${pid:-0}" "${user:-root}" "$cmd_base" "$cmd_line" "$is_expected"

    if [ "$is_expected" = "false" ]; then
      # Score based on what the suspicious process is
      case "$cmd_base" in
        curl|wget)
          add_risk 4
          append_finding "PROC_DOWNLOAD" "HIGH" "4" \
            "Download process spawned" \
            "Package spawned $cmd_base: $cmd_line"
          ;;
        nc|netcat|ncat)
          add_risk 5
          append_finding "PROC_REVERSE_SHELL" "CRITICAL" "5" \
            "Potential reverse shell" \
            "Package spawned $cmd_base: $cmd_line"
          ;;
        python*|perl|ruby|php)
          add_risk 3
          append_finding "PROC_SCRIPT_EXEC" "HIGH" "3" \
            "Script interpreter spawned" \
            "Package spawned $cmd_base: $cmd_line"
          ;;
        *)
          add_risk 2
          append_finding "PROC_UNEXPECTED" "MEDIUM" "2" \
            "Unexpected process" \
            "Package spawned unknown process: $cmd_base ($cmd_line)"
          ;;
      esac
    fi
  done < "$proc_file"
}

# ── Analysis: Filesystem ─────────────────────────────────────────
analyze_filesystem() {
  # Check inotifywait event log
  local events_file="$MONITOR_DIR/fs-events.log"
  local diff_file="$MONITOR_DIR/fs-diff.txt"

  if [ -f "$events_file" ] && [ -s "$events_file" ]; then
    FS_AUDIT="true"
    analyze_fs_events "$events_file"
  elif [ -f "$diff_file" ] && [ -s "$diff_file" ]; then
    FS_AUDIT="true"
    analyze_fs_diff "$diff_file"
  fi
}

analyze_fs_events() {
  local events_file="$1"
  local -A seen_paths=()

  while IFS= read -r line; do
    [ -z "$line" ] && continue
    # Format from inotifywait: "TIMESTAMP EVENT PATH"
    local event_type path
    read -r _ts event_type path <<< "$line" 2>/dev/null || continue
    [ -z "$path" ] && continue

    # Dedup
    [ -n "${seen_paths[$path]+x}" ] && continue
    seen_paths["$path"]=1

    classify_file_access "$event_type" "$path"
  done < "$events_file"
}

analyze_fs_diff() {
  local diff_file="$1"

  while IFS= read -r path; do
    [ -z "$path" ] && continue
    classify_file_access "CREATE" "$path"
  done < "$diff_file"
}

classify_file_access() {
  local action="$1"
  local path="$2"

  # Skip monitoring artifacts
  [[ "$path" == /tmp/gitverify-monitor* ]] && return
  [[ "$path" == *network.pcap* ]] && return
  [[ "$path" == *monitor.sh* ]] && return

  # Check sensitive paths
  for sensitive in "${SENSITIVE_PATHS[@]}"; do
    if [[ "$path" == "$sensitive"* ]]; then
      append_file_access "$action" "$path" "CRITICAL" "false"
      add_risk 5
      append_finding "FS_CREDENTIAL_READ" "CRITICAL" "5" \
        "Credential file access" \
        "Package accessed $path"
      return
    fi
  done

  # Hidden files in tmp
  if [[ "$path" =~ /tmp/\..+ ]] && [[ "$path" != /tmp/gitverify-monitor* ]]; then
    append_file_access "$action" "$path" "HIGH" "false"
    add_risk 3
    append_finding "FS_HIDDEN_WRITE" "HIGH" "3" \
      "Hidden file write" \
      "Package wrote to hidden location: $path"
    return
  fi

  # Files in /sandbox are expected
  if [[ "$path" == /sandbox/* ]]; then
    append_file_access "$action" "$path" "INFO" "true"
    return
  fi

  # Everything else in /tmp is probably fine (npm cache, etc.)
  if [[ "$path" == /tmp/* ]]; then
    append_file_access "$action" "$path" "LOW" "true"
    return
  fi

  # Anything outside /sandbox and /tmp is suspicious
  append_file_access "$action" "$path" "MEDIUM" "false"
}

# ── Install log analysis ─────────────────────────────────────────
analyze_install_log() {
  [ -z "$INSTALL_LOG" ] && return

  # Check for curl/wget in install output
  if printf '%s' "$INSTALL_LOG" | grep -qiE 'curl|wget'; then
    add_risk 4
    append_finding "LOG_DOWNLOAD_CMD" "HIGH" "4" \
      "Download command in install" \
      "Install log references curl/wget"
  fi

  # Check for credential/token references
  if printf '%s' "$INSTALL_LOG" | grep -qiE 'password|token|secret|credential|api.key'; then
    add_risk 2
    append_finding "LOG_CREDENTIAL_REF" "MEDIUM" "2" \
      "Credential reference in install" \
      "Install log references credentials/tokens"
  fi

  # Check for chmod +x
  if printf '%s' "$INSTALL_LOG" | grep -qiE 'chmod \+x|chmod 755'; then
    add_risk 4
    append_finding "LOG_CHMOD_EXEC" "HIGH" "4" \
      "Executable permission change" \
      "Install log shows chmod +x on downloaded file"
  fi
}

# ── Verdict ───────────────────────────────────────────────────────
compute_verdict() {
  if [ "$RISK_SCORE" -le 2 ]; then
    echo "SAFE"
  elif [ "$RISK_SCORE" -le 5 ]; then
    echo "CAUTION"
  else
    echo "RISKY"
  fi
}

# ── Emit JSON ─────────────────────────────────────────────────────
emit_json() {
  local verdict
  verdict="$(compute_verdict)"
  local escaped_log
  escaped_log="$(json_escape "$INSTALL_LOG")"
  local escaped_archive
  escaped_archive="$(json_escape "$ARCHIVE_PATH")"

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
  "network_connections": [%s],
  "processes": [%s],
  "file_access": [%s],
  "risk_findings": [%s],
  "risk_score": %s,
  "risk_score_uncapped": %s,
  "verdict": "%s",
  "monitoring": {"network_capture": %s, "process_polling": %s, "filesystem_audit": %s}
}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    "$DURATION" \
    "$TIMED_OUT" \
    "$(json_escape "$CONTAINER_NAME")" \
    "$escaped_archive" \
    "$EXIT_CODE" \
    "$escaped_log" \
    "$NETWORK_JSON" \
    "$PROCESS_JSON" \
    "$FILE_ACCESS_JSON" \
    "$FINDINGS_JSON" \
    "$RISK_SCORE" \
    "$RISK_SCORE_UNCAPPED" \
    "$verdict" \
    "$NET_CAPTURE" \
    "$PROC_POLL" \
    "$FS_AUDIT"
}

# ── Main ──────────────────────────────────────────────────────────
main() {
  if [ -z "$MONITOR_DIR" ]; then
    printf '{"schema_version":"1.0.0","error":"No monitor directory provided"}\n'
    exit 1
  fi

  analyze_network
  analyze_processes
  analyze_filesystem
  analyze_install_log

  emit_json
}

main
