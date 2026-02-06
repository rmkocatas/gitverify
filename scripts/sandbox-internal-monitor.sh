#!/usr/bin/env bash
# sandbox-internal-monitor.sh - Runs INSIDE the Docker container
# Starts three concurrent monitors: filesystem, network, processes
# All output goes to /tmp/ (container tmpfs, not host)
set -euo pipefail

MONITOR_DIR="/tmp/gitverify-monitor"
mkdir -p "$MONITOR_DIR"

# ── Filesystem Monitor ────────────────────────────────────────────
start_fs_monitor() {
  local watch_dirs=("/root" "/etc" "/tmp" "/sandbox")
  local existing=()
  for d in "${watch_dirs[@]}"; do
    [ -d "$d" ] && existing+=("$d")
  done

  if command -v inotifywait >/dev/null 2>&1; then
    # Real-time filesystem event monitoring
    inotifywait -m -r \
      --timefmt '%Y-%m-%dT%H:%M:%S' \
      --format '%T %e %w%f' \
      "${existing[@]}" \
      > "$MONITOR_DIR/fs-events.log" 2>/dev/null &
    echo $! > "$MONITOR_DIR/fs-monitor.pid"
  else
    # Fallback: snapshot before/after
    find "${existing[@]}" -type f 2>/dev/null | sort > "$MONITOR_DIR/fs-before.txt"
    # Write a marker so the collector knows to use snapshot mode
    echo "snapshot" > "$MONITOR_DIR/fs-mode.txt"
  fi
}

# ── Network Monitor ───────────────────────────────────────────────
start_network_monitor() {
  if command -v tcpdump >/dev/null 2>&1; then
    # Capture all traffic; write pcap and human-readable text
    tcpdump -i any -nn -l \
      -w "$MONITOR_DIR/network.pcap" \
      > "$MONITOR_DIR/network.log" 2>/dev/null &
    echo $! > "$MONITOR_DIR/net-monitor.pid"
  else
    echo "unavailable" > "$MONITOR_DIR/net-mode.txt"
  fi
}

# ── Process Monitor ───────────────────────────────────────────────
start_process_monitor() {
  (
    while true; do
      printf '=== %s ===\n' "$(date -u +%Y-%m-%dT%H:%M:%S)" >> "$MONITOR_DIR/processes.log"
      ps -eo pid,ppid,user,args --no-headers 2>/dev/null >> "$MONITOR_DIR/processes.log" || true
      sleep 0.5
    done
  ) &
  echo $! > "$MONITOR_DIR/proc-monitor.pid"
}

# ── Finalize (called by orchestrator via docker exec) ─────────────
finalize() {
  # Kill monitors gracefully
  for pidfile in "$MONITOR_DIR"/*.pid; do
    [ -f "$pidfile" ] && kill "$(cat "$pidfile")" 2>/dev/null || true
  done
  sleep 0.5

  # If using fs-snapshot mode, take the "after" snapshot
  if [ -f "$MONITOR_DIR/fs-mode.txt" ]; then
    local watch_dirs=("/root" "/etc" "/tmp" "/sandbox")
    local existing=()
    for d in "${watch_dirs[@]}"; do
      [ -d "$d" ] && existing+=("$d")
    done
    find "${existing[@]}" -type f 2>/dev/null | sort > "$MONITOR_DIR/fs-after.txt"
    # Diff to find new/changed files
    comm -13 "$MONITOR_DIR/fs-before.txt" "$MONITOR_DIR/fs-after.txt" \
      > "$MONITOR_DIR/fs-diff.txt" 2>/dev/null || true
  fi

  # Parse pcap to text if available
  if [ -f "$MONITOR_DIR/network.pcap" ] && command -v tcpdump >/dev/null 2>&1; then
    tcpdump -nn -r "$MONITOR_DIR/network.pcap" 2>/dev/null \
      > "$MONITOR_DIR/network-parsed.txt" || true
  fi

  echo "done" > "$MONITOR_DIR/status.txt"
}

# ── Main ──────────────────────────────────────────────────────────
case "${1:-start}" in
  start)
    start_fs_monitor
    start_network_monitor
    start_process_monitor
    echo "running" > "$MONITOR_DIR/status.txt"
    ;;
  stop)
    finalize
    ;;
  *)
    echo "Usage: $0 {start|stop}" >&2
    exit 1
    ;;
esac
