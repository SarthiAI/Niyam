#!/usr/bin/env bash
# Per-process leak observer for the P15 soak. Trends the handle types that would
# reveal a leak, straight from /proc, appending one CSV row per interval until killed.
#
# Columns: epoch,iso,rss_kb,vsz_kb,fds,threads,tcp_estab,cpu_pct
#   rss_kb    resident set size (VmRSS)      -- the memory-leak signal
#   fds       open file descriptors          -- fd/socket leak signal
#   threads   OS threads in the process       -- task/thread leak signal
#   tcp_estab ESTABLISHED sockets on the port -- connection leak signal
#
# Usage: soak_observe.sh <pid> <label> <port> [interval_seconds] [out_csv]
set -euo pipefail
PID="${1:?pid required}"
LABEL="${2:?label required}"
PORT="${3:-0}"
INTERVAL="${4:-60}"
OUT="${5:-/var/lib/niyam/soak-${LABEL}.csv}"

if [ ! -d "/proc/${PID}" ]; then echo "no such pid ${PID}" >&2; exit 1; fi
echo "epoch,iso,rss_kb,vsz_kb,fds,threads,tcp_estab,cpu_pct" > "$OUT"

# For a rough per-interval CPU%, sample utime+stime jiffies across the interval.
CLK=$(getconf CLK_TCK 2>/dev/null || echo 100)
prev_jiffies=0; prev_epoch=0
while [ -d "/proc/${PID}" ]; do
  epoch=$(date +%s)
  iso=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  rss=$(awk '/^VmRSS:/{print $2}' "/proc/${PID}/status" 2>/dev/null || echo 0)
  vsz=$(awk '/^VmSize:/{print $2}' "/proc/${PID}/status" 2>/dev/null || echo 0)
  fds=$(ls "/proc/${PID}/fd" 2>/dev/null | wc -l | tr -d ' ')
  threads=$(awk '/^Threads:/{print $2}' "/proc/${PID}/status" 2>/dev/null || echo 0)
  if [ "$PORT" != "0" ]; then
    tcp=$(ss -tan 2>/dev/null | awk -v p=":${PORT}" '$1=="ESTAB" && ($4 ~ p) {n++} END{print n+0}')
  else
    tcp=0
  fi
  # CPU% over the interval.
  read -r utime stime < <(awk '{print $14, $15}' "/proc/${PID}/stat" 2>/dev/null || echo "0 0")
  jiffies=$(( ${utime:-0} + ${stime:-0} ))
  if [ "$prev_epoch" -ne 0 ]; then
    dt=$(( epoch - prev_epoch )); [ "$dt" -eq 0 ] && dt=1
    dj=$(( jiffies - prev_jiffies ))
    cpu=$(awk -v dj="$dj" -v dt="$dt" -v clk="$CLK" 'BEGIN{printf "%.1f", (dj/clk)/dt*100}')
  else
    cpu="0.0"
  fi
  prev_jiffies=$jiffies; prev_epoch=$epoch
  echo "${epoch},${iso},${rss},${vsz},${fds},${threads},${tcp},${cpu}" >> "$OUT"
  sleep "$INTERVAL"
done
echo "process ${PID} (${LABEL}) exited; observer stopping" >&2
