#!/usr/bin/env bash
# =============================================================================
# anycast-health.sh — keep the anycast service IP on `lo` only while the
# local named daemon can serve the root zone.
#
# Probe
#   dig @127.0.0.1 . SOA +short +tries=1 +time=1
#   * success: a numeric SOA-serial in the answer
#   * failure: empty / SERVFAIL / connection refused
#
# State machine
#   - At start the anycast IP is REMOVED from lo (default-fail-safe).
#   - After ANNOUNCE_AFTER consecutive successful probes, ADD it.
#   - After WITHDRAW_AFTER consecutive failed probes, REMOVE it.
#
# FRR's `redistribute connected` (see frr.conf) picks up the change within
# its BGP keepalive timer and announces / withdraws the prefix accordingly.
# No route-table mangling here — purely interface-level.
#
# Environment (set by anycast-health.service)
#   ANYCAST_ADDR     IP to announce (default 198.51.100.1)
#   PROBE_INTERVAL   seconds between probes (default 5)
#   ANNOUNCE_AFTER   consecutive OK probes before announcing (default 2)
#   WITHDRAW_AFTER   consecutive FAIL probes before withdrawing (default 3)
#
# Logging
#   stdout/stderr → systemd journal → syslog (facility local5).
# =============================================================================

set -u

: "${ANYCAST_ADDR:=198.51.100.1}"
: "${PROBE_INTERVAL:=5}"
: "${ANNOUNCE_AFTER:=2}"
: "${WITHDRAW_AFTER:=3}"

LOG_PREFIX="anycast-health[$ANYCAST_ADDR]"

log() { printf '%s %s\n' "$LOG_PREFIX" "$*"; }

# --- Probe -----------------------------------------------------------------
probe_named() {
    local out
    out=$(dig @127.0.0.1 . SOA +short +tries=1 +time=1 2>/dev/null) || return 1
    # First whitespace-separated field of the SOA RDATA is the primary NS;
    # the third field is the serial. Accept any non-empty answer that looks
    # like an SOA record.
    [[ -n "$out" ]] || return 1
    [[ "$out" =~ [A-Za-z0-9.-]+\ [A-Za-z0-9.-]+\ [0-9]+ ]]
}

# --- IP management ---------------------------------------------------------
ip_present() {
    ip -4 -o addr show dev lo | awk '{print $4}' | grep -qx "${ANYCAST_ADDR}/32"
}

ip_add() {
    if ip_present; then return 0; fi
    log "ANNOUNCING anycast address $ANYCAST_ADDR/32 on lo"
    ip -4 addr add "${ANYCAST_ADDR}/32" dev lo
}

ip_remove() {
    if ! ip_present; then return 0; fi
    log "WITHDRAWING anycast address $ANYCAST_ADDR/32 from lo"
    ip -4 addr del "${ANYCAST_ADDR}/32" dev lo
}

# --- Safe shutdown ---------------------------------------------------------
on_exit() {
    log "exiting — withdrawing $ANYCAST_ADDR for safety"
    ip_remove || true
}
trap on_exit EXIT
trap 'exit 0' INT TERM HUP

# --- Default-fail-safe at start --------------------------------------------
ip_remove || true

ok_streak=0
fail_streak=0
state=withdrawn

log "started (probe every ${PROBE_INTERVAL}s, announce after ${ANNOUNCE_AFTER} OK, withdraw after ${WITHDRAW_AFTER} FAIL)"

while :; do
    if probe_named; then
        ok_streak=$((ok_streak + 1))
        fail_streak=0
        if [[ "$state" == "withdrawn" ]] && (( ok_streak >= ANNOUNCE_AFTER )); then
            ip_add && state=announced
        fi
    else
        fail_streak=$((fail_streak + 1))
        ok_streak=0
        if [[ "$state" == "announced" ]] && (( fail_streak >= WITHDRAW_AFTER )); then
            ip_remove && state=withdrawn
        fi
    fi
    sleep "$PROBE_INTERVAL"
done
