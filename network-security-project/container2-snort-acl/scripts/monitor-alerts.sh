#!/bin/bash
# ============================================================
#  REAL-TIME ALERT MONITOR
#  Watches /var/log/snort/alert and auto-blocks IPs
#  that trigger IPS (drop) rules via iptables BLACKLIST chain
# ============================================================

ALERT_FILE="/var/log/snort/alert"
BLOCKED_FILE="/var/log/snort/blocked_ips.log"
WHITELIST_FILE="/acl/whitelist.txt"
LOG_FILE="/var/log/snort/monitor.log"

# Auto-block thresholds per category
declare -A THRESHOLDS=(
    ["SCAN"]=5
    ["BRUTE"]=3
    ["SQL"]=3
    ["XSS"]=5
    ["LFI"]=3
    ["CMD"]=2
    ["DOS"]=2
    ["SCANNER"]=1
    ["IPS"]=1        # Any IPS rule = immediate block
)

# How long to keep IPs blocked (seconds)
declare -A BLOCK_DURATION=(
    ["SCAN"]=300
    ["BRUTE"]=600
    ["SQL"]=900
    ["XSS"]=600
    ["LFI"]=900
    ["CMD"]=3600
    ["DOS"]=300
    ["SCANNER"]=1800
    ["IPS"]=600
)

declare -A IP_COUNTS=()
declare -A IP_CATEGORY=()
declare -A IP_BLOCK_TIME=()

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] MONITOR: $*" | tee -a "$LOG_FILE"; }

# ─────────────────────────────────────────────────────────────
#  Check if IP is whitelisted
# ─────────────────────────────────────────────────────────────
is_whitelisted() {
    local IP="$1"
    [ -f "$WHITELIST_FILE" ] || return 1
    grep -qF "$IP" "$WHITELIST_FILE" && return 0
    return 1
}

# ─────────────────────────────────────────────────────────────
#  Block an IP via iptables
# ─────────────────────────────────────────────────────────────
block_ip() {
    local IP="$1"
    local CATEGORY="$2"
    local REASON="$3"

    # Skip if whitelisted
    if is_whitelisted "$IP"; then
        log "SKIP: $IP is whitelisted"
        return
    fi

    # Skip if already blocked
    if iptables -C BLACKLIST -s "$IP" -j DROP 2>/dev/null; then
        return
    fi

    # Add to BLACKLIST chain
    iptables -I BLACKLIST 1 -s "$IP" -j DROP 2>/dev/null || {
        log "ERROR: Failed to block $IP (iptables error)"
        return
    }

    local TIMESTAMP
    TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')
    echo "$TIMESTAMP | BLOCKED | $IP | $CATEGORY | $REASON" >> "$BLOCKED_FILE"
    IP_BLOCK_TIME["$IP"]=$(date +%s)

    log "BLOCKED: $IP | Category: $CATEGORY | Reason: $REASON"

    # Schedule unblock after duration
    local DURATION="${BLOCK_DURATION[$CATEGORY]:-300}"
    (
        sleep "$DURATION"
        unblock_ip "$IP" "$CATEGORY"
    ) &
}

# ─────────────────────────────────────────────────────────────
#  Unblock an IP
# ─────────────────────────────────────────────────────────────
unblock_ip() {
    local IP="$1"
    local CATEGORY="$2"

    iptables -D BLACKLIST -s "$IP" -j DROP 2>/dev/null && {
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] | UNBLOCKED | $IP | $CATEGORY | auto-expire" \
            >> "$BLOCKED_FILE"
        log "UNBLOCKED: $IP (auto-expire after ${BLOCK_DURATION[$CATEGORY]:-300}s)"
    }

    unset IP_COUNTS["$IP"]
    unset IP_CATEGORY["$IP"]
    unset IP_BLOCK_TIME["$IP"]
}

# ─────────────────────────────────────────────────────────────
#  Categorize alert message
# ─────────────────────────────────────────────────────────────
get_category() {
    local MSG="$1"
    case "$MSG" in
        *"IPS"*|*"BLOCKED"*)        echo "IPS"    ;;
        *"Brute Force"*|*"BRUTE"*)  echo "BRUTE"  ;;
        *"SQL Injection"*|*"SQLMap"*) echo "SQL"  ;;
        *"XSS"*)                    echo "XSS"    ;;
        *"Path Traversal"*|*"LFI"*) echo "LFI"   ;;
        *"Command Injection"*)      echo "CMD"    ;;
        *"Flood"*|*"DoS"*)          echo "DOS"    ;;
        *"Scanner"*|*"Nikto"*)      echo "SCANNER" ;;
        *"Scan"*|*"NMAP"*)          echo "SCAN"   ;;
        *)                          echo "OTHER"  ;;
    esac
}

# ─────────────────────────────────────────────────────────────
#  Parse a Snort fast-alert line
#  Format: MM/DD-HH:MM:SS.usec [**] [gid:sid:rev] msg [**] {proto} src:port -> dst:port
# ─────────────────────────────────────────────────────────────
parse_alert() {
    local LINE="$1"

    # Extract message
    local MSG
    MSG=$(echo "$LINE" | grep -oP '\[\*\*\] \[[\d:]+\] \K[^\[]+' | tr -d '[]' | xargs)

    # Extract source IP
    local SRC_IP
    SRC_IP=$(echo "$LINE" | grep -oP '\{[A-Z]+\} \K[\d.]+' | head -1)

    [ -z "$SRC_IP" ] && return
    [ -z "$MSG"    ] && return

    # Skip internal IPs that are routers/gateways
    case "$SRC_IP" in
        192.168.20.20|192.168.10.10|127.0.0.1) return ;;
    esac

    # Whitelisted?
    is_whitelisted "$SRC_IP" && return

    # Get category
    local CATEGORY
    CATEGORY=$(get_category "$MSG")

    # IPS rules → immediate block
    if [ "$CATEGORY" = "IPS" ]; then
        block_ip "$SRC_IP" "IPS" "$MSG"
        return
    fi

    # Increment counter for this IP+category
    local KEY="${SRC_IP}_${CATEGORY}"
    IP_COUNTS["$KEY"]=$(( ${IP_COUNTS["$KEY"]:-0} + 1 ))

    local COUNT=${IP_COUNTS["$KEY"]}
    local THRESHOLD=${THRESHOLDS[$CATEGORY]:-10}

    log "ALERT: $SRC_IP | $CATEGORY ($COUNT/$THRESHOLD) | $MSG"

    # Block if threshold exceeded
    if [ "$COUNT" -ge "$THRESHOLD" ]; then
        block_ip "$SRC_IP" "$CATEGORY" "$MSG (threshold $COUNT/$THRESHOLD)"
        IP_COUNTS["$KEY"]=0
    fi
}

# ─────────────────────────────────────────────────────────────
#  Main loop — tail the Snort alert file
# ─────────────────────────────────────────────────────────────
log "Alert monitor starting..."
log "Watching: $ALERT_FILE"
log "Thresholds: SCAN=${THRESHOLDS[SCAN]} BRUTE=${THRESHOLDS[BRUTE]} SQL=${THRESHOLDS[SQL]}"

# Wait for alert file
while [ ! -f "$ALERT_FILE" ]; do
    sleep 2
done

log "Alert file found. Starting tail..."

tail -F "$ALERT_FILE" 2>/dev/null | while IFS= read -r LINE; do
    [ -z "$LINE" ] && continue
    # Only process lines with [**] (Snort alert markers)
    [[ "$LINE" == *"[**]"* ]] || continue
    parse_alert "$LINE"
done
