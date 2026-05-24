#!/bin/bash
# ============================================================
#  IP MANAGEMENT SCRIPT
#  Manual block / unblock / list / import blocked IPs
#
#  Usage:
#    /scripts/manage-ips.sh block   192.168.10.50 "manual block"
#    /scripts/manage-ips.sh unblock 192.168.10.50
#    /scripts/manage-ips.sh list
#    /scripts/manage-ips.sh whitelist-add 192.168.10.20
#    /scripts/manage-ips.sh whitelist-list
#    /scripts/manage-ips.sh flush-all
#    /scripts/manage-ips.sh stats
# ============================================================

BLOCKED_FILE="/var/log/snort/blocked_ips.log"
WHITELIST_FILE="/acl/whitelist.txt"
LOG_FILE="/var/log/snort/monitor.log"

log()     { echo "[$(date '+%Y-%m-%d %H:%M:%S')] MANAGE: $*" | tee -a "$LOG_FILE"; }
success() { echo "✅ $*"; }
error()   { echo "❌ $*"; }
info()    { echo "ℹ️  $*"; }

# ─────────────────────────────────────────────────────────────
#  Validate IP format
# ─────────────────────────────────────────────────────────────
validate_ip() {
    local IP="$1"
    if [[ $IP =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?$ ]]; then
        return 0
    fi
    error "Invalid IP format: $IP"
    return 1
}

# ─────────────────────────────────────────────────────────────
#  Block IP
# ─────────────────────────────────────────────────────────────
cmd_block() {
    local IP="$1"
    local REASON="${2:-manual-block}"

    validate_ip "$IP" || return 1

    # Check whitelist
    if [ -f "$WHITELIST_FILE" ] && grep -qF "$IP" "$WHITELIST_FILE"; then
        error "$IP is in whitelist — cannot block"
        return 1
    fi

    # Check if already blocked
    if iptables -C BLACKLIST -s "$IP" -j DROP 2>/dev/null; then
        info "$IP is already blocked"
        return 0
    fi

    iptables -I BLACKLIST 1 -s "$IP" -j DROP && {
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] | BLOCKED | $IP | MANUAL | $REASON" >> "$BLOCKED_FILE"
        log "BLOCKED: $IP | $REASON"
        success "IP $IP blocked successfully"
    } || {
        error "Failed to block $IP"
        return 1
    }
}

# ─────────────────────────────────────────────────────────────
#  Unblock IP
# ─────────────────────────────────────────────────────────────
cmd_unblock() {
    local IP="$1"
    validate_ip "$IP" || return 1

    iptables -D BLACKLIST -s "$IP" -j DROP 2>/dev/null && {
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] | UNBLOCKED | $IP | MANUAL | manual-unblock" \
            >> "$BLOCKED_FILE"
        log "UNBLOCKED: $IP"
        success "IP $IP unblocked successfully"
    } || {
        error "IP $IP was not in BLACKLIST"
        return 1
    }
}

# ─────────────────────────────────────────────────────────────
#  List blocked IPs
# ─────────────────────────────────────────────────────────────
cmd_list() {
    echo ""
    echo "╔══════════════════════════════════════════════════════╗"
    echo "║           CURRENTLY BLOCKED IPs (iptables)           ║"
    echo "╠══════════════════════════════════════════════════════╣"

    local COUNT=0
    while IFS= read -r LINE; do
        if echo "$LINE" | grep -q "DROP"; then
            local IP
            IP=$(echo "$LINE" | awk '{print $4}')
            printf "║  %-50s  ║\n" "$IP"
            COUNT=$((COUNT+1))
        fi
    done < <(iptables -L BLACKLIST -n 2>/dev/null)

    if [ $COUNT -eq 0 ]; then
        echo "║  (no IPs currently blocked)                          ║"
    fi

    echo "╠══════════════════════════════════════════════════════╣"
    printf "║  Total: %-43d  ║\n" "$COUNT"
    echo "╚══════════════════════════════════════════════════════╝"

    echo ""
    echo "═══ Recent Block/Unblock History ═══"
    tail -20 "$BLOCKED_FILE" 2>/dev/null || echo "(no history)"
}

# ─────────────────────────────────────────────────────────────
#  Whitelist management
# ─────────────────────────────────────────────────────────────
cmd_whitelist_add() {
    local IP="$1"
    validate_ip "$IP" || return 1

    touch "$WHITELIST_FILE"
    if grep -qF "$IP" "$WHITELIST_FILE"; then
        info "$IP already in whitelist"
        return 0
    fi

    echo "$IP" >> "$WHITELIST_FILE"
    # Auto-unblock if currently blocked
    iptables -D BLACKLIST -s "$IP" -j DROP 2>/dev/null || true
    success "IP $IP added to whitelist"
    log "WHITELIST ADD: $IP"
}

cmd_whitelist_remove() {
    local IP="$1"
    validate_ip "$IP" || return 1

    if [ -f "$WHITELIST_FILE" ]; then
        sed -i "/$IP/d" "$WHITELIST_FILE"
        success "IP $IP removed from whitelist"
        log "WHITELIST REMOVE: $IP"
    fi
}

cmd_whitelist_list() {
    echo ""
    echo "╔══════════════════════════════╗"
    echo "║       WHITELISTED IPs        ║"
    echo "╠══════════════════════════════╣"
    if [ -f "$WHITELIST_FILE" ] && [ -s "$WHITELIST_FILE" ]; then
        while IFS= read -r IP; do
            [ -z "$IP" ] && continue
            printf "║  %-28s  ║\n" "$IP"
        done < "$WHITELIST_FILE"
    else
        echo "║  (whitelist is empty)        ║"
    fi
    echo "╚══════════════════════════════╝"
}

# ─────────────────────────────────────────────────────────────
#  Flush all blocked IPs
# ─────────────────────────────────────────────────────────────
cmd_flush_all() {
    read -rp "⚠️  This will unblock ALL IPs. Are you sure? [y/N] " CONFIRM
    if [[ "$CONFIRM" =~ ^[Yy]$ ]]; then
        iptables -F BLACKLIST 2>/dev/null
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] | FLUSH | ALL | MANUAL | all IPs unblocked" \
            >> "$BLOCKED_FILE"
        log "FLUSH: All IPs removed from BLACKLIST"
        success "All blocked IPs cleared"
    else
        info "Flush cancelled"
    fi
}

# ─────────────────────────────────────────────────────────────
#  Statistics
# ─────────────────────────────────────────────────────────────
cmd_stats() {
    echo ""
    echo "══════════════ SECURITY STATISTICS ══════════════"
    local TOTAL_BLOCKED TOTAL_UNBLOCKED
    TOTAL_BLOCKED=$(grep -c "BLOCKED" "$BLOCKED_FILE" 2>/dev/null || echo 0)
    TOTAL_UNBLOCKED=$(grep -c "UNBLOCKED" "$BLOCKED_FILE" 2>/dev/null || echo 0)
    local CURRENT
    CURRENT=$(iptables -L BLACKLIST -n 2>/dev/null | grep -c DROP || echo 0)

    printf "  Currently blocked:    %d\n" "$CURRENT"
    printf "  Total ever blocked:   %d\n" "$TOTAL_BLOCKED"
    printf "  Total unblocked:      %d\n" "$TOTAL_UNBLOCKED"
    printf "  Whitelist entries:    %d\n" "$(wc -l < "$WHITELIST_FILE" 2>/dev/null || echo 0)"

    echo ""
    echo "  Top attackers (all time):"
    grep "BLOCKED" "$BLOCKED_FILE" 2>/dev/null | \
        awk -F'|' '{print $3}' | \
        sort | uniq -c | sort -rn | head -10 | \
        while read COUNT IP; do
            printf "    %-20s  %d times\n" "$(echo $IP | xargs)" "$COUNT"
        done

    echo ""
    echo "  Attack categories:"
    grep "BLOCKED" "$BLOCKED_FILE" 2>/dev/null | \
        awk -F'|' '{print $4}' | \
        sort | uniq -c | sort -rn | \
        while read COUNT CAT; do
            printf "    %-20s  %d events\n" "$(echo $CAT | xargs)" "$COUNT"
        done
    echo "══════════════════════════════════════════════════"
}

# ─────────────────────────────────────────────────────────────
#  Help
# ─────────────────────────────────────────────────────────────
cmd_help() {
    cat << 'EOF'
╔════════════════════════════════════════════════════════════════╗
║              IP MANAGEMENT TOOL - USAGE GUIDE                  ║
╠════════════════════════════════════════════════════════════════╣
║                                                                ║
║  BLOCK / UNBLOCK                                               ║
║    manage-ips.sh block   <IP> [reason]   Block an IP           ║
║    manage-ips.sh unblock <IP>            Unblock an IP         ║
║    manage-ips.sh list                    List all blocked IPs  ║
║    manage-ips.sh flush-all               Remove all blocks     ║
║                                                                ║
║  WHITELIST                                                     ║
║    manage-ips.sh whitelist-add    <IP>   Add to whitelist      ║
║    manage-ips.sh whitelist-remove <IP>   Remove from whitelist ║
║    manage-ips.sh whitelist-list          Show whitelist        ║
║                                                                ║
║  INFO                                                          ║
║    manage-ips.sh stats                   Show statistics       ║
║    manage-ips.sh help                    Show this help        ║
║                                                                ║
║  EXAMPLES                                                      ║
║    manage-ips.sh block 192.168.10.50 "port scan"               ║
║    manage-ips.sh whitelist-add 192.168.10.20                   ║
╚════════════════════════════════════════════════════════════════╝
EOF
}

# ─────────────────────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────────────────────
case "${1:-help}" in
    block)            cmd_block "$2" "$3" ;;
    unblock)          cmd_unblock "$2" ;;
    list)             cmd_list ;;
    flush-all)        cmd_flush_all ;;
    whitelist-add)    cmd_whitelist_add "$2" ;;
    whitelist-remove) cmd_whitelist_remove "$2" ;;
    whitelist-list)   cmd_whitelist_list ;;
    stats)            cmd_stats ;;
    help|--help|-h)   cmd_help ;;
    *)
        error "Unknown command: $1"
        cmd_help
        exit 1
        ;;
esac
