#!/bin/bash
# ============================================================
#  CONTAINER 2 ENTRYPOINT
#  Starts: IP Routing → ACL/iptables → Snort IDS/IPS → Dashboard
# ============================================================

set -e

SNORT_CONF="/etc/snort/snort.conf"
LOG_DIR="/var/log/snort"
LOG_FILE="$LOG_DIR/startup.log"
IFACE_USER="eth0"
IFACE_INTERNAL="eth1"

log()  { echo "[$(date '+%Y-%m-%d %H:%M:%S')] ENTRYPOINT: $*" | tee -a "$LOG_FILE"; }
info() { log "INFO  $*"; }
warn() { log "WARN  $*"; }
err()  { log "ERROR $*"; }

# ─────────────────────────────────────────────────────────────
#  Wait for interfaces to be ready
# ─────────────────────────────────────────────────────────────
wait_for_interfaces() {
    info "Waiting for network interfaces..."
    local TIMEOUT=30
    local COUNT=0
    while ! ip link show "$IFACE_USER" &>/dev/null || \
          ! ip link show "$IFACE_INTERNAL" &>/dev/null; do
        if [ $COUNT -ge $TIMEOUT ]; then
            warn "Timeout waiting for interfaces. Using available interfaces."
            break
        fi
        sleep 1
        COUNT=$((COUNT+1))
    done
    info "Interfaces ready: $(ip link show | grep '^[0-9]' | awk '{print $2}' | tr '\n' ' ')"
}

# ─────────────────────────────────────────────────────────────
#  STEP 1: Enable IP Forwarding (router mode)
# ─────────────────────────────────────────────────────────────
setup_routing() {
    info "Enabling IP forwarding (gateway mode)..."
    echo 1 > /proc/sys/net/ipv4/ip_forward
    echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter
    echo 0 > /proc/sys/net/ipv4/conf/"$IFACE_USER"/rp_filter     2>/dev/null || true
    echo 0 > /proc/sys/net/ipv4/conf/"$IFACE_INTERNAL"/rp_filter  2>/dev/null || true

    # Add routes
    ip route add 192.168.10.0/24 dev "$IFACE_USER"      2>/dev/null || true
    ip route add 192.168.20.0/24 dev "$IFACE_INTERNAL"  2>/dev/null || true

    info "IP routing configured."
}

# ─────────────────────────────────────────────────────────────
#  STEP 2: Apply iptables ACL rules
# ─────────────────────────────────────────────────────────────
setup_acl() {
    info "Applying iptables ACL rules..."
    if [ -x /acl/iptables-setup.sh ]; then
        bash /acl/iptables-setup.sh
        info "ACL rules applied."
    else
        warn "iptables-setup.sh not found or not executable."
    fi
}

# ─────────────────────────────────────────────────────────────
#  STEP 3: Validate Snort configuration
# ─────────────────────────────────────────────────────────────
validate_snort() {
    info "Validating Snort configuration..."
    if snort -T -c "$SNORT_CONF" -i "$IFACE_USER" 2>&1 | tee -a "$LOG_FILE"; then
        info "Snort config validation PASSED."
        return 0
    else
        warn "Snort config validation FAILED — attempting auto-fix..."
        # Create symlinks to system snort files if missing
        [ -f /usr/share/snort/classification.config ] && \
            ln -sf /usr/share/snort/classification.config /etc/snort/rules/classification.config 2>/dev/null || true
        [ -f /usr/share/snort/reference.config ] && \
            ln -sf /usr/share/snort/reference.config /etc/snort/rules/reference.config 2>/dev/null || true
        return 1
    fi
}

# ─────────────────────────────────────────────────────────────
#  STEP 4: Start Snort IDS/IPS
# ─────────────────────────────────────────────────────────────
start_snort() {
    info "Starting Snort IDS/IPS..."

    # Check if NFQUEUE module is available
    local USE_NFQUEUE=false
    if snort --daq-list 2>/dev/null | grep -q nfq; then
        USE_NFQUEUE=true
        info "NFQUEUE DAQ available → IPS INLINE MODE enabled"
    else
        info "NFQUEUE DAQ not available → falling back to IDS PCAP MODE"
    fi

    mkdir -p "$LOG_DIR"
    touch "$LOG_DIR/alert" "$LOG_DIR/alert.csv" "$LOG_DIR/alert_full"

    if $USE_NFQUEUE; then
        # ── IPS INLINE MODE (NFQUEUE) ──────────────────────────
        # Snort intercepts all FORWARD traffic via NFQUEUE
        # drop rules → block packet
        # alert rules → log only
        snort \
            -Q \
            --daq nfq \
            --daq-var queue=0 \
            -c "$SNORT_CONF" \
            -i "${IFACE_USER}:${IFACE_INTERNAL}" \
            -l "$LOG_DIR" \
            -D \
            --pid-path /tmp/snort-pid \
            -u snort -g snort \
            2>&1 | tee -a "$LOG_DIR/snort.log" &

        SNORT_PID=$!
        info "Snort IPS started (NFQUEUE inline) — PID $SNORT_PID"

    else
        # ── IDS PCAP MODE (monitoring only) ─────────────────────
        # Alert on both interfaces, IPS via iptables
        snort \
            -A fast \
            -c "$SNORT_CONF" \
            -i "$IFACE_USER" \
            -l "$LOG_DIR" \
            -D \
            --pid-path /tmp/snort-pid \
            2>&1 | tee -a "$LOG_DIR/snort.log" &

        SNORT_PID=$!
        info "Snort IDS started (PCAP mode) — PID $SNORT_PID"
        info "IPS blocking via iptables rules (ACL chain active)"
    fi

    # Auto-block IPs that trigger drop rules via alert monitor
    /scripts/monitor-alerts.sh &
    info "Alert monitor started"
}

# ─────────────────────────────────────────────────────────────
#  STEP 5: Start monitoring dashboard
# ─────────────────────────────────────────────────────────────
start_dashboard() {
    info "Starting monitoring dashboard on port 8888..."
    cd /dashboard
    python3 app.py >> "$LOG_DIR/dashboard.log" 2>&1 &
    DASH_PID=$!
    info "Dashboard started — PID $DASH_PID — http://localhost:8888"
}

# ─────────────────────────────────────────────────────────────
#  STEP 6: Start cron for scheduled rule updates
# ─────────────────────────────────────────────────────────────
start_cron() {
    info "Starting cron daemon (daily rule updates at 02:00)..."
    cron
}

# ─────────────────────────────────────────────────────────────
#  Health monitor (watchdog)
# ─────────────────────────────────────────────────────────────
watchdog() {
    info "Watchdog started — monitoring services..."
    while true; do
        sleep 30

        # Check if snort is still running
        if ! pgrep -x snort > /dev/null; then
            warn "Snort process died! Restarting..."
            start_snort
        fi

        # Check if dashboard is still running
        if ! pgrep -f "python3 app.py" > /dev/null; then
            warn "Dashboard process died! Restarting..."
            start_dashboard
        fi

        # Rotate large log files
        if [ -f "$LOG_DIR/alert" ] && [ $(stat -c%s "$LOG_DIR/alert") -gt 52428800 ]; then
            info "Rotating alert log (>50MB)..."
            mv "$LOG_DIR/alert" "$LOG_DIR/archive/alert.$(date +%Y%m%d%H%M%S)"
            touch "$LOG_DIR/alert"
            pkill -HUP snort 2>/dev/null || true
        fi
    done
}

# ─────────────────────────────────────────────────────────────
#  TRAP signals for graceful shutdown
# ─────────────────────────────────────────────────────────────
cleanup() {
    info "Received shutdown signal — stopping services..."
    pkill -TERM snort    2>/dev/null || true
    pkill -TERM python3  2>/dev/null || true
    pkill -TERM cron     2>/dev/null || true
    iptables -F 2>/dev/null || true
    info "Shutdown complete."
    exit 0
}

trap cleanup SIGTERM SIGINT

# ─────────────────────────────────────────────────────────────
#  MAIN STARTUP SEQUENCE
# ─────────────────────────────────────────────────────────────
main() {
    mkdir -p "$LOG_DIR/archive"
    info "============================================"
    info " Container 2: Snort IDS/IPS + ACL Gateway  "
    info "============================================"
    info "Kernel: $(uname -r)"
    info "Snort:  $(snort --version 2>&1 | head -1)"

    wait_for_interfaces
    setup_routing
    setup_acl
    validate_snort || true
    start_snort
    start_dashboard
    start_cron

    info "All services started. Entering watchdog loop..."
    watchdog &

    # Keep container alive
    tail -f "$LOG_DIR/alert" "$LOG_DIR/startup.log" &
    wait
}

main "$@"
