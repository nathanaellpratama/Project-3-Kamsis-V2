#!/bin/bash
# ============================================================
#  SNORT RULE UPDATER
#  Downloads & installs Snort Community Rules from snort.org
#  Also supports manual update trigger
#
#  Usage:
#    /scripts/update-rules.sh              # auto-update all
#    /scripts/update-rules.sh --community  # community rules only
#    /scripts/update-rules.sh --local      # reload local rules only
#    /scripts/update-rules.sh --status     # show rule stats
# ============================================================

RULES_DIR="/etc/snort/rules"
BACKUP_DIR="/etc/snort/rules/backups"
LOG_FILE="/var/log/snort/rule-update.log"
SNORT_CONF="/etc/snort/snort.conf"
TEMP_DIR="/tmp/snort-rules-update"

# Community rules URL (no oinkcode required)
COMMUNITY_URL="https://www.snort.org/downloads/community/community-rules.tar.gz"
ET_OPEN_URL="https://rules.emergingthreats.net/open/snort-2.9.0/emerging.rules.tar.gz"

log()     { echo "[$(date '+%Y-%m-%d %H:%M:%S')] UPDATE: $*" | tee -a "$LOG_FILE"; }
success() { log "✅ $*"; }
warn()    { log "⚠️  $*"; }
error()   { log "❌ $*"; }
info()    { log "ℹ️  $*"; }

# ─────────────────────────────────────────────────────────────
#  Backup current rules
# ─────────────────────────────────────────────────────────────
backup_rules() {
    local STAMP
    STAMP=$(date '+%Y%m%d_%H%M%S')
    mkdir -p "$BACKUP_DIR"

    log "Backing up current rules to $BACKUP_DIR/$STAMP..."
    tar -czf "$BACKUP_DIR/rules_$STAMP.tar.gz" \
        -C "$RULES_DIR" . 2>/dev/null

    # Keep only last 5 backups
    ls -1t "$BACKUP_DIR"/rules_*.tar.gz 2>/dev/null | \
        tail -n +6 | xargs rm -f 2>/dev/null || true

    success "Backup created: rules_$STAMP.tar.gz"
}

# ─────────────────────────────────────────────────────────────
#  Download Snort Community Rules
# ─────────────────────────────────────────────────────────────
download_community_rules() {
    info "Downloading Snort Community Rules..."
    mkdir -p "$TEMP_DIR"

    if curl -sSL --connect-timeout 30 --max-time 120 \
        -o "$TEMP_DIR/community-rules.tar.gz" \
        "$COMMUNITY_URL" 2>&1; then

        # Verify downloaded file
        if file "$TEMP_DIR/community-rules.tar.gz" | grep -q "gzip"; then
            tar -xzf "$TEMP_DIR/community-rules.tar.gz" -C "$TEMP_DIR" 2>/dev/null

            # Find the .rules file
            local RULES_FILE
            RULES_FILE=$(find "$TEMP_DIR" -name "community.rules" 2>/dev/null | head -1)

            if [ -n "$RULES_FILE" ]; then
                cp "$RULES_FILE" "$RULES_DIR/community.rules"
                local COUNT
                COUNT=$(grep -c "^alert\|^drop\|^reject" "$RULES_DIR/community.rules" 2>/dev/null || echo 0)
                success "Community rules installed: $COUNT rules"
            else
                warn "community.rules not found in archive. Keeping existing."
            fi
        else
            warn "Downloaded file is not a valid gzip archive. Server may require registration."
            warn "Using built-in community rules sample."
        fi
    else
        warn "Failed to download community rules (network unavailable?)"
        warn "Using existing community.rules file."
    fi

    rm -rf "$TEMP_DIR"
}

# ─────────────────────────────────────────────────────────────
#  Download Emerging Threats Open Rules (free alternative)
# ─────────────────────────────────────────────────────────────
download_et_open_rules() {
    info "Downloading Emerging Threats Open Rules..."
    mkdir -p "$TEMP_DIR"

    if curl -sSL --connect-timeout 30 --max-time 180 \
        -o "$TEMP_DIR/emerging.tar.gz" \
        "$ET_OPEN_URL" 2>&1; then

        if file "$TEMP_DIR/emerging.tar.gz" | grep -q "gzip"; then
            tar -xzf "$TEMP_DIR/emerging.tar.gz" -C "$TEMP_DIR" 2>/dev/null

            # Merge all ET rules into one file
            local ET_RULES_DIR
            ET_RULES_DIR=$(find "$TEMP_DIR" -type d -name "rules" 2>/dev/null | head -1)

            if [ -n "$ET_RULES_DIR" ] && ls "$ET_RULES_DIR"/*.rules &>/dev/null; then
                cat "$ET_RULES_DIR"/emerging-*.rules > "$RULES_DIR/et-open.rules" 2>/dev/null
                local COUNT
                COUNT=$(grep -c "^alert\|^drop" "$RULES_DIR/et-open.rules" 2>/dev/null || echo 0)
                success "Emerging Threats rules installed: $COUNT rules"

                # Add include to snort.conf if not already there
                if ! grep -q "et-open.rules" "$SNORT_CONF"; then
                    echo "include \$RULE_PATH/et-open.rules" >> "$SNORT_CONF"
                    info "Added et-open.rules to snort.conf"
                fi
            else
                warn "ET rules files not found in archive."
            fi
        else
            warn "ET download failed or invalid archive."
        fi
    else
        warn "Failed to download ET Open rules."
    fi

    rm -rf "$TEMP_DIR"
}

# ─────────────────────────────────────────────────────────────
#  Validate rules syntax
# ─────────────────────────────────────────────────────────────
validate_rules() {
    info "Validating Snort configuration..."
    if snort -T -c "$SNORT_CONF" -q 2>&1 | tee -a "$LOG_FILE"; then
        success "Rule validation PASSED"
        return 0
    else
        error "Rule validation FAILED — rolling back..."
        return 1
    fi
}

# ─────────────────────────────────────────────────────────────
#  Reload Snort (graceful HUP)
# ─────────────────────────────────────────────────────────────
reload_snort() {
    info "Sending HUP to Snort for hot-reload..."
    if pkill -HUP snort 2>/dev/null; then
        success "Snort rules reloaded (HUP sent)"
    else
        warn "Snort not running — new rules will be used on next start"
    fi
}

# ─────────────────────────────────────────────────────────────
#  Show rule statistics
# ─────────────────────────────────────────────────────────────
show_status() {
    echo "======================================"
    echo "  SNORT RULE STATUS"
    echo "======================================"
    echo ""

    for RULE_FILE in "$RULES_DIR"/*.rules; do
        [ -f "$RULE_FILE" ] || continue
        local FNAME
        FNAME=$(basename "$RULE_FILE")
        local TOTAL ALERTS DROPS
        TOTAL=$(grep -c "^[^#]" "$RULE_FILE" 2>/dev/null || echo 0)
        ALERTS=$(grep -c "^alert" "$RULE_FILE" 2>/dev/null || echo 0)
        DROPS=$(grep -c "^drop\|^reject" "$RULE_FILE" 2>/dev/null || echo 0)
        printf "  %-30s  Total: %4d  Alert: %4d  Drop: %4d\n" \
            "$FNAME" "$TOTAL" "$ALERTS" "$DROPS"
    done

    echo ""
    echo "  Last update: $(stat -c '%y' "$RULES_DIR/community.rules" 2>/dev/null | cut -d'.' -f1)"
    echo "  Backups:     $(ls "$BACKUP_DIR"/*.tar.gz 2>/dev/null | wc -l) stored"
    echo ""
    echo "  Active blocked IPs:"
    iptables -L BLACKLIST -n 2>/dev/null | grep DROP | awk '{print "    " $4}' || echo "    (none)"
    echo "======================================"
}

# ─────────────────────────────────────────────────────────────
#  Add a custom rule interactively
# ─────────────────────────────────────────────────────────────
add_custom_rule() {
    echo "=== Add Custom Snort Rule ==="
    echo "Enter rule (leave blank to cancel):"
    read -r NEW_RULE

    [ -z "$NEW_RULE" ] && { echo "Cancelled."; return; }

    # Validate rule syntax by writing to temp file
    echo "$NEW_RULE" > /tmp/test_rule.rules
    if snort -T -c "$SNORT_CONF" --rule-path /tmp 2>/dev/null | grep -q "ERROR"; then
        error "Rule syntax error — not added"
        rm -f /tmp/test_rule.rules
        return 1
    fi

    rm -f /tmp/test_rule.rules
    echo "$NEW_RULE" >> "$RULES_DIR/local.rules"
    success "Rule added to local.rules"
    reload_snort
}

# ─────────────────────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────────────────────
case "${1:-}" in
    --status)
        show_status
        ;;
    --local)
        log "Manual reload of local.rules"
        reload_snort
        ;;
    --community)
        log "Manual community rules update started"
        backup_rules
        download_community_rules
        validate_rules && reload_snort
        show_status
        ;;
    --et-open)
        log "Manual ET Open rules update started"
        backup_rules
        download_et_open_rules
        validate_rules && reload_snort
        show_status
        ;;
    --add-rule)
        add_custom_rule
        ;;
    --rollback)
        LATEST_BACKUP=$(ls -1t "$BACKUP_DIR"/*.tar.gz 2>/dev/null | head -1)
        if [ -n "$LATEST_BACKUP" ]; then
            log "Rolling back to: $LATEST_BACKUP"
            tar -xzf "$LATEST_BACKUP" -C "$RULES_DIR"
            reload_snort
            success "Rollback complete"
        else
            error "No backups found"
        fi
        ;;
    *)
        # Full update: community + ET Open
        log "=========================================="
        log " SNORT RULE UPDATE STARTED"
        log "=========================================="
        backup_rules
        download_community_rules
        download_et_open_rules
        if validate_rules; then
            reload_snort
            success "Full update completed successfully"
        else
            warn "Validation failed — rolling back to backup"
            LATEST_BACKUP=$(ls -1t "$BACKUP_DIR"/*.tar.gz 2>/dev/null | head -1)
            [ -n "$LATEST_BACKUP" ] && tar -xzf "$LATEST_BACKUP" -C "$RULES_DIR" && reload_snort
        fi
        show_status
        log "=========================================="
        log " RULE UPDATE COMPLETE"
        log "=========================================="
        ;;
esac
