FROM ubuntu:20.04

LABEL maintainer="Network Security Lab"
LABEL description="Container 2 - Snort IDS/IPS + ACL Gateway + Monitoring Dashboard"

ENV DEBIAN_FRONTEND=noninteractive
ENV TZ=Asia/Jakarta

# ── Pre-configure Snort debconf ────────────────────────────────
RUN echo "snort snort/address_range string 192.168.0.0/16" | debconf-set-selections && \
    echo "snort snort/interface string eth0"                | debconf-set-selections

# ── Install base packages ──────────────────────────────────────
RUN apt-get update && apt-get install -y \
    # Snort IDS/IPS
    snort \
    snort-common \
    snort-common-libraries \
    snort-rules-default \
    # DAQ for inline IPS (NFQUEUE)
    libdaq2 \
    libdaq-dev \
    # Netfilter for IPS
    iptables \
    libnetfilter-queue1 \
    libnetfilter-queue-dev \
    nftables \
    # Network tools
    iproute2 \
    net-tools \
    tcpdump \
    netcat-openbsd \
    iputils-ping \
    traceroute \
    nmap \
    # Python for dashboard
    python3 \
    python3-pip \
    python3-dev \
    # Utilities
    curl \
    wget \
    unzip \
    tar \
    gzip \
    procps \
    supervisor \
    cron \
    vim \
    less \
    grep \
    sed \
    awk \
    jq \
    && rm -rf /var/lib/apt/lists/*

# ── Install Python packages for dashboard ─────────────────────
RUN pip3 install --no-cache-dir \
    flask \
    flask-socketio \
    watchdog \
    python-dateutil \
    requests

# ── Create Snort directories ───────────────────────────────────
RUN mkdir -p \
    /etc/snort/rules \
    /etc/snort/preproc_rules \
    /var/log/snort \
    /var/log/snort/archive \
    /usr/local/lib/snort_dynamicrules \
    /tmp/snort-pid

# ── Set permissions ────────────────────────────────────────────
RUN chmod 755 /var/log/snort && \
    touch /var/log/snort/alert && \
    touch /var/log/snort/snort.log && \
    touch /var/log/snort/blocked_ips.log

# ── Copy configuration files ───────────────────────────────────
COPY snort/      /etc/snort/
COPY acl/        /acl/
COPY scripts/    /scripts/
COPY dashboard/  /dashboard/

# ── Set executable permissions ─────────────────────────────────
RUN chmod +x /scripts/*.sh && \
    chmod +x /acl/*.sh     && \
    chmod 755 /dashboard/app.py

# ── Supervisor config for multi-process management ────────────
COPY scripts/supervisord.conf /etc/supervisor/conf.d/supervisord.conf

# ── Set up cron for rule updates (daily at 2 AM) ───────────────
RUN echo "0 2 * * * root /scripts/update-rules.sh >> /var/log/snort/rule-update.log 2>&1" \
    > /etc/cron.d/snort-update && \
    chmod 644 /etc/cron.d/snort-update

EXPOSE 8888

ENTRYPOINT ["/scripts/entrypoint.sh"]
