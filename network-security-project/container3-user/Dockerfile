FROM ubuntu:20.04

LABEL maintainer="Network Security Lab"
LABEL description="Container 3 - User Client (legitimate + attack simulation)"

ENV DEBIAN_FRONTEND=noninteractive
ENV TZ=Asia/Jakarta

RUN apt-get update && apt-get install -y \
    # Network tools
    curl \
    wget \
    netcat-openbsd \
    iputils-ping \
    traceroute \
    iproute2 \
    net-tools \
    dnsutils \
    nmap \
    tcpdump \
    # Scripting
    python3 \
    python3-pip \
    bash \
    # Utilities
    vim \
    less \
    jq \
    procps \
    tmux \
    # HTTP testing
    apache2-utils \
    && rm -rf /var/lib/apt/lists/*

RUN pip3 install --no-cache-dir requests

COPY scripts/ /scripts/
RUN chmod +x /scripts/*.sh /scripts/*.py 2>/dev/null || true

# Default gateway = Snort/ACL container
RUN echo "nameserver 8.8.8.8" > /etc/resolv.conf

WORKDIR /scripts

CMD ["/bin/bash", "-c", "echo '=== Container 3: User Client Ready ===' && \
     echo 'Web Server: http://192.168.20.10' && \
     echo 'Gateway:    192.168.10.10' && \
     echo 'Dashboard:  http://192.168.10.10:8888' && \
     echo '' && \
     echo 'Scripts available:' && \
     ls /scripts/ && \
     echo '' && \
     tail -f /dev/null"]
