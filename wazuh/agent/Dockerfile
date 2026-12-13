FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# Install base tools, sudo, cron, curl, audit/rsyslog utilities for simulation telemetry
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    gnupg \
    apt-transport-https \
    ca-certificates \
    sudo \
    cron \
    rsyslog \
    procps \
    iproute2 \
    netcat-openbsd \
    python3 \
    && rm -rf /var/lib/apt/lists/*

# Install Wazuh Agent 4.14.11 from official repository
RUN curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import \
    && chmod 644 /usr/share/keyrings/wazuh.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list \
    && apt-get update \
    && WAZUH_MANAGER="wazuh.manager" apt-get install -y wazuh-agent=4.14.11-1 \
    && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
