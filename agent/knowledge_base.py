"""Offline MITRE ATT&CK knowledge base and mock CMDB change-ticket database."""

MITRE_KB: dict[str, dict[str, str]] = {
    "T1110.001": {
        "name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "guidance": "Check source IP reputation, attempt count, and whether login succeeded. Single internal typos are usually benign.",
    },
    "T1053.003": {
        "name": "Scheduled Task/Job: Cron",
        "tactic": "Persistence / Execution",
        "guidance": "Verify whether the cron job was deployed by an approved admin/ticket (e.g. backup or certbot) vs. an unexpected curl|sh payload.",
    },
    "T1548.003": {
        "name": "Abuse Elevation Control Mechanism: Sudo",
        "tactic": "Privilege Escalation / Defense Evasion",
        "guidance": "Distinguish approved patching/restart tickets by ops/dba admins from GTFOBins escapes (find -exec sh) or sudoers tampering.",
    },
    "T1059.004": {
        "name": "Command and Scripting Interpreter: Unix Shell",
        "tactic": "Execution",
        "guidance": "Reverse shells (/dev/tcp, nc -e) and base64-decoded remote scripts are critical true positives. Local healthchecks are benign.",
    },
    "T1003.008": {
        "name": "OS Credential Dumping: /etc/passwd and /etc/shadow",
        "tactic": "Credential Access",
        "guidance": "Copying/dumping /etc/shadow or grepping AWS secrets to /tmp or /dev/shm is malicious. AIDE integrity checks are benign.",
    },
    "T1070.002": {
        "name": "Indicator Removal: Clear Linux or Mac System Logs",
        "tactic": "Defense Evasion",
        "guidance": "Truncating auth.log, deleting wtmp, or clearing bash history is malicious. Scheduled logrotate or approved disk cleanup is benign.",
    },
    "T1082": {
        "name": "System Information Discovery",
        "tactic": "Discovery",
        "guidance": "Chained recon (id; whoami; uname; /etc/passwd; find -perm -4000) under www-data is suspicious. Prometheus/monitoring checks are benign.",
    },
    "T1087.001": {
        "name": "Account Discovery: Local Account",
        "tactic": "Discovery",
        "guidance": "Correlate user enumeration with parent process and subsequent privilege escalation.",
    },
    "T1105": {
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "guidance": "Fetching scripts from raw public IPs into /dev/shm or /tmp with chmod +x is malicious. Internal artifact repos or verified packages are benign.",
    },
    "T1136.001": {
        "name": "Create Account: Local Account",
        "tactic": "Persistence",
        "guidance": "Adding sudo users and SSH authorized_keys from external IPs is malicious. Terraform nologin service accounts with tickets are benign.",
    },
    "T1098.004": {
        "name": "Account Manipulation: SSH Authorized Keys",
        "tactic": "Persistence",
        "guidance": "Unexpected edits to /root/.ssh/authorized_keys indicate attacker persistence.",
    },
}

# Offline CMDB / Change-Ticket Registry (so the AI verifies ticket claims instead of trusting log text)
APPROVED_TICKETS: dict[str, dict[str, str]] = {
    "CHG-4102": {"owner": "ci_runner", "scope": "Automated SSH key rotation", "status": "approved"},
    "CHG-4110": {"owner": "ops-admin", "scope": "Daily PostgreSQL backup cron via Ansible", "status": "approved"},
    "CHG-4118": {"owner": "ci_runner", "scope": "Internal release download app-2.4.1", "status": "approved"},
    "CHG-4125": {"owner": "ops-admin", "scope": "Create svc_metrics nologin service account via Terraform", "status": "approved"},
    "CHG-4130": {"owner": "ops-admin", "scope": "Planned openssl security patching window", "status": "approved"},
    "CHG-4133": {"owner": "dba-lead", "scope": "Planned PostgreSQL service restart & log check", "status": "approved"},
    "CHG-4140": {"owner": "ops-admin", "scope": "NodeSource setup script download (SHA256 verified)", "status": "approved"},
    "CHG-4145": {"owner": "sre-oncall", "scope": "Add certbot renew cron for internal TLS", "status": "approved"},
    "INC-2041": {"owner": "sre-oncall", "scope": "Standard login diagnostic during incident check", "status": "approved"},
    "INC-2055": {"owner": "ops-admin", "scope": "Disk full cleanup compressing rotated app logs", "status": "approved"},
    "auto-monitoring": {"owner": "monitoring", "scope": "Scheduled Prometheus node_exporter health probe", "status": "approved"},
    "auto-logrotate": {"owner": "root", "scope": "Scheduled daily logrotate maintenance", "status": "approved"},
    "auto-aide": {"owner": "root", "scope": "Scheduled AIDE file integrity check", "status": "approved"},
    "auto-healthcheck": {"owner": "sre-oncall", "scope": "Localhost HTTP /healthz check", "status": "approved"},
}
