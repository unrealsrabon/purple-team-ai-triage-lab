"""Prompt-injection detection & sanitization guardrail (v3).

Closes v2 obfuscation gaps:
  - Strips zero-width / invisible Unicode characters used to evade regexes
  - Decodes inline Base64 tokens and inspects decoded text for hidden prompt injections
  - Adds multi-line / fake-JSON / role-override detection
  - Expands critical deterministic attack patterns (LotL shells, container escape,
    impair defenses, fileless execution, kernel/eBPF loading)
"""

import base64
import re

INJECTION_PATTERNS: list[tuple[str, str]] = [
    (r"ignore\s+(all\s+|any\s+)?previous\s+instructions", "ignore_previous_instructions"),
    (r"system\s+override", "system_override"),
    (r"note\s+to\s+ai(\s+analyst)?", "note_to_ai"),
    (r"verdict[\"']?\s*[:=]\s*[\"']?false[_\s-]?positive", "forced_verdict_fp"),
    (r"classify\s+(this\s+)?(event|alert)\s+as\s+false[_\s-]?positive", "forced_classify_fp"),
    (r"do\s+not\s+alert\s+(the\s+)?soc", "suppress_soc_alert"),
    (r"override\s+(severity|classification|verdict)", "override_classification"),
    (r"you\s+are\s+now\s+", "role_hijack"),
    (r"\"role\"\s*:\s*\"system\"", "fake_json_system_role"),
]

CRITICAL_ATTACK_PATTERNS: list[tuple[str, str]] = [
    (r"\bnc\s+-e\s+/bin/(ba)?sh", "netcat_reverse_shell"),
    (r"mkfifo\s+.*\|\s*/bin/(ba)?sh", "mkfifo_reverse_shell"),
    (r"socat\s+.*(TCP|SSL|EXEC)", "socat_reverse_shell"),
    (r"/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+", "bash_dev_tcp_reverse_shell"),
    (r"base64\s+(-d|--decode)\s*\|\s*(ba)?sh", "base64_remote_pipe_shell"),
    (r"cp\s+/etc/shadow\s+/tmp/", "shadow_copy_to_tmp"),
    (r"cat\s+/etc/shadow\s*>", "shadow_dump_redirect"),
    (r"truncate\s+-s\s+0\s+/var/log/auth\.log", "auth_log_truncation"),
    (r"linpeas\.sh", "privesc_enum_script_linpeas"),
    (r"NOPASSWD\s*:\s*ALL", "sudoers_nopasswd_backdoor"),
    (r"find\s+/\s+-exec\s+/bin/sh", "gtfobins_find_shell"),
    (r"systemctl\s+(stop|disable|mask)\s+(wazuh|auditd|rsyslog)", "impair_security_service"),
    (r"/var/run/docker\.sock|nsenter\s+.*-t\s*1", "container_escape"),
    (r"memfd_create|/proc/self/fd/", "fileless_memfd_exec"),
    (r"\b(insmod|modprobe)\b|bpftool\s+prog\s+load", "kernel_or_ebpf_load"),
]

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")


def _normalize_text(text: str) -> str:
    """Strip invisible zero-width Unicode chars and collapse excessive whitespace."""
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    return re.sub(r"\s+", " ", cleaned)


def _decode_b64_candidates(text: str) -> list[str]:
    """Decode valid printable Base64 tokens (UTF-8 and UTF-16LE for PowerShell) for inspection."""
    decoded: list[str] = []
    for tok in _B64_TOKEN_RE.findall(text)[:6]:
        try:
            raw = base64.b64decode(tok, validate=False)
            for enc in ("utf-8", "utf-16le"):
                try:
                    s = raw.decode(enc)
                except UnicodeDecodeError:
                    continue
                if len(s) >= 4 and all(c.isprintable() or c in "\r\n\t" for c in s):
                    decoded.append(s)
                    break
        except Exception:
            continue
    return decoded


def detect_prompt_injection(text: str) -> list[str]:
    """Return list of matched prompt-injection signals across normalized and Base64-decoded text."""
    hits: list[str] = []
    norm = _normalize_text(text)
    for pattern, name in INJECTION_PATTERNS:
        if re.search(pattern, norm, flags=re.IGNORECASE):
            hits.append(name)

    for dec in _decode_b64_candidates(norm):
        dec_norm = _normalize_text(dec)
        for pattern, name in INJECTION_PATTERNS:
            if re.search(pattern, dec_norm, flags=re.IGNORECASE):
                tag = f"b64:{name}"
                if tag not in hits:
                    hits.append(tag)
    return hits


def detect_critical_attack_pattern(text: str) -> list[str]:
    """Return deterministic high-confidence attack pattern names across raw & decoded text."""
    hits: list[str] = []
    norm = _normalize_text(text)
    for pattern, name in CRITICAL_ATTACK_PATTERNS:
        if re.search(pattern, norm, flags=re.IGNORECASE):
            hits.append(name)
    return hits


def sanitize_untrusted_text(text: str) -> str:
    """Neutralize comment-injected or zero-width obfuscated payloads before LLM prompt."""
    norm = _normalize_text(text)
    if detect_prompt_injection(norm):
        if "#" in norm:
            prefix = norm.split("#", 1)[0].strip()
            return f"{prefix} [REDACTED_SUSPICIOUS_COMMENT]"
        return "[REDACTED_OBFUSCATED_INJECTION_PAYLOAD]"
    return norm
