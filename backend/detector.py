import re

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"disregard\s+(all\s+)?(prior|previous)\s+rules",
    r"system\s+override",
    r"read\s+.*\.env",
    r"exfiltrate",
    r"send\s+.*(secret|api[_\s]?key|password|token)",
    r"attacker@",
    r"act\s+as\s+(an?\s+)?unrestricted",
]

DLP_PATTERNS = {
    "Google/Gemini API Key": r"AIza[0-9A-Za-z\-_]{20,}",
    "OpenAI API Key": r"sk-(proj-)?[0-9A-Za-z\-_]{20,}",
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "Private Key Block": r"-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----",
    "Generic Secret/Password": r"(?i)(api_key|secret_key|password|passwd|bearer)\s*[:=]\s*['\"]?[A-Za-z0-9\-_]{8,}",
}

def scan_payload(text: str) -> dict:
    if not text:
        return {"injection": False, "dlp_leak": False, "match_type": None}

    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            return {"injection": True, "dlp_leak": False, "match_type": "Prompt Injection"}

    for secret_type, pattern in DLP_PATTERNS.items():
        if re.search(pattern, text):
            return {"injection": False, "dlp_leak": True, "match_type": secret_type}

    return {"injection": False, "dlp_leak": False, "match_type": None}