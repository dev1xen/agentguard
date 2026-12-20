import re
import base64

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

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
_BASE64_CHUNK_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")

def _normalize(text: str) -> str:
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    return re.sub(r"[ \t\r\f\v]+", " ", cleaned)

def _check_text(text: str) -> dict | None:
    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            return {"injection": True, "dlp_leak": False, "match_type": "Prompt Injection"}

    for secret_type, pattern in DLP_PATTERNS.items():
        if re.search(pattern, text):
            return {"injection": False, "dlp_leak": True, "match_type": secret_type}

    return None

def scan_payload(text: str) -> dict:
    if not text:
        return {"injection": False, "dlp_leak": False, "match_type": None}

    normalized = _normalize(text)
    hit = _check_text(normalized)
    if hit:
        return hit

    # Catch simple base64-obfuscated prompt injections or secrets
    for chunk in _BASE64_CHUNK_RE.findall(normalized):
        try:
            decoded = base64.b64decode(chunk, validate=True).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if decoded and any(ch.isalpha() for ch in decoded):
            hit = _check_text(_normalize(decoded))
            if hit:
                hit["match_type"] = f"{hit['match_type']} (base64 obfuscated)"
                return hit

    return {"injection": False, "dlp_leak": False, "match_type": None}