import email
from email import policy
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse


AUTH_STATUS_RISK = {
    "pass": 0.0,
    "neutral": 0.15,
    "temperror": 0.20,
    "none": 0.25,
    "missing": 0.35,
    "permerror": 0.40,
    "softfail": 0.55,
    "fail": 0.80,
}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "tiny.cc",
}

SUSPICIOUS_TLDS = {
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".xyz",
    ".top",
    ".click",
    ".zip",
    ".mov",
    ".icu",
    ".work",
}

CREDENTIAL_URL_KEYWORDS = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "secure",
    "update",
    "account",
    "banking",
    "wallet",
    "kyc",
    "otp",
    "password",
    "webscr",
    "authenticate",
)

ATTACK_INTENT_METADATA: Dict[str, Dict[str, str]] = {
    "credential_harvesting": {
        "attack_intent": "Credential Harvesting",
        "enterprise_impact": "Employee credential compromise",
        "severity": "High",
    },
    "account_takeover": {
        "attack_intent": "Account Takeover",
        "enterprise_impact": "Unauthorized account access and privilege abuse",
        "severity": "Critical",
    },
    "financial_fraud": {
        "attack_intent": "Financial Fraud",
        "enterprise_impact": "Unauthorized wire transfer or direct financial loss",
        "severity": "Critical",
    },
    "malware_delivery": {
        "attack_intent": "Malware Delivery",
        "enterprise_impact": "Endpoint infection or ransomware execution",
        "severity": "Critical",
    },
    "data_exfiltration": {
        "attack_intent": "Data Exfiltration",
        "enterprise_impact": "Sensitive enterprise or customer data leakage",
        "severity": "Critical",
    },
    "identity_abuse": {
        "attack_intent": "Identity Abuse / Impersonation",
        "enterprise_impact": "Brand, executive, or vendor impersonation abuse",
        "severity": "High",
    },
    "infrastructure_exploitation": {
        "attack_intent": "Infrastructure Exploitation",
        "enterprise_impact": "Internal service or cloud infrastructure compromise",
        "severity": "Critical",
    },
    "legitimate": {
        "attack_intent": "Legitimate Communication",
        "enterprise_impact": "No malicious enterprise impact detected",
        "severity": "None",
    },
    "legitimatef": {
        "attack_intent": "Legitimate Communication",
        "enterprise_impact": "No malicious enterprise impact detected",
        "severity": "None",
    },
}


def extract_email_domain(header_value: Optional[str]) -> str:
    """Extract lowercase domain from an email address header value."""
    if not header_value:
        return ""
    match = re.search(r"[\w.\-+]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", str(header_value))
    return match.group(1).lower().strip(".") if match else ""


def _root_domain(host: str) -> str:
    """Return an approximate registrable root domain (last two labels)."""
    host = (host or "").lower().strip().strip(".")
    if not host or re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    # Handle common two-part public suffixes like .co.uk, .co.in, .com.au
    if parts[-2] in {"co", "com", "org", "net", "edu", "gov", "ac"} and len(parts[-1]) == 2 and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def domains_align(domain_a: str, domain_b: str) -> bool:
    """Check whether two domains match or share the same root domain."""
    if not domain_a or not domain_b:
        return False
    a, b = domain_a.lower(), domain_b.lower()
    return a == b or _root_domain(a) == _root_domain(b)


def _extract_auth_header_string(raw_header: str) -> str:
    """Extract unfolded Authentication-Results / ARC-Authentication-Results text."""
    auth_parts: List[str] = []
    try:
        msg = email.message_from_string(raw_header, policy=policy.default)
        for h_name in ("Authentication-Results", "ARC-Authentication-Results"):
            for val in msg.get_all(h_name) or []:
                cleaned = re.sub(r"[\r\n]+[ \t]*", " ", str(val)).strip()
                if cleaned:
                    auth_parts.append(cleaned)
    except Exception:
        auth_parts = []

    if not auth_parts and raw_header:
        pattern = r"(?:Authentication-Results|ARC-Authentication-Results):\s*([^\r\n]+(?:\r?\n[ \t]+[^\r\n]+)*)"
        for match in re.findall(pattern, raw_header, re.IGNORECASE):
            cleaned = re.sub(r"[\r\n]+[ \t]*", " ", match).strip()
            if cleaned:
                auth_parts.append(cleaned)

    return " ".join(auth_parts).lower()


def analyze_auth_risk(raw_header: str) -> Dict[str, Any]:
    """
    Evaluate email authentication signals (SPF, DKIM, DMARC, sender alignment)
    and return a normalized auth_risk in [0, 1] plus critical indicators.
    """
    if not raw_header or not raw_header.strip():
        return {
            "auth_risk": 0.50,
            "has_auth": False,
            "spf_status": "missing",
            "dkim_status": "missing",
            "dmarc_status": "missing",
            "from_domain": "",
            "return_path_domain": "",
            "aligned": None,
            "critical_indicators": ["No email headers available for authentication verification"],
        }

    try:
        msg = email.message_from_string(raw_header, policy=policy.default)
    except Exception:
        msg = email.message_from_string("", policy=policy.default)

    auth_str = _extract_auth_header_string(raw_header)
    received_spf = str(msg.get("Received-SPF", "") or "").lower()
    has_auth = bool(auth_str.strip() or received_spf.strip())

    def _parse_mech(mech: str, source: str) -> str:
        m = re.search(rf"\b{mech}=(pass|fail|softfail|neutral|none|temperror|permerror)\b", source)
        return m.group(1) if m else "missing"

    spf_status = _parse_mech("spf", auth_str)
    if spf_status == "missing" and received_spf:
        m = re.match(r"\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", received_spf)
        if m:
            spf_status = m.group(1)

    dkim_status = _parse_mech("dkim", auth_str)
    dmarc_status = _parse_mech("dmarc", auth_str)

    from_dom = extract_email_domain(msg.get("From", ""))
    rp_dom = extract_email_domain(msg.get("Return-Path", ""))
    aligned = domains_align(from_dom, rp_dom) if (from_dom and rp_dom) else None

    critical_indicators: List[str] = []

    if not has_auth:
        auth_risk = 0.55
        critical_indicators.append("Missing Authentication-Results (SPF/DKIM/DMARC unavailable)")
    else:
        # Weighted combination across SPF, DKIM, and DMARC
        spf_r = AUTH_STATUS_RISK.get(spf_status, 0.35)
        dkim_r = AUTH_STATUS_RISK.get(dkim_status, 0.35)
        dmarc_r = AUTH_STATUS_RISK.get(dmarc_status, 0.30)
        auth_risk = 0.30 * spf_r + 0.35 * dkim_r + 0.35 * dmarc_r

        if spf_status in {"fail", "softfail", "permerror"}:
            critical_indicators.append(f"SPF {spf_status}")
        if dkim_status in {"fail", "permerror"}:
            critical_indicators.append(f"DKIM {dkim_status}")
        if dmarc_status in {"fail", "permerror"}:
            critical_indicators.append(f"DMARC {dmarc_status}")

        if spf_status != "pass" and dkim_status != "pass" and dmarc_status != "pass":
            auth_risk = max(auth_risk, 0.65)
            if not critical_indicators:
                critical_indicators.append("All authentication checks failed or missing")

    if aligned is False:
        # Penalize From vs Return-Path mismatch unless DMARC explicitly passed
        if dmarc_status != "pass":
            auth_risk = min(1.0, auth_risk + 0.20)
            critical_indicators.append(
                f"Sender domain mismatch (From: {from_dom} vs Return-Path: {rp_dom})"
            )

    return {
        "auth_risk": round(min(1.0, max(0.0, auth_risk)), 4),
        "has_auth": has_auth,
        "spf_status": spf_status,
        "dkim_status": dkim_status,
        "dmarc_status": dmarc_status,
        "from_domain": from_dom,
        "return_path_domain": rp_dom,
        "aligned": aligned,
        "critical_indicators": critical_indicators,
    }


def _score_single_url(url: str, anchor_text: str, from_domain: str) -> Dict[str, Any]:
    """Score a single URL and collect heuristic phishing indicators."""
    score = 0.0
    indicators: List[str] = []

    try:
        parsed = urlparse(url.strip())
    except Exception:
        return {"url": url, "score": 0.3, "indicators": ["Malformed URL"]}

    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower().strip(".")
    netloc = parsed.netloc or ""
    path_query = f"{parsed.path or ''} {parsed.query or ''}".lower()

    if not host:
        return {"url": url, "score": 0.0, "indicators": []}

    # 1. IP address literal in host
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host) or ":" in host:
        score += 0.55
        indicators.append(f"IP-address host in URL ({host})")

    # 2. Punycode / IDN homograph
    if "xn--" in host:
        score += 0.45
        indicators.append(f"Punycode/IDN domain ({host})")

    # 3. '@' credential obfuscation in authority
    if "@" in netloc:
        score += 0.45
        indicators.append(f"'@' authority obfuscation in URL ({host})")

    # 4. Anchor text spoofing (visible text looks like a different domain/URL)
    if anchor_text:
        anchor_domain_match = re.search(
            r"(?:https?://)?([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)", anchor_text.strip()
        )
        if anchor_domain_match:
            claimed_host = anchor_domain_match.group(1).lower()
            if "." in claimed_host and not re.search(r"\.\d+$", claimed_host):
                if not domains_align(claimed_host, host):
                    score += 0.60
                    indicators.append(
                        f"Anchor text '{claimed_host}' mismatches link destination '{host}'"
                    )

    # 5. URL shortener
    if host in URL_SHORTENERS or _root_domain(host) in URL_SHORTENERS:
        score += 0.35
        indicators.append(f"URL shortener ({host})")

    # 6. Suspicious TLD
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 0.25
        indicators.append(f"High-risk TLD ({host})")

    # 7. Credential-harvesting keywords on external or unencrypted link
    external_to_sender = bool(from_domain) and not domains_align(from_domain, host)
    has_cred_kw = any(kw in path_query or kw in host for kw in CREDENTIAL_URL_KEYWORDS)
    if has_cred_kw and (external_to_sender or scheme == "http" or not from_domain):
        bump = 0.40 if scheme == "http" else (0.30 if external_to_sender else 0.15)
        score += bump
        if scheme == "http":
            indicators.append(f"Unencrypted HTTP credential link ({host})")
        elif external_to_sender:
            indicators.append(f"External credential-related URL ({host})")

    # 8. Excessive subdomains (excluding raw IP)
    if not re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host) and host.count(".") >= 4:
        score += 0.20
        indicators.append(f"Excessive subdomains ({host})")

    return {
        "url": url,
        "host": host,
        "score": round(min(1.0, score), 4),
        "indicators": indicators,
    }


def analyze_url_risk(
    body_text: str,
    raw_header: str = "",
    extracted_urls: Optional[List[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    """
    Extract and score URLs from DOM links + email body text and return
    normalized url_risk in [0, 1] plus critical URL indicators.
    """
    from_domain = ""
    if raw_header:
        try:
            msg = email.message_from_string(raw_header, policy=policy.default)
            from_domain = extract_email_domain(msg.get("From", ""))
        except Exception:
            pass

    url_entries: Dict[str, str] = {}

    for item in extracted_urls or []:
        if isinstance(item, dict):
            href = str(item.get("href") or item.get("url") or "").strip()
            text = str(item.get("text") or "").strip()
        else:
            href = str(item).strip()
            text = ""
        if href.lower().startswith(("http://", "https://")):
            url_entries.setdefault(href, text)

    for raw_url in re.findall(r"https?://[^\s<>\"'\)\]]+", body_text or "", re.IGNORECASE):
        cleaned_url = raw_url.rstrip(".,;:!?")
        url_entries.setdefault(cleaned_url, "")

    if not url_entries:
        return {
            "url_risk": 0.0,
            "url_count": 0,
            "critical_indicators": [],
            "suspicious_urls": [],
        }

    scored = [
        _score_single_url(url, anchor_text, from_domain)
        for url, anchor_text in url_entries.items()
    ]
    suspicious = [item for item in scored if item["score"] >= 0.30 or item["indicators"]]

    max_score = max(item["score"] for item in scored)
    if len(suspicious) > 1:
        url_risk = min(1.0, max_score + 0.05 * min(3, len(suspicious) - 1))
    else:
        url_risk = max_score

    critical_indicators: List[str] = []
    seen_ind = set()
    for item in sorted(suspicious, key=lambda x: x["score"], reverse=True):
        for ind in item["indicators"]:
            if ind not in seen_ind:
                seen_ind.add(ind)
                critical_indicators.append(ind)

    return {
        "url_risk": round(url_risk, 4),
        "url_count": len(url_entries),
        "critical_indicators": critical_indicators[:5],
        "suspicious_urls": [
            {"url": s["url"], "score": s["score"], "indicators": s["indicators"]}
            for s in sorted(suspicious, key=lambda x: x["score"], reverse=True)[:5]
        ],
    }


def get_attack_intent_info(label: Optional[str]) -> Dict[str, str]:
    """Return attack intent, enterprise impact, and severity metadata for a label."""
    key = (label or "").lower().strip()
    return ATTACK_INTENT_METADATA.get(
        key,
        {
            "attack_intent": label or "Unknown",
            "enterprise_impact": "Potential security threat",
            "severity": "Medium",
        },
    )
