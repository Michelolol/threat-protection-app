# ==============================================================================
# IMPORTS & THREAT / CATEGORIZATION CONSTANTS
# Baseline blacklists, phishing/scam indicators, suspicious hosts, and topic terms.
# ==============================================================================
from datetime import datetime, timezone
from urllib.parse import urlparse


BLACKLISTED_SENDERS = {
    "security-alert@paypa1-verify-security.com",
}

BLACKLISTED_DOMAINS = {
    "paypa1-verify-security.com",
    "claim-prize-drop.example.net",
}

URGENT_KEYWORDS = [
    "urgent",
    "immediately",
    "24 hours",
    "suspended",
    "restricted",
    "verify your password",
    "claim code",
]

SHORT_OR_SUSPICIOUS_HOSTS = {
    "bit.ly",
    "claim-prize-drop.example.net",
    "track-parcel-check.example.com",
}

CATEGORY_KEYWORDS = {
    "School": ["cs-487", "lecture", "assignment", "lab", "university", "homework", "exam"],
    "Job": ["sprint", "standup", "roadmap", "client a", "meeting", "project", "invoice"],
    "Finances": ["401k", "bank", "statement", "card charge", "balance", "payment"],
    "Personal": ["dinner", "tonight", "friend", "family", "mom", "weekend"],
}


# ==============================================================================
# URL & CATEGORY CLASSIFICATION HELPERS
# Extracts hostnames safely and assigns safe messages to user categories.
# ==============================================================================
def _extract_host(url: str) -> str:
    try:
        parsed = urlparse(url if "://" in url else f"http://{url}")
        return (parsed.hostname or "").lower()
    except Exception:
        return ""


def determine_category(message_data: dict, user_preferences: dict) -> str:
    sender = (message_data.get("sender") or "").lower()
    subject = (message_data.get("subject") or "").lower()
    body = (message_data.get("body") or "").lower()
    combined_text = f"{subject} {body}".strip()

    # 1. Explicit user category rules take priority
    for rule in user_preferences.get("category_rules", []):
        keyword = (rule.get("keyword") or "").lower()
        target = rule.get("target_category")
        if keyword and target and (keyword in sender or keyword in combined_text):
            return target

    # 2. Keyword/entity scoring across categories
    scores = {cat: 0 for cat in ["School", "Job", "Finances", "Personal"]}
    for cat, keywords in CATEGORY_KEYWORDS.items():
        for kw in keywords:
            if kw in combined_text or kw in sender:
                scores[cat] += 1

    best_category = max(scores, key=scores.get)
    if scores[best_category] > 0:
        return best_category

    return user_preferences.get("default_category", "Personal")


# ==============================================================================
# INCOMING MESSAGE PIPELINE & RISK COMPUTATION
# Normalizes raw messages, handles simulated exceptions, runs fast-fail blacklist
# checks, computes an additive risk score with per-sender feedback adjustments,
# and routes messages to INBOX, SECURITY_REVIEW, or QUARANTINED.
# ==============================================================================
def process_incoming_message(raw_message: dict, user: dict) -> dict:
    prefs = user.get("preferences", {})
    weights = prefs.get("model_weights", {})
    threat_threshold = prefs.get("threat_threshold", 0.65)
    review_threshold = prefs.get("review_threshold", 0.35)

    msg = {
        "message_id": raw_message.get("message_id", "msg_unknown"),
        "user_id": raw_message.get("user_id", user.get("user_id", "usr_unknown")),
        "source_platform": raw_message.get("source_platform", "email"),
        "sender": raw_message.get("sender", "unknown"),
        "subject": raw_message.get("subject", ""),
        "body": raw_message.get("body", ""),
        "links": raw_message.get("links", []),
        "attachments": raw_message.get("attachments", []),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "status": "INBOX",
        "threat_level": "LOW",
        "risk_score": 0.0,
        "category": None,
        "explanation": "",
        "alert": None,
    }

    sim_error = raw_message.get("simulate_error")

    # --------------------------------------------------------------------------
    # EXCEPTION HANDLING PATHS
    # Fail-safe handling for platform auth and sync errors before normal scoring:
    # - AuthenticationRevokedException: marks source/account INACTIVE (401/OAuth)
    #   and raises a re-authentication alert without normal threat scoring.
    # - NetworkTimeoutException: fails closed into SECURITY_REVIEW with a 0.50
    #   mid-range risk score and sync alert rather than dropping/trusting data.
    # - UnsupportedMediaException: handled below as a partial scan (+0.20 risk)
    #   and forced into at least SECURITY_REVIEW so unverified files aren't
    #   silently waved into the inbox.
    # --------------------------------------------------------------------------
    if sim_error == "AuthenticationRevokedException":
        msg["status"] = "INACTIVE"
        msg["threat_level"] = "WARNING"
        msg["explanation"] = "Platform OAuth token expired or revoked (401). Ingestion halted."
        msg["alert"] = f"Re-authentication required for {msg['source_platform']}."
        return msg

    if sim_error == "NetworkTimeoutException":
        msg["status"] = "SECURITY_REVIEW"
        msg["threat_level"] = "HIGH"
        msg["risk_score"] = 0.50
        msg["explanation"] = "NetworkTimeoutException after 3 retries. Routed safely to review."
        msg["alert"] = f"Temporary sync issue with {msg['source_platform']} external service."
        return msg

    # --------------------------------------------------------------------------
    # BASELINE DETERMINISTIC BLACKLIST (FAST-FAIL)
    # Exact sender/domain or link-host matches against known malicious indicators
    # bypass probabilistic scoring and immediately quarantine at 0.99 risk.
    # --------------------------------------------------------------------------
    sender_lower = msg["sender"].lower()
    links_str = [str(link).strip() for link in msg["links"]]
    hosts = [_extract_host(link) for link in links_str]

    is_blacklisted = (
        sender_lower in BLACKLISTED_SENDERS
        or any(sender_lower.endswith(f"@{d}") or sender_lower.endswith(f".{d}") for d in BLACKLISTED_DOMAINS)
        or any(h in BLACKLISTED_DOMAINS or any(h.endswith(f".{d}") for d in BLACKLISTED_DOMAINS) for h in hosts if h)
    )

    if is_blacklisted:
        msg["status"] = "QUARANTINED"
        msg["threat_level"] = "CRITICAL"
        msg["risk_score"] = 0.99
        msg["explanation"] = "Matched known malicious sender/domain on baseline blacklist."
        msg["alert"] = f"Blocked high-risk message from {msg['sender']}."
        return msg

    # --------------------------------------------------------------------------
    # RISK SCORE CALCULATION & THRESHOLD ROUTING
    # Starts at 0.0 and accumulates weighted indicator points for each risk
    # signal present (urgent phrasing, unfamiliar/unverified sender patterns,
    # suspicious/shortened/plain-HTTP links, and unverified attachments or
    # UnsupportedMediaException partial scans). After summing signal weights,
    # adds any user-specific sender_adjustments offset (from past SAFE/THREAT
    # feedback), clamps the result to [0.0, 1.0], and rounds to 2 decimals.
    # Routing: score >= threat_threshold -> QUARANTINED; score >= review_threshold
    # or partial_scan -> SECURITY_REVIEW; otherwise -> INBOX + categorize.
    # --------------------------------------------------------------------------
    text_blob = f"{msg['subject']} {msg['body']}".lower()
    reasons = []
    score = 0.0

    if any(kw in text_blob for kw in URGENT_KEYWORDS):
        score += float(weights.get("urgent_language", 0.25))
        reasons.append("Urgent or credential-pressuring language")

    if msg["sender"].startswith("+1-555") or msg["sender"].startswith("@promo") or "unknown" in sender_lower:
        score += float(weights.get("unknown_sender", 0.20))
        reasons.append("Unfamiliar or unverified sender")

    has_suspicious_link = (
        any(h in SHORT_OR_SUSPICIOUS_HOSTS or any(h.endswith(f".{s}") for s in SHORT_OR_SUSPICIOUS_HOSTS) for h in hosts if h)
        or any(link.lower().startswith("http://") for link in links_str)
    )
    if has_suspicious_link:
        score += float(weights.get("suspicious_link", 0.35))
        reasons.append("Unrecognized or unencrypted link")

    partial_scan = sim_error == "UnsupportedMediaException" or bool(msg["attachments"])
    if partial_scan:
        score += 0.20
        reasons.append("Partial Scan - Use Caution: attachment could not be deeply verified")

    sender_adj = float(weights.get("sender_adjustments", {}).get(sender_lower, 0.0))
    score = max(0.0, min(1.0, round(score + sender_adj, 2)))
    msg["risk_score"] = score

    if score >= threat_threshold:
        msg["status"] = "QUARANTINED"
        msg["threat_level"] = "CRITICAL"
        msg["explanation"] = "; ".join(reasons) if reasons else "High threat risk score."
        msg["alert"] = f"Quarantined high-risk message from {msg['sender']}."
    elif score >= review_threshold or partial_scan:
        msg["status"] = "SECURITY_REVIEW"
        msg["threat_level"] = "HIGH"
        msg["explanation"] = "; ".join(reasons) if reasons else "Moderate risk indicators detected."
    else:
        msg["status"] = "INBOX"
        msg["threat_level"] = "LOW"
        msg["category"] = determine_category(msg, prefs)
        msg["explanation"] = "No significant threat indicators detected."

    return msg


# ==============================================================================
# ADAPTIVE USER FEEDBACK PROCESSING
# Adjusts per-sender risk offsets (-0.30 for SAFE, +0.40 for THREAT) and
# transitions the reviewed message between INBOX and QUARANTINED.
# ==============================================================================
def process_user_feedback(message: dict, decision: str, user: dict) -> dict:
    prefs = user.setdefault("preferences", {})
    weights = prefs.setdefault("model_weights", {})
    adjustments = weights.setdefault("sender_adjustments", {})
    sender_key = (message.get("sender") or "").lower()

    if decision == "SAFE":
        adjustments[sender_key] = round(adjustments.get(sender_key, 0.0) - 0.30, 2)
        message["status"] = "INBOX"
        message["threat_level"] = "LOW"
        message["category"] = determine_category(message, prefs)
        message["explanation"] = "Marked SAFE by user; sensitivity reduced for this sender."
        message["alert"] = None
    elif decision == "THREAT":
        adjustments[sender_key] = round(adjustments.get(sender_key, 0.0) + 0.40, 2)
        message["status"] = "QUARANTINED"
        message["threat_level"] = "CRITICAL"
        message["explanation"] = "Confirmed as THREAT by user; sensitivity increased for this sender."
        message["alert"] = f"Quarantined high-risk message from {message.get('sender', 'unknown')}."

    return message