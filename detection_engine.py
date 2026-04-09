# modules/detection_engine.py
# Rule 3: Detection Engine
# Orchestrates all analyzers and aggregates results into a unified risk assessment.

from modules.url_analyzer import analyze_urls
from modules.language_analyzer import analyze_language
from modules.sender_analyzer import analyze_sender


# Risk scoring weights per rule category
RULE_WEIGHTS = {
    "Rule 3a": 3,  # Sender domain mismatch — high risk
    "Rule 3b": 3,  # Lookalike domain
    "Rule 3c": 2,  # Brand via free email
    "Rule 3d": 1,  # Missing display name
    "Rule 4a": 3,  # IP address URL
    "Rule 4b": 2,  # Suspicious TLD
    "Rule 4c": 2,  # Excessive subdomains
    "Rule 4d": 3,  # Brand impersonation in URL
    "Rule 4e": 1,  # Long URL
    "Rule 5a": 2,  # Urgency language
    "Rule 5b": 3,  # Threatening language
    "Rule 5c": 3,  # Sensitive info request
    "Rule 5d": 1,  # Generic greeting
    "Rule 5e": 1,  # Spelling errors
    "Rule 5f": 1,  # Grammar anomalies
}

# Thresholds for classification
PHISHING_THRESHOLD = 6
SUSPICIOUS_THRESHOLD = 2


def calculate_risk_score(flags):
    """Calculate a total risk score based on triggered rules and their weights."""
    score = 0
    for flag in flags:
        rule_key = flag["rule"].split(" — ")[0].strip()  # e.g. "Rule 3a"
        score += RULE_WEIGHTS.get(rule_key, 1)
    return score


def classify(score, flags):
    """
    Classify the email based on risk score.
    Returns: 'phishing', 'suspicious', or 'safe'
    """
    if score >= PHISHING_THRESHOLD:
        return "phishing"
    elif score >= SUSPICIOUS_THRESHOLD:
        return "suspicious"
    else:
        return "safe"


def run_analysis(parsed_email):
    """
    Main entry point for the detection engine.
    Runs all analyzer modules and returns a complete result dict.
    """
    sender = parsed_email.get("sender", "")
    subject = parsed_email.get("subject", "")
    body = parsed_email.get("body", "")
    raw = parsed_email.get("raw", "")

    all_flags = []

    # Run each analyzer module (Rules 3, 4, 5)
    all_flags.extend(analyze_sender(sender))
    all_flags.extend(analyze_urls(raw))
    all_flags.extend(analyze_language(body, subject))

    # Deduplicate flags by rule ID
    seen_rules = set()
    unique_flags = []
    for flag in all_flags:
        rule_id = flag["rule"].split(" — ")[0]
        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            unique_flags.append(flag)

    # Score and classify
    score = calculate_risk_score(unique_flags)
    classification = classify(score, unique_flags)

    return {
        "classification": classification,
        "risk_score": score,
        "flags": unique_flags,
        "flag_count": len(unique_flags),
        "parsed": parsed_email,
    }
