# modules/language_analyzer.py
# Rule 5: Language Pattern Analyzer
# Detects urgency, threats, sensitive info requests, and grammar anomalies.

import re

# --- Urgency & Threat Patterns ---
URGENCY_PHRASES = [
    r'\burgent(ly)?\b', r'\bimmediately\b', r'\bact now\b', r'\baction required\b',
    r'\bwithin 24 hours?\b', r'\bwithin 48 hours?\b', r'\bdeadline\b', r'\bexpires?\b',
    r'\blimited time\b', r'\bfinal notice\b', r'\blast chance\b', r'\bdo not delay\b',
    r'\bresponse required\b', r'\btime.sensitive\b', r'\bas soon as possible\b',
    r'\byour account (will be|has been) (suspended|closed|locked|deactivated)\b',
    r'\bfailure to (comply|respond|verify)\b',
]

THREAT_PHRASES = [
    r'\byour account (will be|has been) (terminated|suspended|disabled|locked)\b',
    r'\blegal action\b', r'\blaw enforcement\b', r'\bcriminal (charges?|prosecution)\b',
    r'\bwarrant\b', r'\bpenalty\b', r'\bfine\b', r'\barrest\b',
    r'\byou (will|may) (be held|face)\b', r'\bunauthorized access\b',
]

# --- Sensitive Information Requests ---
SENSITIVE_REQUESTS = [
    r'\b(enter|provide|confirm|verify|update|submit).{0,30}(password|pin|ssn|social security)\b',
    r'\b(credit|debit).card.number\b', r'\bcvv\b', r'\bbank account\b',
    r'\bsocial security\b', r'\bdate of birth\b', r'\bmother\'?s maiden name\b',
    r'\bpassword\b', r'\bpin\b', r'\bsecret (question|answer)\b',
    r'\bverify your (account|identity|information|details)\b',
    r'\bclick (here|below|the link) to (verify|confirm|update)\b',
]

# --- Generic Greetings ---
GENERIC_GREETINGS = [
    r'^dear (customer|user|member|account holder|client|valued customer)',
    r'^hello (customer|user|member)',
    r'^dear (sir|madam|sir or madam)',
    r'^to whom it may concern',
    r'^attention:?\s*(customer|user|member|account holder)',
    r'^greetings,?\s*$',
]

# --- Spelling/Grammar Anomaly Indicators ---
GRAMMAR_PATTERNS = [
    r'\b(kindly|revert back|do the needful|irregardless|theirselves|yourselves please)\b',
    r'\bplease to\b',
    r'\byour (a|an)\b',
    r'\bwe are (wanting|needing)\b',
    r'\bfor to\b',
]

# Common misspellings used in phishing
MISSPELLINGS = {
    'recieve': 'receive', 'acccount': 'account', 'infomation': 'information',
    'verifiy': 'verify', 'suspisious': 'suspicious', 'immediatly': 'immediately',
    'acount': 'account', 'pasword': 'password', 'securty': 'security',
    'bankk': 'bank', 'updaet': 'update', 'confrim': 'confirm',
}


def _search_patterns(text, patterns, flags=re.IGNORECASE):
    """Return list of matched pattern strings from text."""
    matches = []
    for pattern in patterns:
        match = re.search(pattern, text, flags)
        if match:
            matches.append(match.group(0).strip())
    return matches


def analyze_language(email_text, subject=""):
    """
    Analyze the email text for manipulative language patterns.
    Returns a list of triggered flags with explanations.
    """
    flags = []
    full_text = f"{subject} {email_text}".lower()
    lines = email_text.lower().strip().split('\n')
    first_line = lines[0].strip() if lines else ""

    # --- Check urgency language ---
    urgency_matches = _search_patterns(full_text, URGENCY_PHRASES)
    if urgency_matches:
        flags.append({
            "rule": "Rule 5a — Urgency Language",
            "evidence": f"Found: \"{urgency_matches[0]}\"",
            "explanation": (
                "This email uses urgency-inducing language to pressure you into acting quickly without "
                "thinking critically. Phrases like 'act now', 'within 24 hours', or 'final notice' are "
                "a hallmark of phishing. Legitimate organizations rarely demand immediate action via email."
            )
        })

    # --- Check threat language ---
    threat_matches = _search_patterns(full_text, THREAT_PHRASES)
    if threat_matches:
        flags.append({
            "rule": "Rule 5b — Threatening Language",
            "evidence": f"Found: \"{threat_matches[0]}\"",
            "explanation": (
                "This email uses threatening language such as account suspension, legal action, or "
                "criminal charges. Attackers use fear to override rational thinking. Real companies "
                "and government agencies do not threaten customers through unsolicited emails."
            )
        })

    # --- Check sensitive info requests ---
    sensitive_matches = _search_patterns(full_text, SENSITIVE_REQUESTS)
    if sensitive_matches:
        flags.append({
            "rule": "Rule 5c — Sensitive Information Request",
            "evidence": f"Found: \"{sensitive_matches[0]}\"",
            "explanation": (
                "This email asks for sensitive personal or financial information such as passwords, "
                "PINs, credit card numbers, or Social Security numbers. No legitimate organization "
                "will ever request this kind of information through an email."
            )
        })

    # --- Check generic greetings ---
    generic_matches = _search_patterns(first_line, GENERIC_GREETINGS)
    if generic_matches:
        flags.append({
            "rule": "Rule 5d — Generic Greeting",
            "evidence": f"Found: \"{first_line[:60]}\"",
            "explanation": (
                "This email uses a generic greeting like 'Dear Customer' or 'Dear Member' rather than "
                "your actual name. Legitimate companies that have your account information will typically "
                "address you by name. Generic greetings indicate a mass phishing campaign."
            )
        })

    # --- Check for known misspellings ---
    found_misspellings = []
    words = re.findall(r'\b\w+\b', full_text)
    for word in words:
        if word in MISSPELLINGS:
            found_misspellings.append(f"'{word}' (should be '{MISSPELLINGS[word]}')")

    if found_misspellings:
        flags.append({
            "rule": "Rule 5e — Spelling Errors",
            "evidence": f"Found: {', '.join(found_misspellings[:3])}",
            "explanation": (
                "This email contains spelling mistakes commonly seen in phishing messages. While genuine "
                "emails can have typos, phishing emails often originate from non-native speakers or are "
                "generated rapidly, resulting in characteristic misspellings of common financial and "
                "security terms."
            )
        })

    # --- Check grammar anomaly patterns ---
    grammar_matches = _search_patterns(full_text, GRAMMAR_PATTERNS)
    if grammar_matches:
        flags.append({
            "rule": "Rule 5f — Grammar Anomalies",
            "evidence": f"Found: \"{grammar_matches[0]}\"",
            "explanation": (
                "This email contains unusual phrasing or grammatical constructions not typical of "
                "professional communications. Phrases like 'kindly do the needful' or awkward sentence "
                "structures are common in phishing emails composed by non-native English speakers."
            )
        })

    return flags
