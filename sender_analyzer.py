# modules/sender_analyzer.py
# Rule 4 (supplemental): Sender Mismatch / Spoofing Detection
# Checks for mismatches between the display name and actual sender address.

import re

# Known legitimate domains for major brands (used to detect spoofing)
TRUSTED_BRANDS = {
    'paypal': ['paypal.com'],
    'amazon': ['amazon.com', 'amazon.co.uk'],
    'google': ['google.com', 'gmail.com', 'googlemail.com'],
    'apple': ['apple.com', 'icloud.com'],
    'microsoft': ['microsoft.com', 'outlook.com', 'hotmail.com', 'live.com'],
    'netflix': ['netflix.com'],
    'facebook': ['facebook.com', 'fb.com'],
    'irs': ['irs.gov'],
    'bank of america': ['bankofamerica.com'],
    'chase': ['chase.com'],
    'wells fargo': ['wellsfargo.com'],
}

FREE_EMAIL_PROVIDERS = ['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'aol.com', 'mail.com']

LOOKALIKE_PATTERNS = [
    (r'paypa1', 'PayPal'),
    (r'amaz0n', 'Amazon'),
    (r'g00gle', 'Google'),
    (r'micros0ft', 'Microsoft'),
    (r'app1e', 'Apple'),
    (r'netf1ix', 'Netflix'),
    (r'rn(?=[a-z])', 'rn → m substitution'),  # "rn" can look like "m"
]


def extract_sender_info(sender_raw):
    """
    Parse a sender field like 'PayPal Support <support@paypa1.com>'
    Returns (display_name, email_address, domain)
    """
    match = re.match(r'^(.*?)\s*<([^>]+)>', sender_raw.strip())
    if match:
        display_name = match.group(1).strip().strip('"')
        email = match.group(2).strip()
    else:
        display_name = ""
        email = sender_raw.strip()

    domain_match = re.search(r'@([\w.\-]+)$', email)
    domain = domain_match.group(1).lower() if domain_match else ""
    return display_name, email, domain


def analyze_sender(sender_raw):
    """
    Analyze the From field for spoofing and mismatch indicators.
    Returns a list of triggered flags with explanations.
    """
    flags = []

    if not sender_raw or sender_raw.strip() == "":
        return flags

    display_name, email, domain = extract_sender_info(sender_raw)

    # --- Check for brand impersonation via display name vs domain ---
    for brand, legit_domains in TRUSTED_BRANDS.items():
        if brand in display_name.lower() or brand in email.lower():
            if domain and not any(domain == d or domain.endswith('.' + d) for d in legit_domains):
                flags.append({
                    "rule": "Rule 3a — Sender Domain Mismatch",
                    "evidence": f"Display name: '{display_name}' | Actual domain: '{domain}'",
                    "explanation": (
                        f"The email claims to be from '{display_name}' but the actual sending domain "
                        f"'{domain}' does not match {brand.title()}'s official domain(s) "
                        f"({', '.join(legit_domains)}). This is a classic spoofing technique where "
                        f"attackers disguise the sender display name while using a fake domain."
                    )
                })

    # --- Check for lookalike domain characters (e.g., paypa1.com) ---
    for pattern, brand_name in LOOKALIKE_PATTERNS:
        if re.search(pattern, domain, re.IGNORECASE):
            flags.append({
                "rule": "Rule 3b — Lookalike Domain",
                "evidence": f"Suspicious domain: '{domain}'",
                "explanation": (
                    f"The sender's domain '{domain}' uses characters that visually resemble a trusted "
                    f"brand (possible {brand_name} impersonation). For example, the number '1' replacing "
                    f"the letter 'l', or '0' replacing 'o'. This is called a homograph attack."
                )
            })

    # --- Flag if a major brand is being impersonated using a free email service ---
    if display_name and domain in FREE_EMAIL_PROVIDERS:
        for brand in TRUSTED_BRANDS:
            if brand in display_name.lower():
                flags.append({
                    "rule": "Rule 3c — Brand via Free Email Provider",
                    "evidence": f"'{display_name}' sending from '{email}'",
                    "explanation": (
                        f"This email claims to be from '{display_name}' but was sent using a free "
                        f"consumer email service ({domain}). Legitimate organizations like "
                        f"{display_name} always send official communications from their own domain, "
                        f"never from Gmail, Yahoo, or similar providers."
                    )
                })

    # --- Flag completely missing or blank display name with suspicious domain ---
    if not display_name and domain and domain not in FREE_EMAIL_PROVIDERS:
        flags.append({
            "rule": "Rule 3d — Missing Display Name",
            "evidence": f"Sender email only: '{email}'",
            "explanation": (
                "The sender has no display name — only a raw email address is shown. While not always "
                "malicious, legitimate organizations typically set a professional display name. "
                "This combined with other indicators may suggest an automated phishing campaign."
            )
        })

    return flags
