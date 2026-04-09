# modules/url_analyzer.py
# Rule 4: URL Analysis Component
# Scans all URLs extracted from the email for high-risk features.

import re

# Patterns that indicate suspicious URLs
SUSPICIOUS_TLD = re.compile(r'\.(xyz|top|click|tk|ml|ga|cf|gq|loan|win|bid|work|accountant)(\b|/)', re.IGNORECASE)
IP_ADDRESS_URL = re.compile(r'https?://(\d{1,3}\.){3}\d{1,3}')
EXCESSIVE_SUBDOMAINS = re.compile(r'https?://([a-zA-Z0-9\-]+\.){4,}')
URL_PATTERN = re.compile(r'https?://[^\s<>"\']+', re.IGNORECASE)
MISLEADING_BRAND = re.compile(r'(paypal|amazon|google|apple|microsoft|netflix|bank|irs|ebay|facebook)', re.IGNORECASE)
LONG_URL = 75  # URLs longer than this are suspicious


def extract_urls(text):
    """Extract all URLs from the given email text."""
    return URL_PATTERN.findall(text)


def analyze_urls(email_text):
    """
    Analyze all URLs found in the email.
    Returns a list of triggered flags with explanations.
    """
    flags = []
    urls = extract_urls(email_text)

    if not urls:
        return flags

    for url in urls:
        # Check for IP address used instead of domain name
        if IP_ADDRESS_URL.match(url):
            flags.append({
                "rule": "Rule 4a — IP Address URL",
                "evidence": url,
                "explanation": (
                    "This email contains a link using a raw IP address (e.g., http://192.168.1.1/...) "
                    "instead of a proper domain name. Legitimate companies always use recognizable "
                    "domain names. Attackers use IP addresses to hide the true destination of a link."
                )
            })

        # Check for suspicious top-level domains
        if SUSPICIOUS_TLD.search(url):
            flags.append({
                "rule": "Rule 4b — Suspicious Domain Extension",
                "evidence": url,
                "explanation": (
                    "This link uses a domain extension commonly associated with phishing and scam websites "
                    "(.xyz, .tk, .click, etc.). These domains are cheap or free to register, making them "
                    "popular with attackers who frequently change domains to avoid detection."
                )
            })

        # Check for excessive subdomains (e.g., login.paypal.com.attacker.com)
        if EXCESSIVE_SUBDOMAINS.search(url):
            flags.append({
                "rule": "Rule 4c — Excessive Subdomains",
                "evidence": url,
                "explanation": (
                    "This URL contains an unusual number of subdomains. Attackers use this technique to "
                    "make a fake URL look like it belongs to a trusted brand — for example, "
                    "'paypal.com.login.attacker.com' looks like PayPal but actually leads to attacker.com."
                )
            })

        # Check for known brand names in suspicious-looking URLs
        brand_match = MISLEADING_BRAND.search(url)
        if brand_match:
            domain_part = re.search(r'https?://([^/]+)', url)
            if domain_part:
                domain = domain_part.group(1).lower()
                brand = brand_match.group(1).lower()
                # Only flag if the brand name appears in a subdomain or path, not as the main domain
                if not domain.endswith(f"{brand}.com") and not domain.endswith(f"{brand}.org"):
                    flags.append({
                        "rule": "Rule 4d — Brand Impersonation in URL",
                        "evidence": url,
                        "explanation": (
                            f"This link includes the name '{brand_match.group(1)}' but does not point to "
                            f"that company's official website. This is a classic phishing technique where "
                            f"attackers place a trusted brand name inside a fake URL to deceive recipients."
                        )
                    })

        # Check for unusually long URLs
        if len(url) > LONG_URL:
            flags.append({
                "rule": "Rule 4e — Unusually Long URL",
                "evidence": url[:80] + "..." if len(url) > 80 else url,
                "explanation": (
                    "This URL is unusually long. Phishing URLs are often padded with extra characters or "
                    "parameters to obscure the true destination, making it difficult for the recipient to "
                    "identify where the link actually leads."
                )
            })

    return flags
