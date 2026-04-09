# modules/email_parser.py
# Rule 2: Email Parsing Module
# Converts raw email input into structured, analyzable components.

import re


def parse_email(raw_input):
    """
    Parse raw email text (pasted by user) into structured fields.
    Attempts to extract: sender, subject, body, and embedded URLs.

    Returns a dict with keys: sender, subject, body, urls
    """
    sender = ""
    subject = ""
    body_lines = []
    in_body = False

    lines = raw_input.strip().split('\n')

    for i, line in enumerate(lines):
        stripped = line.strip()

        # Try to detect header-style lines at the top
        if not in_body:
            from_match = re.match(r'^from\s*:\s*(.+)', stripped, re.IGNORECASE)
            subject_match = re.match(r'^subject\s*:\s*(.+)', stripped, re.IGNORECASE)
            to_match = re.match(r'^to\s*:\s*(.+)', stripped, re.IGNORECASE)

            if from_match:
                sender = from_match.group(1).strip()
                continue
            elif subject_match:
                subject = subject_match.group(1).strip()
                continue
            elif to_match:
                continue  # Skip the To line
            elif stripped == "" and (sender or subject):
                # Blank line after headers = start of body
                in_body = True
                continue
            else:
                # No header detected — treat everything as body
                in_body = True
                body_lines.append(line)
        else:
            body_lines.append(line)

    body = '\n'.join(body_lines).strip()

    # Extract URLs from the full text
    url_pattern = re.compile(r'https?://[^\s<>"\']+', re.IGNORECASE)
    urls = url_pattern.findall(raw_input)

    return {
        "sender": sender,
        "subject": subject,
        "body": body,
        "urls": urls,
        "raw": raw_input
    }


def validate_input(parsed):
    """
    Basic validation to ensure there's enough content to analyze.
    Returns (is_valid: bool, error_message: str)
    """
    body = parsed.get("body", "").strip()
    raw = parsed.get("raw", "").strip()

    if len(raw) < 20:
        return False, "The input is too short to analyze. Please paste the full email content."

    if len(body) < 10 and not parsed.get("subject"):
        return False, "Could not find enough email content. Make sure to include the email body."

    return True, ""
