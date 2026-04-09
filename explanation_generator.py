# modules/explanation_generator.py
# Rule 6: Explanation Generator
# Converts raw flags into a structured, user-friendly explanation report.


CLASSIFICATION_DESCRIPTIONS = {
    "phishing": {
        "title": "⚠️ Phishing Detected",
        "summary": (
            "This email shows multiple strong indicators of a phishing attack. "
            "It is very likely designed to steal your personal information, credentials, or money. "
            "Do NOT click any links, download attachments, or reply with personal information. "
            "Report this email to your IT department or email provider and delete it immediately."
        ),
        "advice": [
            "Do not click any links or buttons in this email.",
            "Do not download any attachments.",
            "Do not reply or provide any personal information.",
            "Report the email as phishing through your email client.",
            "If you already clicked a link, change your passwords immediately and monitor your accounts.",
        ]
    },
    "suspicious": {
        "title": "🔍 Suspicious Email",
        "summary": (
            "This email has characteristics commonly associated with phishing or spam. "
            "While it may not be definitively malicious, you should treat it with caution. "
            "Verify the sender's identity through an official channel before taking any action."
        ),
        "advice": [
            "Do not act on urgency — take your time to verify the request.",
            "Contact the sender organization directly using contact info from their official website.",
            "Hover over links before clicking to check where they actually lead.",
            "If in doubt, do not click links or provide information — delete the email.",
        ]
    },
    "safe": {
        "title": "✅ Appears Safe",
        "summary": (
            "No significant phishing indicators were detected in this email. "
            "However, no automated tool is 100% accurate. Always use your judgment — "
            "if something feels off, trust your instincts and verify before acting."
        ),
        "advice": [
            "Continue to be cautious with any email asking for personal information.",
            "Always verify unexpected requests even from known senders.",
            "Keep your email security settings and spam filters up to date.",
        ]
    }
}


def generate_explanation(analysis_result):
    """
    Build a complete explanation report from the detection engine's output.
    Returns an enriched result dict ready for rendering in the UI.
    """
    classification = analysis_result["classification"]
    flags = analysis_result["flags"]
    score = analysis_result["risk_score"]
    parsed = analysis_result["parsed"]

    description = CLASSIFICATION_DESCRIPTIONS[classification]

    # Group flags by category for display
    categorized_flags = {
        "Sender Analysis": [],
        "URL Analysis": [],
        "Language Analysis": [],
    }

    for flag in flags:
        rule = flag["rule"]
        if "Rule 3" in rule:
            categorized_flags["Sender Analysis"].append(flag)
        elif "Rule 4" in rule:
            categorized_flags["URL Analysis"].append(flag)
        elif "Rule 5" in rule:
            categorized_flags["Language Analysis"].append(flag)

    # Remove empty categories
    categorized_flags = {k: v for k, v in categorized_flags.items() if v}

    return {
        "classification": classification,
        "risk_score": score,
        "title": description["title"],
        "summary": description["summary"],
        "advice": description["advice"],
        "flags": flags,
        "categorized_flags": categorized_flags,
        "flag_count": len(flags),
        "sender": parsed.get("sender", "Not detected"),
        "subject": parsed.get("subject", "Not detected"),
        "rules_triggered": [f["rule"].split(" — ")[0] for f in flags],
    }
