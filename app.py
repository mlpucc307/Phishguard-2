# app.py
# Rule 1 (Input Module) + Rule 7 (Output Interface)
# Main Flask application — handles user input and renders results.

from flask import Flask, render_template, request, jsonify
from modules.email_parser import parse_email, validate_input
from modules.detection_engine import run_analysis
from modules.explanation_generator import generate_explanation

app = Flask(__name__)


@app.route('/')
def index():
    """Render the main analyzer input page."""
    return render_template('index.html')


@app.route('/analyze', methods=['POST'])
def analyze():
    """
    POST endpoint: accepts raw email text, runs full analysis pipeline,
    and returns JSON result for the frontend to render.
    """
    data = request.get_json()
    raw_email = data.get('email_text', '').strip()

    # Rule 1: Input validation
    parsed = parse_email(raw_email)
    is_valid, error_msg = validate_input(parsed)

    if not is_valid:
        return jsonify({"error": error_msg}), 400

    # Rule 2 already done (parsing). Run Rules 3-5 via detection engine.
    analysis_result = run_analysis(parsed)

    # Rule 6: Generate structured explanations
    explanation = generate_explanation(analysis_result)

    return jsonify(explanation)


@app.route('/sample/<sample_type>')
def get_sample(sample_type):
    """Return sample emails for demo purposes."""
    samples = {
        "phishing": """From: PayPal Support <security@paypa1-alerts.xyz>
Subject: URGENT: Your Account Has Been Suspended — Action Required Within 24 Hours

Dear Customer,

We have detected unauthorized access to your PayPal acount. Your account has been suspended immediately for your protection.

You must verify your identity immediatly or your account will be permanently closed.

Please click the link below to restore access and confirm your password, credit card number, and social security number:

http://192.168.50.22/paypal-verify/restore-account?token=abc123xyzlongtokenstring999

Failure to comply within 24 hours will result in legal action and your account will be terminated.

PayPal Security Team""",

        "suspicious": """From: Amazon Deals <deals@amazon-offers-newsletter.com>
Subject: Your Amazon order needs confirmation

Hello valued member,

We noticed an issue with your recent Amazon order. Please verify your account details to ensure delivery is not delayed.

Click here to confirm: https://amazon-order-confirm.xyz/verify?id=usr991234

Thank you,
Amazon Customer Service""",

        "safe": """From: John Smith <john.smith@company.com>
Subject: Team meeting tomorrow at 3pm

Hi Sarah,

Just a reminder that we have our weekly team sync tomorrow at 3pm in Conference Room B.

Agenda items:
- Q1 project updates
- Budget review
- New hire introductions

Let me know if you have anything to add to the agenda.

Best,
John"""
    }

    email_text = samples.get(sample_type, "")
    if not email_text:
        return jsonify({"error": "Unknown sample type"}), 404

    return jsonify({"email_text": email_text})


if __name__ == '__main__':
    app.run(debug=True, port=5000)
