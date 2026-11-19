from flask import Blueprint, jsonify, render_template, request

from app.engines.url_detector import analyze_url
from app.engines.email_analyzer import analyze_email
from app.engines.website_analyzer import analyze_website

main = Blueprint("main", __name__)


@main.route("/", methods=["GET"])
def dashboard():
    return render_template("index.html")


@main.route("/health", methods=["GET"])
def health_check():
    return jsonify({
        "application": "PhishGuard",
        "status": "operational",
        "message": "PhishGuard application is running."
    }), 200


@main.route("/url-scanner", methods=["GET", "POST"])
def url_scanner():

    result = None
    submitted_url = ""
    error = None

    if request.method == "POST":

        submitted_url = request.form.get("url", "").strip()

        if not submitted_url:
            error = "Please enter a URL to analyse."

        elif len(submitted_url) > 2048:
            error = "The submitted URL exceeds the maximum length."

        else:
            result = analyze_url(submitted_url)

    return render_template(
        "url_scanner.html",
        result=result,
        submitted_url=submitted_url,
        error=error
    )
@main.route("/email-analyzer", methods=["GET", "POST"])
def email_analyzer():

    result = None
    error = None

    sender = ""
    reply_to = ""
    subject = ""
    body = ""

    if request.method == "POST":

        sender = request.form.get("sender", "").strip()
        reply_to = request.form.get("reply_to", "").strip()
        subject = request.form.get("subject", "").strip()
        body = request.form.get("body", "").strip()

        if not sender or not body:
            error = "Sender address and email body are required."

        elif len(sender) > 320 or len(reply_to) > 320:
            error = "Email address exceeds the maximum permitted length."

        elif len(subject) > 500:
            error = "Email subject is too long."

        elif len(body) > 20000:
            error = "Email body exceeds the 20,000-character limit."

        else:
            result = analyze_email(
                sender=sender,
                subject=subject,
                body=body,
                reply_to=reply_to or None
            )

    return render_template(
        "email_analyzer.html",
        result=result,
        error=error,
        sender=sender,
        reply_to=reply_to,
        subject=subject,
        body=body
    )
@main.route("/website-analyzer", methods=["GET", "POST"])
def website_analyzer():

    result = None
    error = None
    submitted_url = ""

    if request.method == "POST":

        submitted_url = request.form.get("url", "").strip()

        if not submitted_url:
            error = "Please enter a website URL to analyse."

        elif len(submitted_url) > 2048:
            error = "The submitted URL exceeds the maximum length."

        else:
            result = analyze_website(submitted_url)

    return render_template(
        "website_analyzer.html",
        result=result,
        error=error,
        submitted_url=submitted_url
    )