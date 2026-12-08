from flask import Blueprint, jsonify, render_template, request, redirect, url_for, session, flash, current_app

from app.engines.url_detector import analyze_url
from app.engines.email_analyzer import analyze_email
from app.engines.website_analyzer import analyze_website

from app.database import (
    save_analysis,
    get_recent_analyses,
    get_analysis_by_id,
    search_analyses
)
from io import BytesIO
from xml.sax.saxutils import escape

from flask import send_file
from urllib.parse import urlsplit
import hmac
from werkzeug.security import check_password_hash
from app import limiter

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)

main = Blueprint("main", __name__)


# --------------------------------------------------
# AUTHENTICATION
# --------------------------------------------------

@main.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def login():
    if session.get("authenticated") is True:
        return redirect(url_for("main.dashboard"))

    next_url = request.args.get("next", "") if request.method == "GET" else request.form.get("next", "")

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        expected_username = current_app.config.get("AUTH_USERNAME", "")
        password_hash = current_app.config.get("AUTH_PASSWORD_HASH", "")

        username_ok = (
            bool(expected_username)
            and len(username) <= 80
            and hmac.compare_digest(username, expected_username)
        )
        try:
            password_ok = (
                bool(password_hash)
                and len(password) <= 1024
                and check_password_hash(password_hash, password)
            )
        except (ValueError, TypeError):
            password_ok = False

        if username_ok and password_ok:
            session.clear()
            session["authenticated"] = True
            session.permanent = True
            if next_url:
                parsed_next = urlsplit(next_url)
                if (
                    not parsed_next.scheme
                    and not parsed_next.netloc
                    and next_url.startswith("/")
                    and not next_url.startswith("//")
                    and "\\" not in next_url
                ):
                    return redirect(next_url)
            return redirect(url_for("main.dashboard"))

        flash("The username or password is incorrect.")

    return render_template("login.html", next_url=next_url)


@main.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("main.login"))


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

@main.route("/", methods=["GET"])
def dashboard():

    recent_analyses = get_recent_analyses(limit=5)

    return render_template(
        "index.html",
        recent_analyses=recent_analyses
    )


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@main.route("/health", methods=["GET"])
def health_check():

    return jsonify({
        "application": "PhishGuard",
        "status": "operational",
        "message": "PhishGuard application is running."
    }), 200


# --------------------------------------------------
# URL SCANNER
# --------------------------------------------------

@main.route("/url-scanner", methods=["GET", "POST"])
@limiter.limit("30 per hour", methods=["POST"])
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

            if result.get("valid"):
                save_analysis(
                    analysis_type="URL",
                    target=submitted_url,
                    risk_score=result.get("risk_score", 0),
                    risk_level=result.get("risk_level", "Unknown"),
                    findings=result.get("findings", []),
                    details={
                        "hostname": result.get("hostname")
                    }
                )

    return render_template(
        "url_scanner.html",
        result=result,
        submitted_url=submitted_url,
        error=error
    )


# --------------------------------------------------
# EMAIL ANALYZER
# --------------------------------------------------

@main.route("/email-analyzer", methods=["GET", "POST"])
@limiter.limit("30 per hour", methods=["POST"])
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

            save_analysis(
                analysis_type="Email",
                target=sender,
                risk_score=result.get("risk_score", 0),
                risk_level=result.get("risk_level", "Unknown"),
                findings=result.get("findings", []),
                details={
                    "sender_name": result.get("sender_name"),
                    "reply_to": result.get("reply_to"),
                    "subject": result.get("subject"),
                    "embedded_urls": result.get("embedded_urls", [])
                }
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


# --------------------------------------------------
# WEBSITE ANALYZER
# --------------------------------------------------

@main.route("/website-analyzer", methods=["GET", "POST"])
@limiter.limit("30 per hour", methods=["POST"])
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

            if result.get("risk_score") is not None:
                save_analysis(
                    analysis_type="Website",
                    target=submitted_url,
                    risk_score=result.get("risk_score", 0),
                    risk_level=result.get("risk_level", "Unknown"),
                    findings=result.get("findings", []),
                    details={
                        "hostname": result.get("hostname"),
                        "title": result.get("title"),
                        "forms_found": result.get("forms_found", 0),
                        "password_forms_found": result.get(
                            "password_forms_found", 0
                        ),
                        "external_links_found": result.get(
                            "external_links_found", 0
                        )
                    }
                )

    return render_template(
        "website_analyzer.html",
        result=result,
        error=error,
        submitted_url=submitted_url
    )


# --------------------------------------------------
# ANALYSIS HISTORY
# --------------------------------------------------

@main.route("/history", methods=["GET"])
def analysis_history():

    search_term = request.args.get("search", "").strip()
    analysis_type = request.args.get("type", "").strip()
    risk_level = request.args.get("risk", "").strip()

    allowed_types = ["URL", "Email", "Website"]
    allowed_risks = ["Low", "Medium", "High"]

    if analysis_type not in allowed_types:
        analysis_type = ""

    if risk_level not in allowed_risks:
        risk_level = ""

    analyses = search_analyses(
        search_term=search_term,
        analysis_type=analysis_type,
        risk_level=risk_level,
        limit=100
    )

    return render_template(
        "history.html",
        analyses=analyses,
        search_term=search_term,
        selected_type=analysis_type,
        selected_risk=risk_level
    )


# --------------------------------------------------
# INDIVIDUAL ANALYSIS DETAILS
# --------------------------------------------------

@main.route("/history/<int:analysis_id>", methods=["GET"])
def analysis_details(analysis_id):

    analysis = get_analysis_by_id(analysis_id)

    if analysis is None:
        return render_template("404.html"), 404

    return render_template(
        "analysis_details.html",
        analysis=analysis
    )
# --------------------------------------------------
# PDF ANALYSIS REPORT EXPORT
# --------------------------------------------------

@main.route("/history/<int:analysis_id>/report", methods=["GET"])
def export_analysis_report(analysis_id):

    analysis = get_analysis_by_id(analysis_id)

    if analysis is None:
        return render_template("404.html"), 404

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=20 * mm,
        leftMargin=20 * mm,
        topMargin=20 * mm,
        bottomMargin=20 * mm
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=20,
        textColor=colors.HexColor("#7629e8"),
        alignment=TA_CENTER,
        spaceAfter=10
    )

    section_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#252b45"),
        spaceBefore=15,
        spaceAfter=8
    )

    normal_style = styles["BodyText"]

    story = []

    # Report heading
    story.append(Paragraph("PhishGuard", title_style))

    story.append(
        Paragraph(
            "Security Analysis Report",
            styles["Heading2"]
        )
    )

    story.append(Spacer(1, 15))

    # Assessment information
    story.append(
        Paragraph("Assessment Overview", section_style)
    )

    overview = [
        ["Assessment ID", str(analysis["id"])],
        ["Analysis Type", str(analysis["analysis_type"])],
        ["Target", str(analysis["target"])],
        ["Risk Score", f'{analysis["risk_score"]}/100'],
        ["Risk Classification", str(analysis["risk_level"])],
        ["Date Analysed", str(analysis["created_at"])]
    ]

    overview_table = Table(
        [
            [
                Paragraph(f"<b>{escape(key)}</b>", normal_style),
                Paragraph(escape(value), normal_style)
            ]
            for key, value in overview
        ],
        colWidths=[45 * mm, 115 * mm]
    )

    overview_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f0ebfa")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 9)
    ]))

    story.append(overview_table)

    # Security findings
    story.append(
        Paragraph("Security Findings", section_style)
    )

    findings = analysis.get("findings", [])

    if findings:
        for finding in findings:
            story.append(
                Paragraph(
                    f"&bull; {escape(str(finding))}",
                    normal_style
                )
            )
            story.append(Spacer(1, 6))
    else:
        story.append(
            Paragraph(
                "No security findings were recorded.",
                normal_style
            )
        )

    # Additional information
    story.append(
        Paragraph(
            "Additional Assessment Information",
            section_style
        )
    )

    details = analysis.get("details", {})

    if details:
        for key, value in details.items():

            label = escape(str(key).replace("_", " ").title())
            content = escape(str(value)) if value is not None else "Not provided"

            story.append(
                Paragraph(
                    f"<b>{label}:</b> {content}",
                    normal_style
                )
            )

            story.append(Spacer(1, 6))

    else:
        story.append(
            Paragraph(
                "No additional information is available.",
                normal_style
            )
        )

    # Report disclaimer
    story.append(Spacer(1, 25))

    story.append(
        Paragraph(
            "Generated by PhishGuard Security Platform. "
            "This report presents automated, heuristic-based "
            "security analysis and should not be treated as "
            "a guarantee that a target is safe.",
            styles["Italic"]
        )
    )

    # Generate PDF
    document.build(story)

    buffer.seek(0)

    return send_file(
        buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"phishguard_analysis_{analysis_id}.pdf"
    )