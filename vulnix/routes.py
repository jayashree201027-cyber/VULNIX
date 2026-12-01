"""Flask routes for VULNIX web pages, JSON APIs, and PDF report exports."""

from __future__ import annotations

import logging
import re

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    jsonify,
    render_template,
    request,
    url_for,
)

from vulnix.database import (
    DatabaseError,
    get_dashboard_stats,
    get_scan_by_id,
    list_scans,
    save_scan,
)
from vulnix.pdf_report import PdfGenerationError, generate_scan_pdf
from vulnix.scanner import ScanExecutionError, run_security_scan
from vulnix.security import rate_limit_scan, require_csrf
from vulnix.validation import ValidationError

logger = logging.getLogger("vulnix.routes")

bp = Blueprint("main", __name__)

SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def _db_path():
    return current_app.config.get("DB_PATH")


@bp.route("/")
def landing():
    """Page A: Landing Page with URL scan launcher, features, methodology, and disclaimer."""
    return render_template("landing.html", active_page="landing")


@bp.route("/dashboard")
def dashboard():
    """Page B: Security Dashboard with aggregate KPIs, Chart.js visualizations, and recent scans."""
    try:
        stats = get_dashboard_stats(db_path=_db_path())
    except DatabaseError as exc:
        return render_template("error.html", code=500, message=str(exc)), 500
    return render_template("dashboard.html", stats=stats, active_page="dashboard")


@bp.route("/scan/<int:scan_id>")
def scan_results(scan_id: int):
    """Page C: Scan Results Page displaying score, passed/failed checks, evidence, and remediations."""
    try:
        scan = get_scan_by_id(scan_id, db_path=_db_path())
    except DatabaseError as exc:
        return render_template("error.html", code=500, message=str(exc)), 500

    if scan is None:
        abort(404)

    return render_template("results.html", scan=scan, active_page="results")


@bp.route("/history")
def scan_history():
    """Page D: Scan History Page with search and risk-level filtering."""
    query = request.args.get("q", "", type=str)[:120]
    risk_filter = request.args.get("risk", "", type=str)[:32]
    try:
        scans = list_scans(
            search_query=query,
            risk_filter=risk_filter,
            limit=150,
            db_path=_db_path(),
        )
    except DatabaseError as exc:
        return render_template("error.html", code=500, message=str(exc)), 500

    return render_template(
        "history.html",
        scans=scans,
        search_query=query,
        risk_filter=risk_filter,
        active_page="history",
    )


@bp.route("/report/<int:scan_id>")
def report_page(scan_id: int):
    """Page E: Printable and PDF-exportable Report Page."""
    try:
        scan = get_scan_by_id(scan_id, db_path=_db_path())
    except DatabaseError as exc:
        return render_template("error.html", code=500, message=str(exc)), 500

    if scan is None:
        abort(404)

    return render_template("report.html", scan=scan, active_page="report")


@bp.route("/report/<int:scan_id>/pdf")
def download_pdf(scan_id: int):
    """Stream a dynamically generated ReportLab PDF assessment report."""
    try:
        scan = get_scan_by_id(scan_id, db_path=_db_path())
    except DatabaseError as exc:
        return render_template("error.html", code=500, message=str(exc)), 500

    if scan is None:
        abort(404)

    try:
        pdf_bytes = generate_scan_pdf(scan)
    except PdfGenerationError:
        logger.exception("PDF generation error for scan_id=%s", scan_id)
        return (
            render_template(
                "error.html",
                code=500,
                message="Could not generate the PDF report right now. Please try printing the report view instead.",
            ),
            500,
        )

    safe_domain = SAFE_FILENAME_RE.sub("_", str(scan.get("target_domain", "target"))).strip("._")
    if not safe_domain:
        safe_domain = "target"
    filename = f"VULNIX_Report_{scan_id}_{safe_domain[:50]}.pdf"

    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@bp.route("/api/scan", methods=["POST"])
@require_csrf
@rate_limit_scan
def api_run_scan():
    """Execute a real passive security scan, persist results, and return JSON."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON request body."}), 400

    raw_url = str(payload.get("url", "")).strip()
    authorized = payload.get("authorized") is True
    check_ports = payload.get("check_ports") is True

    if not authorized:
        return (
            jsonify(
                {
                    "error": "Authorization confirmation is required. Confirm that you own or have explicit permission to scan this target."
                }
            ),
            400,
        )

    try:
        scan_result = run_security_scan(raw_url, check_ports=check_ports)
        scan_id = save_scan(scan_result, db_path=_db_path())
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    except ScanExecutionError as exc:
        return jsonify({"error": str(exc)}), 422
    except DatabaseError as exc:
        return jsonify({"error": str(exc)}), 500
    except Exception:
        logger.exception("Unexpected error during security scan")
        return (
            jsonify(
                {
                    "error": "An unexpected error occurred while completing the security scan."
                }
            ),
            500,
        )

    return (
        jsonify(
            {
                "scan_id": scan_id,
                "redirect_url": url_for("main.scan_results", scan_id=scan_id),
                "target_url": scan_result["target_url"],
                "score": scan_result["score"],
                "risk_level": scan_result["risk_level"],
            }
        ),
        201,
    )


@bp.route("/api/dashboard-stats")
def api_dashboard_stats():
    """Return real aggregated dashboard metrics and chart data."""
    try:
        stats = get_dashboard_stats(db_path=_db_path())
    except DatabaseError as exc:
        return jsonify({"error": str(exc)}), 500
    return jsonify(stats), 200


@bp.route("/api/health")
def api_health():
    """Minimal non-sensitive health check endpoint."""
    return jsonify({"status": "ok", "service": "VULNIX"}), 200
