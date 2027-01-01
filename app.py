
import os
import io
from datetime import datetime
from flask import (
    Flask, render_template, request,
    redirect, url_for, flash, jsonify,send_file
)

from dotenv import load_dotenv

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate,
    Table,
    TableStyle,
    Paragraph,
    Spacer
)
from scheduler import start_scheduler
from xml.sax.saxutils import escape

from database import (
    init_db,
    get_kev_vulnerabilities,
    get_kev_vulnerabilities_count,
    get_dashboard_data,
    add_ioc,
    ioc_exists,
    search_iocs,
    get_ioc,
    delete_ioc,
    delete_all_unassessed_iocs,
    save_vt_investigation,
    get_latest_vt_investigation,
    get_vt_investigation_history,
    save_abuseipdb_investigation,
    get_abuseipdb_investigation_history,
    update_ioc_assessment,
)

from virustotal import get_report
from abuseipdb import check_ip
from cisa_kev import sync_cisa_kev
from threatfox import fetch_threatfox_iocs, normalize_threatfox_ioc

# Load environment variables
load_dotenv()

app = Flask(__name__)

app.config["SECRET_KEY"] = os.getenv(
    "FLASK_SECRET_KEY",
    "development-only-change-this"
)

# Initialize database
init_db()

@app.route("/threat-feeds/sync", methods=["POST"])
def sync_threat_feeds():
    try:
        result = sync_cisa_kev()
        flash(
            f"CISA KEV sync successful! "
            f"Total: {result['total']}, Saved: {result['saved']}",
            "success"
        )
    except Exception as e:
        flash(f"CISA KEV sync failed: {e}", "danger")

    return redirect(url_for("dashboard"))





@app.route("/threat-feeds/threatfox/sync", methods=["POST"])
def sync_threatfox():
    try:
        indicators = fetch_threatfox_iocs(days=3)
        imported = duplicates = skipped = 0
        for item in indicators:
            ioc = normalize_threatfox_ioc(item)
            if not ioc:
                skipped += 1
                continue
            if ioc_exists(ioc["value"]):
                duplicates += 1
                continue
            add_ioc(ioc["value"], ioc["ioc_type"], "Not Assessed", 0,
                    "Pending investigation", ioc["source"], ioc["notes"])
            imported += 1
        flash(f"ThreatFox import completed. Imported: {imported}, duplicates: {duplicates}, skipped: {skipped}.", "success")
    except Exception as e:
        flash(f"ThreatFox import failed: {e}", "danger")
    return redirect(url_for("iocs"))

@app.route("/")
def dashboard():
    period = request.args.get("days", "all")

    if period == "7":
        days = 7
    elif period == "30":
        days = 30
    else:
        period = "all"
        days = None

    data = get_dashboard_data(days=days)
    recent = search_iocs("", "All")[:8]

    return render_template(
        "index.html",
        data=data,
        recent=recent,
        selected_period=period
    )




@app.route("/iocs")
def iocs():
    query = request.args.get("q", "").strip()
    severity = request.args.get("severity", "All")
    ioc_type = request.args.get("ioc_type", "")

    records = search_iocs(query, severity)

    if ioc_type:
        records = [
            record for record in records
            if record["ioc_type"] == ioc_type
        ]

    return render_template(
        "iocs.html",
        records=records,
        query=query,
        severity=severity,
        ioc_type=ioc_type
    )



@app.route("/iocs/add", methods=["POST"])

def add():
    value = request.form.get("value", "").strip()
    ioc_type = request.form.get("ioc_type", "").strip()
    severity = request.form.get("severity", "Not Assessed").strip()
    score = request.form.get("score", "0").strip()
    verdict = request.form.get("verdict", "Pending investigation").strip()
    source = request.form.get("source", "Manual entry").strip()
    notes = request.form.get("notes", "").strip()

    if not value or ioc_type not in {
        "IP Address", "Domain", "URL", "File Hash"
    }:
        flash(
            "Enter a valid IOC value and select an IOC type.",
            "danger"
        )
        return redirect(url_for("iocs"))

    try:
        score = max(0, min(100, int(score)))
    except ValueError:
        score = 0

    add_ioc(
        value,
        ioc_type,
        severity,
        score,
        verdict,
        source,
        notes
    )

    flash(
        "IOC added successfully. Run an investigation to assess its risk.",
        "success"
    )

    return redirect(url_for("iocs"))


@app.route("/iocs/import-csv", methods=["POST"])
def import_csv():
    import csv
    import io

    uploaded_file = request.files.get("csv_file")

    if not uploaded_file or not uploaded_file.filename:
        flash("Please select a CSV file.", "danger")
        return redirect(url_for("iocs"))

    try:
        content = uploaded_file.read().decode("utf-8-sig")
        reader = csv.DictReader(io.StringIO(content))

        required_columns = {
            "value", "ioc_type", "severity", "score",
            "verdict", "source", "notes"
        }

        if not reader.fieldnames or not required_columns.issubset(
            set(reader.fieldnames)
        ):
            flash("CSV columns are missing or incorrect.", "danger")
            return redirect(url_for("iocs"))

        allowed_types = {
            "IP Address", "Domain", "URL", "File Hash", "Email"
        }
        allowed_severities = {
            "Low", "Medium", "High", "Critical"
        }

        imported = 0
        skipped = 0

        for row in reader:
            value = (row.get("value") or "").strip()
            ioc_type = (row.get("ioc_type") or "").strip()
            severity = (row.get("severity") or "").strip()

            if not value or ioc_type not in allowed_types:
                skipped += 1
                continue

            if severity not in allowed_severities:
                skipped += 1
                continue

            try:
                score = max(0, min(100, int(row.get("score", 0))))
            except (ValueError, TypeError):
                skipped += 1
                continue

            add_ioc(
                value,
                ioc_type,
                severity,
                score,
                row.get("verdict", "Synthetic test data"),
                row.get("source", "CSV Import"),
                row.get("notes", "")
            )
            imported += 1

        flash(
            f"CSV import completed. Imported: {imported}, "
            f"Skipped: {skipped}",
            "success"
        )

    except Exception as error:
        flash(f"CSV import failed: {error}", "danger")

    return redirect(url_for("iocs"))



@app.route("/iocs/<int:ioc_id>")
def ioc_detail(ioc_id):
    record = get_ioc(ioc_id)

    if not record:
        flash("IOC record not found.", "warning")
        return redirect(url_for("iocs"))

    vt_result = get_latest_vt_investigation(ioc_id)
    vt_history = get_vt_investigation_history(ioc_id)
    abuseipdb_history = get_abuseipdb_investigation_history(ioc_id)
   
    return render_template(
    "ioc_detail.html",
    item=record,
    vt_result=vt_result,
    vt_history=vt_history,
    abuseipdb_history=abuseipdb_history
)


@app.route("/iocs/<int:ioc_id>/pdf")
def download_single_ioc_pdf(ioc_id):
    item = get_ioc(ioc_id)

    if not item:
        flash("IOC record not found.", "danger")
        return redirect(url_for("iocs"))

    buffer = io.BytesIO()

    pdf = SimpleDocTemplate(buffer, pagesize=A4)
    styles = getSampleStyleSheet()

    elements = [
        Paragraph("Sentinel CTI - IOC Investigation Report", styles["Title"]),
        Spacer(1, 20)
    ]

    details = [
        ["Field", "Details"],
        ["IOC Value", str(item["value"])],
        ["IOC Type", str(item["ioc_type"])],
        ["Severity", str(item["severity"])],
        ["Score", str(item["score"])],
        ["Source", str(item["source"])],
        ["Date Added", str(item["created_at"])]
    ]

    table = Table(details, colWidths=[120, 350])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#123b70")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
    ]))

    elements.append(table)
    pdf.build(elements)

    buffer.seek(0)

    return send_file(
        buffer,
        as_attachment=True,
        download_name=f"IOC_Report_{ioc_id}.pdf",
        mimetype="application/pdf"
    )

# VirusTotal investigation route
@app.route("/iocs/<int:ioc_id>/investigate", methods=["POST"])
def investigate_ioc(ioc_id):
    record = get_ioc(ioc_id)

    if not record:
        flash("IOC record not found.", "warning")
        return redirect(url_for("iocs"))

    result = get_report(
        record["value"],
        record["ioc_type"]
    )

    save_vt_investigation(ioc_id, result)

    if result["status"] == "success":

        malicious = int(result.get("malicious", 0) or 0)
        suspicious = int(result.get("suspicious", 0) or 0)
        harmless = int(result.get("harmless", 0) or 0)
        undetected = int(result.get("undetected", 0) or 0)

        total = malicious + suspicious + harmless + undetected

        if total > 0:
            score = round(
                ((malicious + (suspicious * 0.5)) / total) * 100
            )

            if score >= 50:
                severity = "Critical"
            elif score >= 20:
                severity = "High"
            elif score >= 5:
                severity = "Medium"
            else:
                severity = "Low"

            verdict = (
                f"VirusTotal: {malicious} malicious and "
                f"{suspicious} suspicious detections "
                f"out of {total} engines"
            )

            update_ioc_assessment(
                ioc_id, severity, score, verdict
            )

        flash(
            "VirusTotal report retrieved successfully.",
            "success"
        )
    else:
        flash(
            result.get("message", "Investigation failed."),
            "warning"
        )

    return redirect(
        url_for("ioc_detail", ioc_id=ioc_id)
    )



# AbuseIPDB investigation route
@app.route("/iocs/<int:ioc_id>/investigate-abuseipdb", methods=["POST"])
def investigate_abuseipdb(ioc_id):
    record = get_ioc(ioc_id)

    if not record:
        flash("IOC record not found.", "warning")
        return redirect(url_for("iocs"))

    if record["ioc_type"] != "IP Address":
        flash("AbuseIPDB investigation is available for IP addresses only.", "warning")
        return redirect(url_for("ioc_detail", ioc_id=ioc_id))

    result = check_ip(record["value"])
    save_abuseipdb_investigation(ioc_id, result)

    
    if result.get("status") == "success":
        abuse_score = result.get("abuse_score")

        vt_latest = get_latest_vt_investigation(ioc_id)

        if vt_latest and vt_latest["status"] == "success":
            malicious = int(vt_latest["malicious"] or 0)
            suspicious = int(vt_latest["suspicious"] or 0)
            harmless = int(vt_latest["harmless"] or 0)
            undetected = int(vt_latest["undetected"] or 0)

            total = malicious + suspicious + harmless + undetected

            if total > 0:
                vt_score = round(
                    ((malicious + suspicious * 0.5) / total) * 100
                )

                if abuse_score is not None:
                    score = round((abuse_score + vt_score) / 2)
                else:
                    score = vt_score

            elif abuse_score is not None:
                score = abuse_score

            else:
                score = 0

        if score >= 50:
            severity = "Critical"
        elif score >= 20:
            severity = "High"
        elif score >= 5:
            severity = "Medium"
        else:
            severity = "Low"

        verdict = (
            f"Combined threat score: {score}/100. "
            f"AbuseIPDB confidence: {abuse_score}/100."
        )

        update_ioc_assessment(
            ioc_id, severity, score, verdict
        )

        flash("AbuseIPDB investigation completed successfully.", "success")

    else:
        flash(result.get("message", "AbuseIPDB investigation failed."), "warning")

    return redirect(url_for("ioc_detail", ioc_id=ioc_id))


@app.route("/iocs/<int:ioc_id>/delete", methods=["POST"])
def remove_ioc(ioc_id):
    delete_ioc(ioc_id)

    flash("IOC record deleted.", "success")

    return redirect(url_for("iocs"))


@app.route("/api/dashboard")
def dashboard_api():
    return jsonify(get_dashboard_data())


def score_ioc(value, ioc_type):
    """Illustrative local demo heuristic, not live threat intelligence."""

    v = value.lower()

    suspicious_terms = (
        "malware",
        "phishing",
        "evil",
        "trojan",
        "ransom"
    )

    if any(term in v for term in suspicious_terms):
        return (
            "Critical",
            95,
            "High-risk indicator (demo heuristic)"
        )

    if ioc_type == "URL" and (
        "http://" in v or "login" in v
    ):
        return (
            "High",
            78,
            "Suspicious URL pattern (demo heuristic)"
        )

    if ioc_type == "IP Address" and v.startswith(
        ("10.", "192.168.", "172.16.")
    ):
        return (
            "Low",
            12,
            "Private network address (not publicly routable)"
        )

    return (
        "Medium",
        45,
        "Needs analyst review"
    )

@app.route("/threat-feeds")
def threat_feeds():
    page = request.args.get("page", 1, type=int)

    per_page = 100
    total_records = get_kev_vulnerabilities_count()
    total_pages = (total_records + per_page - 1) // per_page

    page = max(1, min(page, total_pages or 1))
    offset = (page - 1) * per_page

    vulnerabilities = get_kev_vulnerabilities(
        limit=per_page,
        offset=offset
    )

    return render_template(
        "threat_feeds.html",
        vulnerabilities=vulnerabilities,
        page=page,
        total_pages=total_pages,
        total_records=total_records
    )
@app.route("/reports")
def reports():
    data = get_dashboard_data()
    records = search_iocs("", "All")

    return render_template(
        "reports.html",
        data=data,
        records=records
    )


@app.route("/reports/pdf")
def download_pdf_report():
    records = search_iocs("", "All")

    buffer = io.BytesIO()

    pdf = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4)
    )

    styles = getSampleStyleSheet()

    elements = [
        Paragraph("Sentinel CTI - IOC Investigation Report", styles["Title"]),
        Spacer(1, 20)
    ]

    table_data = [[
        "IOC Value",
        "Type",
        "Severity",
        "Score",
        "Source",
        "Date Added"
    ]]

    for item in records:
        table_data.append([
            escape(str(item["value"])),
            escape(str(item["ioc_type"])),
            escape(str(item["severity"])),
            str(item["score"]),
            escape(str(item["source"])),
            escape(str(item["created_at"]))
        ])

    table = Table(table_data, repeatRows=1)

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#123b70")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.white, colors.HexColor("#eaf1fa")])
    ]))

    elements.append(table)
    pdf.build(elements)

    buffer.seek(0)

    return send_file(
        buffer,
        as_attachment=True,
        download_name="Sentinel_CTI_Report.pdf",
        mimetype="application/pdf"
    )

@app.route("/iocs/delete-unassessed", methods=["POST"])
def delete_unassessed_iocs():
    try:
        deleted_count = delete_all_unassessed_iocs()
        flash(
            f"Successfully deleted {deleted_count} unassessed IOCs.",
            "success"
        )
    except Exception as e:
        flash(f"Deletion failed: {e}", "danger")

    return redirect(url_for("iocs"))

if __name__ == "__main__":
    init_db()
    start_scheduler()
    app.run(debug=True, use_reloader=False)

