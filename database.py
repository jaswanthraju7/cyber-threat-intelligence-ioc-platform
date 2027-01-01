
import sqlite3
from pathlib import Path
from datetime import datetime, timedelta

DB_PATH = Path(__file__).with_name("cti_platform.db")


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS iocs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                value TEXT NOT NULL,
                ioc_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                score INTEGER NOT NULL,
                verdict TEXT NOT NULL,
                source TEXT,
                notes TEXT,
                created_at TEXT NOT NULL
            )
        """)


        # New table for VirusTotal investigation history
        conn.execute("""
            CREATE TABLE IF NOT EXISTS vt_investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ioc_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                verdict TEXT,
                malicious INTEGER DEFAULT 0,
                suspicious INTEGER DEFAULT 0,
                harmless INTEGER DEFAULT 0,
                undetected INTEGER DEFAULT 0,
                reputation INTEGER,
                permalink TEXT,
                message TEXT,
                checked_at TEXT NOT NULL,
                FOREIGN KEY (ioc_id) REFERENCES iocs(id)
            )
        """)

        # AbuseIPDB investigation history
        conn.execute("""
            CREATE TABLE IF NOT EXISTS abuseipdb_investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ioc_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                abuse_score INTEGER DEFAULT 0,
                total_reports INTEGER DEFAULT 0,
                country TEXT,
                isp TEXT,
                domain TEXT,
                last_reported TEXT,
                is_tor INTEGER DEFAULT 0,
                message TEXT,
                checked_at TEXT NOT NULL,
                FOREIGN KEY (ioc_id) REFERENCES iocs(id)
            )
        """)



def get_dashboard_data(days=None):
    with connect() as conn:
        date_filter = ""
        params = ()

        total = conn.execute(
            "SELECT COUNT(*) FROM iocs"
        ).fetchone()[0]

        critical = conn.execute(
    "SELECT COUNT(*) FROM iocs WHERE severity='Critical'"
    + date_filter,
    params
).fetchone()[0]

        high = conn.execute(
            "SELECT COUNT(*) FROM iocs WHERE severity='High'"
            + date_filter,
            params
        ).fetchone()[0]

        today = datetime.now().strftime("%Y-%m-%d")

        today_count = conn.execute(
            "SELECT COUNT(*) FROM iocs WHERE substr(created_at,1,10)=?",
            (today,)
        ).fetchone()[0]



        if days in (7, 30):
            cutoff = (
                datetime.now() - timedelta(days=days)
            ).strftime("%Y-%m-%d %H:%M:%S")

            date_filter = " WHERE created_at >= ?"
            params = (cutoff,)

        severity_rows = conn.execute(
        "SELECT severity, COUNT(*) AS count FROM iocs"
        + date_filter + " GROUP BY severity",
        params
    ).fetchall()

    severity_counts = {
        row["severity"]: row["count"]
        for row in severity_rows
    }

    severity_order = [
            "Critical",
            "High",
            "Medium",
            "Low",
            "Not Assessed"
        ]

    severity_labels = severity_order
    severity_values = [
            severity_counts.get(severity, 0)
            for severity in severity_order
        ]

    type_rows = conn.execute(
            "SELECT ioc_type, COUNT(*) AS count FROM iocs"
            + date_filter + " GROUP BY ioc_type",
            params
        ).fetchall()

    trend_rows = conn.execute(
            "SELECT substr(created_at,1,10) AS day, COUNT(*) AS count "
            "FROM iocs" + date_filter +
            " GROUP BY day ORDER BY day DESC LIMIT 7",
            params
        ).fetchall()

    return {
        "total": total,
        "critical": critical,
        "high": high,
        "today": today_count,
        "severity_labels": [r["severity"] for r in severity_rows],
        "severity_values": [r["count"] for r in severity_rows],
        "type_labels": [r["ioc_type"] for r in type_rows],
        "type_values": [r["count"] for r in type_rows],
        "trend_labels": [r["day"] for r in reversed(trend_rows)],
        "trend_values": [r["count"] for r in reversed(trend_rows)]
    }



def search_iocs(query="", severity="All"):
    sql = """
        SELECT * FROM iocs
        WHERE (value LIKE ? OR ioc_type LIKE ? OR source LIKE ?)
    """

    params = [
        f"%{query}%",
        f"%{query}%",
        f"%{query}%"
    ]

    if severity != "All":
        sql += " AND severity=?"
        params.append(severity)

    sql += " ORDER BY created_at DESC"

    with connect() as conn:
        return conn.execute(sql, params).fetchall()


def add_ioc(value, ioc_type, severity, score, verdict, source, notes):
    with connect() as conn:
        conn.execute("""
            INSERT INTO iocs (
                value, ioc_type, severity, score,
                verdict, source, notes, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            value, ioc_type, severity, score,
            verdict, source, notes,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

def ioc_exists(value):
    """Return True if an IOC value is already stored."""
    with connect() as conn:
        row = conn.execute(
            "SELECT 1 FROM iocs WHERE value = ? LIMIT 1", (value,)
        ).fetchone()
        return row is not None


def update_ioc_assessment(ioc_id, severity, score, verdict):
    with connect() as conn:
        conn.execute("""
            UPDATE iocs
            SET severity=?, score=?, verdict=?
            WHERE id=?
        """, (severity, score, verdict, ioc_id))


def get_ioc(ioc_id):
    with connect() as conn:
        return conn.execute(
            "SELECT * FROM iocs WHERE id=?",
            (ioc_id,)
        ).fetchone()


def delete_ioc(ioc_id):
    with connect() as conn:
        # Delete related investigation history first
        conn.execute(
            "DELETE FROM vt_investigations WHERE ioc_id=?",
            (ioc_id,)
        )

        conn.execute(
            "DELETE FROM abuseipdb_investigations WHERE ioc_id=?",
            (ioc_id,)
        )

        # Delete the IOC record
        conn.execute(
            "DELETE FROM iocs WHERE id=?",
            (ioc_id,)
        )

def delete_all_unassessed_iocs():
    with connect() as conn:
        rows = conn.execute(
            "SELECT id FROM iocs WHERE severity = ?",
            ("Not Assessed",)
        ).fetchall()

        deleted_count = len(rows)

        for row in rows:
            ioc_id = row["id"]

            conn.execute(
                "DELETE FROM vt_investigations WHERE ioc_id = ?",
                (ioc_id,)
            )

            conn.execute(
                "DELETE FROM abuseipdb_investigations WHERE ioc_id = ?",
                (ioc_id,)
            )

        conn.execute(
            "DELETE FROM iocs WHERE severity = ?",
            ("Not Assessed",)
        )

        return deleted_count

# Save VirusTotal investigation results
def save_vt_investigation(ioc_id, result):
    with connect() as conn:
        conn.execute("""
            INSERT INTO vt_investigations (
                ioc_id, status, verdict,
                malicious, suspicious, harmless,
                undetected, reputation, permalink,
                message, checked_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            ioc_id,
            result.get("status", "error"),
            result.get("verdict"),
            result.get("malicious", 0),
            result.get("suspicious", 0),
            result.get("harmless", 0),
            result.get("undetected", 0),
            result.get("reputation"),
            result.get("permalink"),
            result.get("message"),
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))


# Get the latest investigation for an IOC
def get_latest_vt_investigation(ioc_id):
    with connect() as conn:
        return conn.execute("""
            SELECT *
            FROM vt_investigations
            WHERE ioc_id=?
            ORDER BY checked_at DESC, id DESC
            LIMIT 1
        """, (ioc_id,)).fetchone()

# Get complete VirusTotal investigation history for an IOC
def get_vt_investigation_history(ioc_id):
    with connect() as conn:
        return conn.execute("""
            SELECT *
            FROM vt_investigations
            WHERE ioc_id = ?
            ORDER BY checked_at DESC, id DESC
        """, (ioc_id,)).fetchall()
    

def save_kev_vulnerabilities(vulnerabilities):
    """Save or update CISA KEV vulnerability records."""

    with connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS kev_vulnerabilities (
                cve_id TEXT PRIMARY KEY,
                vendor_project TEXT,
                product TEXT,
                vulnerability_name TEXT,
                date_added TEXT,
                short_description TEXT,
                required_action TEXT,
                due_date TEXT,
                ransomware_use TEXT,
                date_updated TEXT,
                cvss_score REAL,
                severity TEXT
            )
        """)

        columns = {
            row[1]
            for row in conn.execute(
                "PRAGMA table_info(kev_vulnerabilities)"
            ).fetchall()
        }

        if "cvss_score" not in columns:
            conn.execute(
                "ALTER TABLE kev_vulnerabilities ADD COLUMN cvss_score REAL"
            )

        if "severity" not in columns:
            conn.execute(
                "ALTER TABLE kev_vulnerabilities ADD COLUMN severity TEXT"
            )

        rows = []

        for item in vulnerabilities:
            cve_id = item.get("cveID")

            if not cve_id:
                continue

            rows.append((
                cve_id,
                item.get("vendorProject"),
                item.get("product"),
                item.get("vulnerabilityName"),
                item.get("dateAdded"),
                item.get("shortDescription"),
                item.get("requiredAction"),
                item.get("dueDate"),
                item.get("knownRansomwareCampaignUse"),
                item.get("dateUpdated"),
                item.get("cvssScore"),
                item.get("severity")
            ))

        conn.executemany("""
            INSERT INTO kev_vulnerabilities (
                cve_id, vendor_project, product,
                vulnerability_name, date_added,
                short_description, required_action,
                due_date, ransomware_use, date_updated,
                cvss_score, severity
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                vendor_project=excluded.vendor_project,
                product=excluded.product,
                vulnerability_name=excluded.vulnerability_name,
                date_added=excluded.date_added,
                short_description=excluded.short_description,
                required_action=excluded.required_action,
                due_date=excluded.due_date,
                ransomware_use=excluded.ransomware_use,
                date_updated=excluded.date_updated,
                cvss_score=excluded.cvss_score,
                severity=excluded.severity
        """, rows)

    return len(rows)


def get_kev_vulnerabilities(limit=100, offset=0):
    """Retrieve saved CISA KEV records."""

    with connect() as conn:
        return conn.execute("""
            SELECT * FROM kev_vulnerabilities
            ORDER BY date_added DESC, cve_id DESC
            LIMIT ? OFFSET ?
        """, (limit, offset)).fetchall()

def get_kev_vulnerabilities_count():
    """Return total number of saved CISA KEV records."""

    with connect() as conn:
        return conn.execute("""
            SELECT COUNT(*) FROM kev_vulnerabilities
        """).fetchone()[0]


def save_abuseipdb_investigation(ioc_id, result):
    with connect() as conn:
        conn.execute("""
            INSERT INTO abuseipdb_investigations (
                ioc_id, status, abuse_score, total_reports,
                country, isp, domain, last_reported,
                is_tor, message, checked_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            ioc_id,
            result.get("status", "error"),
            result.get("abuse_score", 0),
            result.get("total_reports", 0),
            result.get("country"),
            result.get("isp"),
            result.get("domain"),
            result.get("last_reported"),
            int(bool(result.get("is_tor", False))),
            result.get("message"),
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))


def get_abuseipdb_investigation_history(ioc_id):
    with connect() as conn:
        return conn.execute("""
            SELECT *
            FROM abuseipdb_investigations
            WHERE ioc_id = ?
            ORDER BY id DESC
        """, (ioc_id,)).fetchall()
