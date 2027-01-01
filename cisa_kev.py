
import requests

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)


def fetch_kev_catalog():
    """Download and validate the public CISA KEV catalog."""

    response = requests.get(
        CISA_KEV_URL,
        timeout=30,
        headers={"User-Agent": "Sentinel-CTI-Platform"}
    )

    response.raise_for_status()

    catalog = response.json()
    vulnerabilities = catalog.get("vulnerabilities")

    if not isinstance(vulnerabilities, list):
        raise ValueError("Invalid CISA KEV feed format.")

    return {
        "catalog_version": catalog.get("catalogVersion"),
        "date_released": catalog.get("dateReleased"),
        "total": len(vulnerabilities),
        "vulnerabilities": vulnerabilities
    }


from database import save_kev_vulnerabilities

def get_nvd_cvss(cve_id):
    """Retrieve CVSS score and severity from NVD."""
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    try:
        response = requests.get(
            url,
            params={"cveId": cve_id},
            timeout=15
        )

        response.raise_for_status()
        data = response.json()

        vulnerabilities = data.get("vulnerabilities", [])

        if not vulnerabilities:
            return None, "Unknown"

        metrics = vulnerabilities[0]["cve"].get("metrics", {})

        for metric_name in (
            "cvssMetricV31",
            "cvssMetricV30",
            "cvssMetricV2"
        ):
            entries = metrics.get(metric_name, [])

            if entries:
                cvss = entries[0]["cvssData"]

                score = cvss.get("baseScore")
                severity = cvss.get("baseSeverity", "Unknown")

                return score, severity

    except requests.RequestException as error:
        print(f"NVD lookup failed for {cve_id}: {error}")

    return None, "Unknown"
def sync_cisa_kev():
    """Fetch and save the latest CISA KEV catalog."""

    catalog = fetch_kev_catalog()

    vulnerabilities = catalog["vulnerabilities"]

    for item in vulnerabilities:
        cve_id = item.get("cveID")

        if not cve_id:
            continue

        item["cvssScore"] = None
        item["severity"] = "Unknown"
    saved_count = save_kev_vulnerabilities(vulnerabilities)
        
    return {
            "total": catalog["total"],
            "saved": saved_count,
            "date_released": catalog["date_released"]
        }

