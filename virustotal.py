
import os
import base64
import ipaddress
import re
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv

load_dotenv()

VT_API_URL = "https://www.virustotal.com/api/v3"


def get_report(value, ioc_type):
    api_key = os.getenv("VIRUSTOTAL_API_KEY")

    if not api_key:
        return {
            "status": "not_configured",
            "message": "VirusTotal API key is not configured."
        }

    value = value.strip()

    if ioc_type == "IP Address":
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return {"status": "invalid", "message": "Invalid IP address."}
        endpoint = f"/ip_addresses/{value}"

    elif ioc_type == "Domain":
        if not value or "/" in value or " " in value:
            return {"status": "invalid", "message": "Invalid domain."}
        endpoint = f"/domains/{value}"

    elif ioc_type == "File Hash":
        if not re.fullmatch(r"(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})", value):
            return {"status": "invalid", "message": "Invalid file hash."}
        endpoint = f"/files/{value.lower()}"

    elif ioc_type == "URL":
        parsed = urlparse(value)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return {"status": "invalid", "message": "Invalid URL."}

        url_id = base64.urlsafe_b64encode(
            value.encode("utf-8")
        ).decode("utf-8").rstrip("=")

        endpoint = f"/urls/{url_id}"

    else:
        return {"status": "invalid", "message": "Unsupported IOC type."}

    try:
        response = requests.get(
            VT_API_URL + endpoint,
            headers={"x-apikey": api_key},
            timeout=20
        )

        if response.status_code == 404:
            return {
                "status": "not_found",
                "message": "No existing VirusTotal report found."
            }

        if response.status_code == 429:
            return {
                "status": "rate_limited",
                "message": "VirusTotal rate limit reached."
            }

        if response.status_code != 200:
            return {
                "status": "error",
                "message": f"VirusTotal returned HTTP {response.status_code}."
            }

        payload = response.json()
        attributes = payload["data"]["attributes"]
        stats = attributes.get("last_analysis_stats") or {}

        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))

        if malicious:
            verdict = "Malicious detections reported"
        elif suspicious:
            verdict = "Suspicious detections reported"
        elif stats:
            verdict = "No malicious or suspicious detections reported"
        else:
            verdict = "No analysis statistics available"

        gui_type = {
            "IP Address": "ip-address",
            "Domain": "domain",
            "URL": "url",
            "File Hash": "file"
        }[ioc_type]

        data_id = payload["data"].get("id", value)

        return {
            "status": "success",
            "message": "Report retrieved successfully.",
            "verdict": verdict,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": int(stats.get("harmless", 0)),
            "undetected": int(stats.get("undetected", 0)),
            "reputation": attributes.get("reputation"),
            "permalink": f"https://www.virustotal.com/gui/{gui_type}/{data_id}"
        }

    except requests.Timeout:
        return {"status": "error", "message": "Request timed out."}

    except requests.RequestException:
        return {"status": "error", "message": "Connection to VirusTotal failed."}

    except (ValueError, KeyError, TypeError):
        return {"status": "error", "message": "Invalid VirusTotal response."}
