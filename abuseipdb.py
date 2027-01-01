
import os
import requests
from dotenv import load_dotenv

load_dotenv()


def check_ip(ip_address):
    key = os.getenv("ABUSEIPDB_API_KEY")

    if not key:
        return {
            "status": "error",
            "message": "ABUSEIPDB_API_KEY is missing from .env"
        }

    try:
        response = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={
                "Key": key,
                "Accept": "application/json"
            },
            params={
                "ipAddress": ip_address,
                "maxAgeInDays": 90
            },
            timeout=30
        )

        response.raise_for_status()
        data = response.json().get("data", {})

        return {
            "status": "success",
            "abuse_score": data.get("abuseConfidenceScore"),
            "total_reports": data.get("totalReports", 0),
            "country": data.get("countryCode", "Unknown"),
            "isp": data.get("isp", "Unknown")
        }

    except requests.RequestException as exc:
        return {
            "status": "error",
            "message": str(exc)
        }

