import os
import requests
from dotenv import load_dotenv
load_dotenv()
THREATFOX_API_URL = "https://threatfox-api.abuse.ch/api/v1/"



def fetch_threatfox_iocs(days=3):
    api_key = os.getenv("THREATFOX_AUTH_KEY")


    if not api_key:
        raise ValueError("ThreatFox API key is missing from .env")

    if not 1 <= days <= 7:
        raise ValueError("Days must be between 1 and 7")

    headers = {
        "Auth-Key": api_key.strip(),
        "Content-Type": "application/json"
    }

    payload = {
        "query": "get_iocs",
        "days": days
    }

    response = requests.post(
        THREATFOX_API_URL,
        headers=headers,
        json=payload,
        timeout=30
    )

    response.raise_for_status()

    result = response.json()

    if result.get("query_status") != "ok":
        raise RuntimeError(
            f"ThreatFox API response: {result.get('query_status')}"
        )

    return result.get("data") or []



def normalize_threatfox_ioc(item):
    mapping = {
        "ip:port": "IP Address",
        "ip": "IP Address",
        "domain": "Domain",
        "url": "URL",
        "md5_hash": "File Hash",
        "sha1_hash": "File Hash",
        "sha256_hash": "File Hash"
    }

    ioc_type = (item.get("ioc_type") or "").lower()
    mapped_type = mapping.get(ioc_type)
    value = (item.get("ioc") or "").strip()

    if not mapped_type or not value:
        return None

    port = None

    # Separate IPv4 address and port.
    if ioc_type == "ip:port" and ":" in value:
        ip_address, possible_port = value.rsplit(":", 1)

        if possible_port.isdigit():
            port = possible_port
            value = ip_address

    notes = (
        f"ThreatFox ID: {item.get('id', 'N/A')}; "
        f"Malware: {item.get('malware_printable') or item.get('malware') or 'Unknown'}; "
        f"Threat type: {item.get('threat_type') or 'Unknown'}"
    )

    if port:
        notes += f"; Port: {port}"

    return {
        "value": value,
        "ioc_type": mapped_type,
        "source": "ThreatFox",
        "notes": notes
    }
