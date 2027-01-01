# Sentinel CTI — Cyber Threat Intelligence & IOC Investigation Platform

Reconstructed source bundle based on the project files and code shared in the ChatGPT conversation. It includes the Flask application, SQLite layer, templates, dashboard JavaScript/CSS, VirusTotal, AbuseIPDB, CISA KEV and a ThreatFox importer route.

## Run on Windows
1. Install Python 3.12 or later.
2. Open this folder in VS Code.
3. In the terminal run `py -m venv .venv` then `.venv\\Scripts\\activate`.
4. Run `pip install -r requirements.txt`.
5. Copy `.env.example` to `.env` and enter your own API keys. Never share `.env`.
6. Run `python app.py` and open http://127.0.0.1:5000.

The database is created automatically as `cti_platform.db` when the app starts. This bundle intentionally does not include your original local database or secret keys.

## Notes
- Feed-listed IOCs are stored as `Not Assessed`; a feed listing is not by itself proof of current malicious activity.
- ThreatFox import is available from IOC Explorer.
- VirusTotal and AbuseIPDB are external API integrations and require valid keys.
- CISA KEV is a vulnerability catalogue, not an IOC feed.
- This is a reconstructed recovery bundle, not a byte-for-byte copy of the lost laptop. Review and test before academic submission or deployment.
