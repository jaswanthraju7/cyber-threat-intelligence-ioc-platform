from datetime import datetime
import logging
from apscheduler.schedulers.background import BackgroundScheduler

from threatfox import fetch_threatfox_iocs, normalize_threatfox_ioc
from database import add_ioc, ioc_exists

logging.basicConfig(level=logging.INFO)

scheduler = BackgroundScheduler()


def collect_threatfox_iocs():
    try:
        logging.info("Starting automatic ThreatFox collection...")

        indicators = fetch_threatfox_iocs(days=1)

        imported = 0
        duplicates = 0
        skipped = 0

        for item in indicators:
            ioc = normalize_threatfox_ioc(item)

            if not ioc:
                skipped += 1
                continue

            if ioc_exists(ioc["value"]):
                duplicates += 1
                continue

            add_ioc(
                ioc["value"],
                ioc["ioc_type"],
                "Not Assessed",
                0,
                "Pending investigation",
                ioc["source"],
                ioc["notes"]
            )

            imported += 1

        logging.info(
            "ThreatFox collection finished. "
            "Imported: %s, Duplicates: %s, Skipped: %s",
            imported, duplicates, skipped
        )

    except Exception:
        logging.exception("Automatic ThreatFox collection failed")


def start_scheduler():
    if scheduler.running:
        return

    scheduler.add_job(
    collect_threatfox_iocs,
    trigger="interval",
    minutes=30,
    id="threatfox_collection",
    replace_existing=True,
    max_instances=1,
    next_run_time=datetime.now()
)
    scheduler.start()

    logging.info("ThreatFox scheduler started: every 30 minutes.")
