import sqlite3
import requests
from datetime import datetime, timezone
from pathlib import Path

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DB_PATH = Path("data/threat_intel.db")


def init_db(conn: sqlite3.Connection) -> None:
    """Create normalized tables and indexes for threat triage queries."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            cve_id TEXT PRIMARY KEY,
            vendor_project TEXT NOT NULL,
            product TEXT NOT NULL,
            vulnerability_name TEXT NOT NULL,
            date_added TEXT NOT NULL,
            due_date TEXT NOT NULL,
            known_ransomware_use TEXT NOT NULL,
            short_description TEXT,
            required_action TEXT,
            triage_priority TEXT NOT NULL,
            last_updated_utc TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_vendor ON vulnerabilities(vendor_project);
        CREATE INDEX IF NOT EXISTS idx_date_added ON vulnerabilities(date_added);
        CREATE INDEX IF NOT EXISTS idx_priority ON vulnerabilities(triage_priority);
        """
    )
    conn.commit()


def classify_priority(ransomware_use: str, date_added: str) -> str:
    """Apply deterministic triage rules to separate urgent threats from baseline noise."""
    is_ransomware = ransomware_use.strip().lower() == "known"
    try:
        added_dt = datetime.strptime(date_added, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        age_days = (datetime.now(timezone.utc) - added_dt).days
    except ValueError:
        age_days = 999

    if is_ransomware and age_days <= 30:
        return "CRITICAL - Active Ransomware (30d)"
    if is_ransomware:
        return "HIGH - Known Ransomware Vector"
    if age_days <= 14:
        return "ELEVATED - Newly Cataloged (14d)"
    return "STANDARD - Baseline Monitoring"


def fetch_and_load() -> int:
    """Fetch public CISA KEV JSON feed, normalize fields, and upsert into SQLite."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    response = requests.get(CISA_KEV_URL, timeout=30)
    response.raise_for_status()
    payload = response.json()
    records = payload.get("vulnerabilities", [])

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = []

    for item in records:
        cve_id = item.get("cveID", "").strip()
        if not cve_id:
            continue

        vendor = item.get("vendorProject", "Unknown").strip()
        product = item.get("product", "Unknown").strip()
        vuln_name = item.get("vulnerabilityName", "").strip()
        date_added = item.get("dateAdded", "").strip()
        due_date = item.get("dueDate", "").strip()
        ransomware = item.get("knownRansomwareCampaignUse", "Unknown").strip()
        description = " ".join(item.get("shortDescription", "").split())
        action = " ".join(item.get("requiredAction", "").split())
        priority = classify_priority(ransomware, date_added)

        rows.append(
            (
                cve_id,
                vendor,
                product,
                vuln_name,
                date_added,
                due_date,
                ransomware,
                description,
                action,
                priority,
                now_utc,
            )
        )

    with sqlite3.connect(DB_PATH) as conn:
        init_db(conn)
        conn.executemany(
            """
            INSERT INTO vulnerabilities (
                cve_id, vendor_project, product, vulnerability_name,
                date_added, due_date, known_ransomware_use,
                short_description, required_action, triage_priority, last_updated_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                vendor_project = excluded.vendor_project,
                product = excluded.product,
                vulnerability_name = excluded.vulnerability_name,
                due_date = excluded.due_date,
                known_ransomware_use = excluded.known_ransomware_use,
                short_description = excluded.short_description,
                required_action = excluded.required_action,
                triage_priority = excluded.triage_priority,
                last_updated_utc = excluded.last_updated_utc;
            """,
            rows,
        )
        conn.commit()

    return len(rows)


if __name__ == "__main__":
    count = fetch_and_load()
    print(f"Successfully ingested and normalized {count} CISA KEV records into {DB_PATH}.")