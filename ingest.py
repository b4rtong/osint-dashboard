import sqlite3
import requests
import re
import time
from datetime import datetime, timezone
from pathlib import Path

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
USASPENDING_URL = "https://api.usaspending.gov/api/v2/search/spending_by_award/"
GDELT_DOC_URL = "https://api.gdeltproject.org/api/v2/doc/doc"
DB_PATH = Path("data/threat_intel.db")

# Emerging technology sectors tracked for foreign intelligence & insider collection interest
TECH_SECTORS = {
    "Artificial Intelligence & Autonomy": ["artificial intelligence", "machine learning", "autonomous", "neural"],
    "Semiconductors & Microelectronics": ["semiconductor", "microelectronics", "foundry", "integrated circuit", "wafer"],
    "Quantum & Advanced Computing": ["quantum", "supercomputing", "cryptographic", "photonics"],
    "Biotech & Life Sciences": ["biotech", "genomic", "pharmaceutical", "biodefense", "mrna"],
    "Aerospace & Defense Systems": ["aerospace", "hypersonic", "satellite", "propulsion", "radar", "defense"],
}


def init_db(conn: sqlite3.Connection) -> None:
    """Create normalized tables and indexes across Cyber KEV and Economic/Insider Risk layers."""
    conn.executescript( 

        """
        -- Layer 1: Cyber & Vulnerability Triage (Existing Tab 1)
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

        -- Layer 2A: High-Value Corporate & Dual-Use Targets (USAspending.gov)
        CREATE TABLE IF NOT EXISTS economic_targets (
            award_id TEXT PRIMARY KEY,
            recipient_name TEXT NOT NULL,
            awarding_agency TEXT NOT NULL,
            award_amount REAL NOT NULL,
            tech_sector TEXT NOT NULL,
            description TEXT,
            start_date TEXT,
            targeting_risk_tier TEXT NOT NULL,
            last_updated_utc TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_target_recipient ON economic_targets(recipient_name);
        CREATE INDEX IF NOT EXISTS idx_target_sector ON economic_targets(tech_sector);

        -- Layer 2B: Workforce Stressors & Espionage Enforcement Signals (GDELT)
        CREATE TABLE IF NOT EXISTS insider_risk_triggers (
            article_url TEXT PRIMARY KEY,
            signal_category TEXT NOT NULL,
            tech_sector TEXT NOT NULL,
            title TEXT NOT NULL,
            source_domain TEXT,
            source_count INTEGER NOT NULL DEFAULT 1,
            published_utc TEXT,
            last_updated_utc TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_trigger_category ON insider_risk_triggers(signal_category);
        """
      
    )
    # Auto-migrate existing databases created prior to adding source_count
    cols = {row[1] for row in conn.execute("PRAGMA table_info(insider_risk_triggers);").fetchall()}
    if "source_count" not in cols:
        conn.execute("ALTER TABLE insider_risk_triggers ADD COLUMN source_count INTEGER NOT NULL DEFAULT 1;")
        conn.commit()
    conn.commit()


def classify_kev_priority(ransomware_use: str, date_added: str) -> str:
    """Apply deterministic triage rules to separate urgent cyber threats from baseline noise."""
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


def classify_tech_sector(text: str) -> str:
    """Map unstructured contract or news text to an emerging technology vertical."""
    lowered = text.lower()
    for sector, keywords in TECH_SECTORS.items():
        if any(kw in lowered for kw in keywords):
            return sector
    return "Dual-Use Infrastructure & Enterprise Tech"


def classify_targeting_tier(amount: float, agency: str, sector: str) -> str:
    """Score corporate target attractiveness for economic espionage and insider elicitation."""
    high_sensitivity_agency = any(
        tag in agency.lower() for tag in ["defense", "energy", "nasa", "homeland"]
    )
    is_strategic_tech = sector != "Dual-Use Infrastructure & Enterprise Tech"

    if amount >= 50_000_000 and high_sensitivity_agency and is_strategic_tech:
        return "TIER 1 - Prime Dual-Use & R&D Target"
    if amount >= 10_000_000 and (high_sensitivity_agency or is_strategic_tech):
        return "TIER 2 - High-Value Strategic Contractor"
    return "TIER 3 - Elevated Commercial/Federal Exposure"


def ingest_cisa_kev(conn: sqlite3.Connection, now_utc: str) -> int:
    """Fetch public CISA KEV JSON feed, normalize fields, and upsert into SQLite."""
    response = requests.get(CISA_KEV_URL, timeout=30)
    response.raise_for_status()
    records = response.json().get("vulnerabilities", [])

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
        priority = classify_kev_priority(ransomware, date_added)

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


def ingest_economic_targets(conn: sqlite3.Connection, now_utc: str) -> int:
    """Query USAspending.gov for top high-value R&D and defense contract awards across emerging tech."""
    payload = {
        "fields": [
            "Award ID",
            "Recipient Name",
            "Awarding Agency",
            "Award Amount",
            "Description",
            "Start Date",
        ],
        "filters": {
            "time_period": [{"start_date": "2025-01-01", "end_date": "2026-12-31"}],
            "award_type_codes": ["A", "B", "C", "D"],
            "keywords": [
                "artificial intelligence",
                "semiconductor",
                "quantum",
                "autonomous",
                "cyber",
                "biotech",
                "aerospace",
            ],
        },
        "limit": 100,
        "page": 1,
        "sort": "Award Amount",
        "order": "desc",
    }

    response = requests.post(USASPENDING_URL, json=payload, timeout=30)
    response.raise_for_status()
    results = response.json().get("results", [])

    rows = []
    for item in results:
        award_id = str(item.get("Award ID", "")).strip()
        if not award_id:
            continue

        recipient = str(item.get("Recipient Name", "Unknown")).strip().title()
        agency = str(item.get("Awarding Agency", "Unknown")).strip()
        try:
            amount = float(item.get("Award Amount") or 0.0)
        except (TypeError, ValueError):
            amount = 0.0

        desc = " ".join(str(item.get("Description", "")).split())
        start_date = str(item.get("Start Date", "")).strip()
        sector = classify_tech_sector(f"{recipient} {desc}")
        tier = classify_targeting_tier(amount, agency, sector)

        rows.append(
            (
                award_id,
                recipient,
                agency,
                amount,
                sector,
                desc,
                start_date,
                tier,
                now_utc,
            )
        )

    conn.executemany(
        """
        INSERT INTO economic_targets (
            award_id, recipient_name, awarding_agency, award_amount,
            tech_sector, description, start_date, targeting_risk_tier, last_updated_utc
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(award_id) DO UPDATE SET
            recipient_name = excluded.recipient_name,
            awarding_agency = excluded.awarding_agency,
            award_amount = excluded.award_amount,
            tech_sector = excluded.tech_sector,
            description = excluded.description,
            targeting_risk_tier = excluded.targeting_risk_tier,
            last_updated_utc = excluded.last_updated_utc;
        """,
        rows,
    )
    conn.commit()
    return len(rows)


def normalize_headline(title: str) -> str:
    """Lowercase, strip punctuation, and collapse whitespace to catch syndicated reprints."""
    cleaned = re.sub(r"[^a-z0-9\s]", "", title.lower())
    return " ".join(cleaned.split())


def ingest_insider_triggers(conn: sqlite3.Connection, now_utc: str) -> int:
    """Query GDELT 2.0 Doc API for workforce stress/layoff spikes and trade-secret/espionage cases."""
    queries = [
        (
            "Workforce Stress & Restructuring",
            '("mass layoffs" OR "workforce reduction" OR "restructuring") AND ("semiconductor" OR "artificial intelligence" OR "aerospace" OR "biotech" OR "defense") sourcelang:english',
        ),
        (
            "Trade Secret & Espionage Enforcement",
            '("trade secrets" OR "economic espionage" OR "insider threat" OR "export control") AND ("indicted" OR "charged" OR "stolen" OR "exfiltration") sourcelang:english',
        ),
    ]

    # Map existing normalized headlines to their primary URL and current source_count
    existing_rows = conn.execute(
        "SELECT article_url, title, source_count FROM insider_risk_triggers;"
    ).fetchall()
    seen_map: dict[str, dict] = {}
    for url, title, count in existing_rows:
        if title:
            seen_map[normalize_headline(title)] = {
                "url": url,
                "count": count or 1,
                "increment": 0,
            }

    new_rows = []
    for category, query_str in queries:
        params = {
            "query": query_str,
            "mode": "ArtList",
            "maxrecords": 40,
            "format": "json",
            "sort": "DateDesc",
            "timespan": "30d",
        }
        articles = []
        try:
            resp = requests.get(
                GDELT_DOC_URL,
                params=params,
                headers={"User-Agent": "OSINT-Dashboard-Portfolio/1.0"},
                timeout=30,
            )
            resp.raise_for_status()
            articles = resp.json().get("articles", [])
        except Exception as exc:
            print(f"GDELT fetch warning for '{category}': {exc}")

        time.sleep(2)  # Prevent GDELT rate-limiting between back-to-back queries

        for art in articles:
            url = art.get("url", "").strip()
            title = " ".join(art.get("title", "").split())
            if not url or not title:
                continue

            norm = normalize_headline(title)
            if norm in seen_map:
                # Only increment if this is a distinct outlet URL we haven't counted yet
                if url != seen_map[norm]["url"]:
                    seen_map[norm]["increment"] += 1
                continue

            domain = art.get("domain", "Unknown").strip()
            pub_date = art.get("seendate", "").strip()
            sector = classify_tech_sector(title)

            seen_map[norm] = {"url": url, "count": 1, "increment": 0}
            new_rows.append(
                [
                    url,
                    category,
                    sector,
                    title,
                    domain,
                    1,
                    pub_date,
                    now_utc,
                ]
            )

    # Sync any incremented source counts back into new_rows or existing SQLite rows
    for norm, meta in seen_map.items():
        if meta["increment"] > 0:
            updated = False
            for row in new_rows:
                if row[0] == meta["url"]:
                    row[5] += meta["increment"]
                    updated = True
                    break
            if not updated:
                conn.execute(
                    """
                    UPDATE insider_risk_triggers
                    SET source_count = source_count + ?, last_updated_utc = ?
                    WHERE article_url = ?;
                    """,
                    (meta["increment"], now_utc, meta["url"]),
                )

    if new_rows:
        conn.executemany(
            """
            INSERT INTO insider_risk_triggers (
                article_url, signal_category, tech_sector, title,
                source_domain, source_count, published_utc, last_updated_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(article_url) DO UPDATE SET
                signal_category = excluded.signal_category,
                tech_sector = excluded.tech_sector,
                title = excluded.title,
                source_domain = excluded.source_domain,
                source_count = excluded.source_count,
                published_utc = excluded.published_utc,
                last_updated_utc = excluded.last_updated_utc;
            """,
            new_rows,
        )

    conn.commit()
    return len(new_rows)


def main() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    with sqlite3.connect(DB_PATH) as conn:
        init_db(conn)
        kev_count = ingest_cisa_kev(conn, now_utc)
        target_count = ingest_economic_targets(conn, now_utc)
        trigger_count = ingest_insider_triggers(conn, now_utc)

    print(
        f"Sync complete ({now_utc}): {kev_count} CISA KEV records, "
        f"{target_count} high-value contract targets, {trigger_count} insider/espionage trigger signals."
    )


if __name__ == "__main__":
    main()