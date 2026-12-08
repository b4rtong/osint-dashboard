import re
import sqlite3
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import datetime, timezone, timedelta
from pathlib import Path
from email.utils import parsedate_to_datetime
import requests

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
USASPENDING_URL = "https://api.usaspending.gov/api/v2/search/spending_by_award/"
GOOGLE_NEWS_RSS_URL = "https://news.google.com/rss/search"
DB_PATH = Path("data/threat_intel.db")
SEC_TICKERS_URL = "https://www.sec.gov/files/company_tickers.json"
SEC_SUBMISSIONS_URL = "https://data.sec.gov/submissions/CIK{cik}.json"
# SEC requires a descriptive User-Agent in "AppName ContactEmail" format
SEC_HEADERS = {"User-Agent": "OSINT-Convergence-Dashboard b4rtong@users.noreply.github.com"}

TECH_SECTORS = {
    "Artificial Intelligence & Autonomy": ["artificial intelligence", "machine learning", "autonomous", "neural", "ai "],
    "Semiconductors & Microelectronics": ["semiconductor", "microelectronics", "foundry", "integrated circuit", "wafer", "chip"],
    "Quantum & Advanced Computing": ["quantum", "supercomputing", "cryptographic", "photonics"],
    "Biotech & Life Sciences": ["biotech", "genomic", "pharmaceutical", "biodefense", "mrna"],
    "Aerospace & Defense Systems": ["aerospace", "hypersonic", "satellite", "propulsion", "radar", "defense"],
}


def init_db(conn: sqlite3.Connection) -> None:
    """Create normalized tables and auto-migrate existing schemas."""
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

    cols = {row[1] for row in conn.execute("PRAGMA table_info(insider_risk_triggers);").fetchall()}
    if "source_count" not in cols:
        conn.execute("ALTER TABLE insider_risk_triggers ADD COLUMN source_count INTEGER NOT NULL DEFAULT 1;")

    trigger_cols = {
        row[1] for row in conn.execute("PRAGMA table_info(insider_risk_triggers);").fetchall()
    }
    if "last_seen_utc" not in trigger_cols:
        conn.execute("ALTER TABLE insider_risk_triggers ADD COLUMN last_seen_utc TEXT;")
        conn.execute(
            "UPDATE insider_risk_triggers SET last_seen_utc = COALESCE(last_updated_utc, published_utc);"
        )
        conn.commit()

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS entity_rank_history (
            recipient_name TEXT PRIMARY KEY,
            prev_rank INTEGER,
            curr_rank INTEGER,
            indicator_count INTEGER,
            total_obligations REAL,
            trend_symbol TEXT,
            updated_utc TEXT
        );
        """
    )
    conn.commit()


    # Compact any existing duplicate stories in insider_risk_triggers using the updated matcher
    existing = conn.execute(
        """
        SELECT article_url, signal_category, title, source_count
        FROM insider_risk_triggers
        ORDER BY source_count DESC, published_utc DESC;
        """
    ).fetchall()

    compacted: list[dict] = []
    urls_to_delete: list[tuple[str]] = []
    count_updates: list[tuple[int, str]] = []

    for url, cat, title, count in existing:
        tokens = extract_content_tokens(title or "")
        match = find_matching_story(tokens, cat, compacted)
        if match is not None:
            match["count"] += (count or 1)
            urls_to_delete.append((url,))
        else:
            compacted.append(
                {
                    "url": url,
                    "category": cat,
                    "tokens": tokens,
                    "original_count": count or 1,
                    "count": count or 1,
                }
            )

    for item in compacted:
        if item["count"] != item["original_count"]:
            count_updates.append((item["count"], item["url"]))

    if urls_to_delete:
        conn.executemany("DELETE FROM insider_risk_triggers WHERE article_url = ?;", urls_to_delete)
    if count_updates:
        conn.executemany("UPDATE insider_risk_triggers SET source_count = ? WHERE article_url = ?;", count_updates)
    if urls_to_delete or count_updates:
        conn.commit()


    conn.commit()


STOP_WORDS = {
    "a", "an", "the", "and", "or", "but", "if", "then", "else", "when",
    "at", "by", "for", "with", "about", "against", "between", "into",
    "through", "during", "before", "after", "above", "below", "to", "from",
    "up", "down", "in", "out", "on", "off", "over", "under", "again",
    "further", "once", "here", "there", "all", "any", "both", "each",
    "few", "more", "most", "other", "some", "such", "no", "nor", "not",
    "only", "own", "same", "so", "than", "too", "very", "can", "will",
    "just", "should", "now", "is", "are", "was", "were", "be", "been",
    "being", "have", "has", "had", "having", "do", "does", "did", "doing",
    "says", "said", "calls", "new", "amid", "as", "announce", "announces",
    "announced", "plans", "plan", "report", "reports", "reported", "amidst",
    "tech", "company", "firm", "giant", "maker", "industry", "workers",
    "could", "may", "might", "year", "years", "month", "months", "push",
}

SYNONYM_MAP = {
    # Layoff / restructuring actions -> 'layoff'
    "layoff": "layoff", "layoffs": "layoff", "laid": "layoff",
    "cut": "layoff", "cuts": "layoff", "cutting": "layoff",
    "slash": "layoff", "slashing": "layoff", "slashed": "layoff",
    "axe": "layoff", "axes": "layoff", "axing": "layoff",
    "reduce": "layoff", "reduces": "layoff", "reducing": "layoff",
    "reduction": "layoff", "reductions": "layoff",
    "downsize": "layoff", "downsizing": "layoff",
    "restructure": "layoff", "restructuring": "layoff",
    "job": "layoff", "jobs": "layoff", "workforce": "layoff",
    "workforces": "layoff", "headcount": "layoff", "staff": "layoff",
    "employees": "layoff", "roles": "layoff", "positions": "layoff",
    "elimination": "layoff", "eliminating": "layoff",
    # Sector & industry synonyms -> canonical sector token
    "biopharma": "biotech", "biotechs": "biotech", "pharma": "biotech",
    "pharmaceutical": "biotech", "lifesciences": "biotech", "sciences": "biotech",
    "chipmaker": "semiconductor", "chipmakers": "semiconductor",
    "chips": "semiconductor", "chip": "semiconductor", "foundry": "semiconductor",
    "defense": "aerospace", "military": "aerospace",
}


def extract_content_tokens(title: str) -> set[str]:
    """Strip outlet suffix, punctuation, numbers, and stop words; canonicalize synonyms."""
    base_title = title.rsplit(" - ", 1)[0]
    words = re.findall(r"[a-z]+", base_title.lower())
    tokens = set()
    for w in words:
        if len(w) <= 2 or w in STOP_WORDS:
            continue
        tokens.add(SYNONYM_MAP.get(w, w))
    return tokens


def find_matching_story(
    tokens: set[str],
    category: str,
    seen_stories: list[dict],
) -> dict | None:
    """Match stories using tighter entity/synonym overlap for workforce stress vs. enforcement."""
    if not tokens:
        return None

    best_match = None
    best_score = 0.0

    for story in seen_stories:
        if story["category"] != category:
            continue

        shared = tokens & story["tokens"]
        overlap_count = len(shared)
        union_count = len(tokens | story["tokens"])
        jaccard = overlap_count / union_count if union_count else 0.0

        if category == "Workforce Stress & Restructuring":
            # Match if they share 2+ specific non-generic tokens (e.g., company + 'layoff')
            # or have >= 30% token similarity
            is_match = (overlap_count >= 2 and shared != {"layoff"}) or (jaccard >= 0.30 and overlap_count >= 2)
        else:
            threshold = 4 if (len(tokens) >= 8 and len(story["tokens"]) >= 8) else 3
            is_match = overlap_count >= threshold

        if is_match:
            score = overlap_count + jaccard
            if score > best_score:
                best_score = score
                best_match = story

    return best_match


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
    lowered = f" {text.lower()} "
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

    data = None
    for attempt in range(1, 3):
        try:
            response = requests.post(USASPENDING_URL, json=payload, timeout=60)
            response.raise_for_status()
            data = response.json()
            break
        except requests.exceptions.RequestException as exc:
            print(f"[USASPENDING] Attempt {attempt}/2 failed: {exc}")
            if attempt == 2:
                print("[USASPENDING] Skipping update this run; preserving existing targets in SQLite.")
                return 0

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


def _normalize_corp_name(name: str) -> str:
    """Strip legal suffixes and punctuation to match USAspending names to SEC titles."""
    cleaned = re.sub(r"[^A-Z0-9\s]", " ", (name or "").upper())
    suffixes = {
        "INC", "INCORPORATED", "CORP", "CORPORATION", "CO", "COMPANY",
        "LLC", "LTD", "LIMITED", "LP", "PLC", "HOLDINGS", "GROUP",
        "INTERNATIONAL", "SYSTEMS", "TECHNOLOGIES", "SOLUTIONS", "THE",
    }
    tokens = [t for t in cleaned.split() if t not in suffixes]
    return " ".join(tokens).strip()


def ingest_sec_edgar_signals(conn: sqlite3.Connection, now_utc: str) -> int:
    """Resolve public contractors via SEC company_tickers.json and flag 30d Form 4 insider filings."""
    print("[SEC EDGAR] Starting SEC EDGAR Form 4 ingestion...")

    tables = [
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table';"
        ).fetchall()
    ]
    print(f"[SEC EDGAR] Database tables: {tables}")

    target_table = None
    existing_cols: set[str] = set()
    for tbl in tables:
        cols = {row[1] for row in conn.execute(f"PRAGMA table_info({tbl});").fetchall()}
        if "recipient_name" in cols:
            target_table = tbl
            existing_cols = cols
            break

    if not target_table:
        print("[SEC EDGAR] ERROR: No table with 'recipient_name' found.")
        return 0

    print(f"[SEC EDGAR] Using table '{target_table}' with columns: {sorted(existing_cols)}")

    if "ticker" not in existing_cols:
        conn.execute(f"ALTER TABLE {target_table} ADD COLUMN ticker TEXT;")
    if "market_signal" not in existing_cols:
        conn.execute(f"ALTER TABLE {target_table} ADD COLUMN market_signal TEXT DEFAULT '—';")

    try:
        resp = requests.get(SEC_TICKERS_URL, headers=SEC_HEADERS, timeout=30)
        print(f"[SEC EDGAR] company_tickers.json HTTP status: {resp.status_code}")
        resp.raise_for_status()
        raw_tickers = resp.json()
        print(f"[SEC EDGAR] Loaded {len(raw_tickers)} SEC company ticker entries.")
    except Exception as exc:
        print(f"[SEC EDGAR] ERROR fetching company_tickers.json: {exc}")
        return 0

    sec_lookup: dict[str, tuple[str, str]] = {}
    for entry in raw_tickers.values():
        norm = _normalize_corp_name(entry.get("title", ""))
        ticker = (entry.get("ticker") or "").strip()
        cik = str(entry.get("cik_str") or "").zfill(10)
        if norm and ticker and norm not in sec_lookup:
            sec_lookup[norm] = (ticker, cik)

    targets = conn.execute(
        f"SELECT DISTINCT recipient_name FROM {target_table};"
    ).fetchall()
    print(f"[SEC EDGAR] Found {len(targets)} distinct target(s) in '{target_table}'.")

    cutoff_30d = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%d")
    print(f"[SEC EDGAR] Checking Form 4 filings since {cutoff_30d}...")
    updated_count = 0

    # Parent-company overrides for defense subsidiaries & private entities
    parent_ticker_overrides: dict[str, tuple[str, str] | None] = {
        "RAYTHEON": ("RTX", "0000101829"),
        "HII MISSION": ("HII", "0001501585"),
        "SPACE EXPLORATION": None,  # Private company (avoid matching SPCX ETF)
    }

    for (recipient_name,) in targets:
        norm_target = _normalize_corp_name(recipient_name)
        if norm_target in parent_ticker_overrides:
            match = parent_ticker_overrides[norm_target]
            match_type = "parent_override"
        else:
            match = sec_lookup.get(norm_target)
            match_type = "exact"

        if not match and norm_target not in parent_ticker_overrides and len(norm_target.split()) >= 2:
            prefix = " ".join(norm_target.split()[:2])
            for sec_name, val in sec_lookup.items():
                if sec_name.startswith(prefix):
                    match = val
                    match_type = f"prefix('{prefix}')"
                    break

        if not match:
            print(f"  [MISS] '{recipient_name}' -> normalized='{norm_target}' (no SEC ticker match)")
            conn.execute(
                f"UPDATE {target_table} SET market_signal = 'Private / Unmatched' WHERE recipient_name = ?;",
                (recipient_name,),
            )
            continue

        ticker, cik = match
        print(f"  [MATCH:{match_type}] '{recipient_name}' -> {ticker} (CIK {cik})")
        try:
            sub_resp = requests.get(
                SEC_SUBMISSIONS_URL.format(cik=cik),
                headers=SEC_HEADERS,
                timeout=20,
            )
            sub_resp.raise_for_status()
            recent = sub_resp.json().get("filings", {}).get("recent", {})
            forms = recent.get("form", [])
            dates = recent.get("filingDate", [])

            form4_30d = sum(
                1 for f, d in zip(forms, dates) if f == "4" and d >= cutoff_30d
            )

            if form4_30d >= 3:
                signal = f"🚨 {form4_30d} Form 4s (30d) [{ticker}]"
            elif form4_30d > 0:
                signal = f"📊 {form4_30d} Form 4 (30d) [{ticker}]"
            else:
                signal = f"— No 30d Form 4 [{ticker}]"

            print(f"    -> Form 4s in last 30d: {form4_30d} | Signal='{signal}'")
            conn.execute(
                f"""
                UPDATE {target_table}
                SET ticker = ?, market_signal = ?
                WHERE recipient_name = ?;
                """,
                (ticker, signal, recipient_name),
            )
            updated_count += 1
        except Exception as exc:
            print(f"    -> ERROR querying submissions for {ticker} (CIK {cik}): {exc}")

    conn.commit()
    print(f"[SEC EDGAR] Finished. Updated {updated_count}/{len(targets)} target(s).")
    return updated_count


def _parse_rss_pubdate_iso(pub_date_str: str, fallback_iso: str) -> str:
    """Convert RSS pubDate (RFC 2822) into ISO-8601 UTC string for reliable sorting."""
    if not pub_date_str:
        return fallback_iso
    try:
        dt = parsedate_to_datetime(pub_date_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return fallback_iso


def ingest_insider_triggers(conn: sqlite3.Connection, now_utc: str) -> int:
    """Query Google News RSS for workforce stress/layoff spikes and trade-secret/espionage cases."""
    # Ensure schema has first_seen_utc, last_seen_utc, and last_run_increment
    existing_cols = {
        row[1] for row in conn.execute("PRAGMA table_info(insider_risk_triggers);").fetchall()
    }
    if "first_seen_utc" not in existing_cols:
        conn.execute("ALTER TABLE insider_risk_triggers ADD COLUMN first_seen_utc TEXT;")
        conn.execute(
            "UPDATE insider_risk_triggers SET first_seen_utc = COALESCE(last_updated_utc, ?);",
            (now_utc,),
        )
    if "last_seen_utc" not in existing_cols:
        conn.execute("ALTER TABLE insider_risk_triggers ADD COLUMN last_seen_utc TEXT;")
        conn.execute(
            "UPDATE insider_risk_triggers SET last_seen_utc = COALESCE(last_updated_utc, ?);",
            (now_utc,),
        )
    if "last_run_increment" not in existing_cols:
        conn.execute(
            "ALTER TABLE insider_risk_triggers ADD COLUMN last_run_increment INTEGER DEFAULT 0;"
        )

    # Reset per-run increment counter so only stories with new articles this run show Trending Up
    conn.execute("UPDATE insider_risk_triggers SET last_run_increment = 0;")

    queries = [
        (
            "Workforce Stress & Restructuring",
            '(layoffs OR "workforce reduction" OR restructuring) (semiconductor OR "artificial intelligence" OR aerospace OR biotech OR defense)',
        ),
        (
            "Trade Secret & Espionage Enforcement",
            '("trade secrets" OR "economic espionage" OR "insider threat" OR "export control") (indicted OR charged OR stolen OR guilty)',
        ),
    ]

    existing_rows = conn.execute(
        """
        SELECT article_url, signal_category, title, source_count,
               COALESCE(published_utc, ''), COALESCE(last_seen_utc, '')
        FROM insider_risk_triggers;
        """
    ).fetchall()

    seen_stories: list[dict] = []
    for url, cat, title, count, pub_iso, last_seen in existing_rows:
        if title:
            seen_stories.append(
                {
                    "orig_url": url,
                    "latest_url": url,
                    "latest_title": title,
                    "latest_source": None,
                    "latest_pub_iso": pub_iso,
                    "category": cat,
                    "tokens": extract_content_tokens(title),
                    "count": count or 1,
                    "increment": 0,
                    "is_new_cluster": False,
                }
            )

    new_rows = []
    for category, query_str in queries:
        encoded_q = urllib.parse.quote(query_str)
        rss_url = f"{GOOGLE_NEWS_RSS_URL}?q={encoded_q}&hl=en-US&gl=US&ceid=US:en"

        try:
            resp = requests.get(
                rss_url,
                headers={"User-Agent": "Mozilla/5.0 (OSINT-Dashboard/1.0)"},
                timeout=30,
            )
            resp.raise_for_status()
            root = ET.fromstring(resp.content)
            items = root.findall(".//item")
            print(f"Google News RSS fetched {len(items)} items for '{category}'.")
        except Exception as exc:
            print(f"Google News RSS error for '{category}': {exc}")
            items = []

        for item in items[:50]:
            raw_title = (item.findtext("title") or "").strip()
            link = (item.findtext("link") or "").strip()
            pub_date = (item.findtext("pubDate") or "").strip()
            source_el = item.find("source")
            source_name = (source_el.text or "").strip() if source_el is not None else ""

            if not raw_title or not link:
                continue

            if " - " in raw_title:
                clean_title, trailing_outlet = raw_title.rsplit(" - ", 1)
                if not source_name:
                    source_name = trailing_outlet.strip()
            else:
                clean_title = raw_title
                if not source_name:
                    source_name = "News Source"

            clean_title = clean_title.strip()
            pub_iso = _parse_rss_pubdate_iso(pub_date, now_utc)
            tokens = extract_content_tokens(clean_title)
            if not tokens:
                continue

            matched = find_matching_story(tokens, category, seen_stories)
            if matched is not None:
                # Only count as a new addition if the article URL differs from the stored latest URL
                if link != matched["latest_url"] and link != matched["orig_url"]:
                    matched["increment"] += 1
                    # Update link, headline, and outlet if this article is newer (or equal timestamp)
                    if pub_iso >= (matched["latest_pub_iso"] or ""):
                        matched["latest_url"] = link
                        matched["latest_title"] = clean_title
                        matched["latest_source"] = source_name
                        matched["latest_pub_iso"] = pub_iso
                continue

            sector = classify_tech_sector(clean_title)
            story_entry = {
                "orig_url": link,
                "latest_url": link,
                "latest_title": clean_title,
                "latest_source": source_name,
                "latest_pub_iso": pub_iso,
                "category": category,
                "tokens": tokens,
                "count": 1,
                "increment": 0,
                "is_new_cluster": True,
            }
            seen_stories.append(story_entry)
            new_rows.append(
                [
                    link,
                    category,
                    sector,
                    clean_title,
                    source_name,
                    1,
                    pub_iso,
                    now_utc,  # first_seen_utc
                    now_utc,  # last_seen_utc
                    now_utc,  # last_updated_utc
                    0,        # last_run_increment
                ]
            )

    # Apply cluster updates for stories that gained new articles during this run
    for story in seen_stories:
        if story["increment"] > 0:
            if story["is_new_cluster"]:
                for row in new_rows:
                    if row[0] == story["orig_url"]:
                        row[0] = story["latest_url"]
                        row[3] = story["latest_title"]
                        if story["latest_source"]:
                            row[4] = story["latest_source"]
                        row[5] += story["increment"]
                        row[6] = story["latest_pub_iso"]
                        row[10] = story["increment"]
                        break
            else:
                conn.execute(
                    """
                    UPDATE insider_risk_triggers
                    SET article_url = ?,
                        title = ?,
                        source_domain = COALESCE(?, source_domain),
                        source_count = source_count + ?,
                        published_utc = ?,
                        last_seen_utc = ?,
                        last_updated_utc = ?,
                        last_run_increment = ?
                    WHERE article_url = ?;
                    """,
                    (
                        story["latest_url"],
                        story["latest_title"],
                        story["latest_source"],
                        story["increment"],
                        story["latest_pub_iso"],
                        now_utc,
                        now_utc,
                        story["increment"],
                        story["orig_url"],
                    ),
                )

    if new_rows:
        conn.executemany(
            """
            INSERT INTO insider_risk_triggers (
                article_url, signal_category, tech_sector, title,
                source_domain, source_count, published_utc,
                first_seen_utc, last_seen_utc, last_updated_utc, last_run_increment
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(article_url) DO UPDATE SET
                signal_category = excluded.signal_category,
                tech_sector = excluded.tech_sector,
                title = excluded.title,
                source_domain = excluded.source_domain,
                source_count = excluded.source_count,
                published_utc = excluded.published_utc,
                last_seen_utc = excluded.last_seen_utc,
                last_updated_utc = excluded.last_updated_utc,
                last_run_increment = excluded.last_run_increment;
            """,
            new_rows,
        )

    # Age out triggers with no new additions in the past 6 months (180 days)
    cutoff_iso = (datetime.now(timezone.utc) - timedelta(days=180)).strftime("%Y-%m-%dT%H:%M:%SZ")
    deleted = conn.execute(
        "DELETE FROM insider_risk_triggers WHERE COALESCE(last_seen_utc, published_utc) < ?;",
        (cutoff_iso,),
    ).rowcount
    conn.commit()
    print(f"[TRIGGERS] Pruned {deleted} stale trigger(s) older than 180 days.")

    return len(new_rows)


def main() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    with sqlite3.connect(DB_PATH) as conn:
        init_db(conn)
        kev_count = ingest_cisa_kev(conn, now_utc)
        target_count = ingest_economic_targets(conn, now_utc)
        edgar_count = ingest_sec_edgar_signals(conn, now_utc)
        trigger_count = ingest_insider_triggers(conn, now_utc)

    print(
        f"Ingestion complete ({now_utc}): "
        f"KEV={kev_count}, Targets={target_count}, EDGAR={edgar_count}, Triggers={trigger_count}"
    )


def get_entity_token(name: str) -> str:
    for raw_word in name.split():
        cleaned = raw_word.lower().strip(",.&()")
        if len(cleaned) >= 4 and cleaned not in CORPORATE_NOISE:
            return cleaned
    return ""


def update_entity_rankings(conn: sqlite3.Connection) -> None:
    """Compute entity convergence rankings and record up/down trend arrows across ingestion runs."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    targets = conn.execute(
        """
        SELECT recipient_name, SUM(award_amount) AS total_obligations
        FROM economic_targets
        GROUP BY recipient_name;
        """
    ).fetchall()

    kev_vendors = [
        row[0].lower()
        for row in conn.execute("SELECT DISTINCT vendor_project FROM vulnerabilities WHERE vendor_project IS NOT NULL;").fetchall()
    ]
    stress_titles = [
        row[0].lower()
        for row in conn.execute(
            "SELECT title FROM insider_risk_triggers WHERE signal_category = 'Workforce Stress & Restructuring';"
        ).fetchall()
    ]
    esp_titles = [
        row[0].lower()
        for row in conn.execute(
            "SELECT title FROM insider_risk_triggers WHERE signal_category = 'Trade Secret & Espionage Enforcement';"
        ).fetchall()
    ]

    scored_entities = []
    for recipient_name, total_obligations in targets:
        token = get_entity_token(recipient_name or "")
        indicators = 0
        if token:
            if any(token in v for v in kev_vendors):
                indicators += 1
            if any(token in t for t in stress_titles):
                indicators += 1
            if any(token in t for t in esp_titles):
                indicators += 1
        scored_entities.append((recipient_name, indicators, float(total_obligations or 0.0)))

    # Sort by indicator count DESC first, then total obligations DESC
    scored_entities.sort(key=lambda x: (x[1], x[2]), reverse=True)

    prior_ranks = {
        row[0]: row[1]
        for row in conn.execute("SELECT recipient_name, curr_rank FROM entity_rank_history;").fetchall()
    }

    for new_rank, (recipient_name, indicators, total_obligations) in enumerate(scored_entities, start=1):
        old_rank = prior_ranks.get(recipient_name)
        if old_rank is None:
            trend = "▲" if indicators > 0 else "—"
        elif new_rank < old_rank:
            trend = "▲"
        elif new_rank > old_rank:
            trend = "▼"
        else:
            trend = "—"

        conn.execute(
            """
            INSERT INTO entity_rank_history (
                recipient_name, prev_rank, curr_rank, indicator_count, total_obligations, trend_symbol, updated_utc
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(recipient_name) DO UPDATE SET
                prev_rank = entity_rank_history.curr_rank,
                curr_rank = excluded.curr_rank,
                indicator_count = excluded.indicator_count,
                total_obligations = excluded.total_obligations,
                trend_symbol = excluded.trend_symbol,
                updated_utc = excluded.updated_utc;
            """,
            (recipient_name, old_rank, new_rank, indicators, total_obligations, trend, now_iso),
        )

    conn.commit()
    print(f"[RANKINGS] Updated convergence rank deltas for {len(scored_entities)} entities.")
    
    print(
        f"Sync complete ({now_utc}): {kev_count} CISA KEV records, "
        f"{target_count} high-value contract targets, {trigger_count} insider/espionage trigger signals."
    )


if __name__ == "__main__":
    main()