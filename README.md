# OSINT Dashboard — Fusing Information Into Intelligence

An automated open-source intelligence (OSINT) ingestion pipeline and interactive analytical dashboard designed to convert raw public vulnerability disclosures (initially, others to follow) into prioritized, decision-ready intelligence.

## Analytical Methodology & Design Philosophy
Raw threat feeds generate noise without structured triage. This pipeline applies deterministic tradecraft rules before data reaches the analyst interface:
1. **Automated Collection & Normalization:** Ingests public CISA Known Exploited Vulnerabilities (KEV) data daily via REST API, standardizing vendor naming, product metadata, and unstructured descriptions.
2. **Deterministic Triage Tiering:** Classifies incoming records into four priority tiers (`CRITICAL`, `HIGH`, `ELEVATED`, `STANDARD`) based on active ransomware exploitation status and disclosure recency.
3. **Human-in-the-Loop Governance:** Automation handles collection, deduplication, and baseline scoring so human analysts can focus on context, organizational exposure, and executive decision support.

## Architecture
* **Ingestion & ETL (`ingest.py`):** Python script fetching JSON payloads, normalizing fields, applying triage logic, and upserting records into SQLite.
* **Storage (`data/threat_intel.db`):** Relational SQLite database indexed by vendor, disclosure date, and triage priority.
* **Automation (`.github/workflows/ingest.yml`):** GitHub Actions workflow refreshing the database daily at 12:00 UTC.
* **Presentation (`app.py`):** Interactive Streamlit dashboard *(next phase)* enabling multi-criteria SQL filtering and executive summary views.

## Local Setup
```bash
pip install -r requirements.txt
python ingest.py