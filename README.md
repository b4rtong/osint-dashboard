# OSINT Fusion Workbench: Strategic Insider Threat & Economic Espionage Risk Dashboard

An automated, zero-API-key open-source intelligence (OSINT) pipeline and decision-support workbench built to fuse multi-domain public telemetry into executive-ready risk assessments. 

Rather than functioning as a generic cyber feed aggregator, this system models **strategic insider threat, economic espionage targeting, and technical vulnerability convergence**—demonstrating 0-to-1 analytical tradecraft, source separation, and automated data engineering.

🔗 **Live Interactive Dashboard:** [https://osint-dashboard3.streamlit.app/]

---

## Analytical Tradecraft & Methodology

The workbench applies structured intelligence tradecraft principles to separate raw data noise from actionable risk indicators:

* **Multi-Source Fusion & Source Separation:** Ingests and normalizes three distinct public intelligence streams into a relational SQLite store (`data/threat_intel.db`):
  1. **USAspending.gov API:** Tracks high-value federal R&D and defense contract awards across emerging technology verticals (Artificial Intelligence, Semiconductors, Quantum, Biotech, and Aerospace) to identify prime corporate targets for foreign intelligence collection and elicitation.
  2. **Google News RSS (XML):** Captures organizational and workforce stress indicators (mass layoffs, corporate restructuring) alongside active trade-secret theft and economic espionage enforcement actions.
  3. **CISA Known Exploited Vulnerabilities (KEV):** Monitors actively exploited technical attack surfaces and ransomware-linked vulnerabilities across enterprise and defense vendors.
* **Token-Overlap Deduplication & Narrative Velocity:** News feeds routinely flood analysts with syndicated reprints and rewritten headlines covering the same underlying event. The ingestion engine strips outlet suffixes and stop words, extracts core content tokens, and consolidates stories sharing 3–4+ significant keywords into a single record—tracking total pickup volume (`# of Sources`) as a proxy for narrative velocity.
* **Cross-Thread Entity Convergence:** Dynamically correlates high-value contract recipients against external news stressors and CISA KEV vendor advisories, surfacing entities experiencing simultaneous financial/workforce pressure, IP exposure, and active technical vulnerabilities (with direct NVD CVE linking).
* **Deterministic Triage & Executive BLUF Synthesis:** Applies rule-based risk tiering (`TIER 1`–`TIER 3` corporate targeting; `CRITICAL`–`STANDARD` vulnerability priority) paired with an editable Bottom Line Up Front (BLUF) analyst assessment panel for executive briefings.

---

## System Architecture

```text
┌─────────────────────────┐     ┌─────────────────────────┐     ┌─────────────────────────┐
│    USAspending.gov      │     │     Google News RSS     │     │        CISA KEV         │
│  (Federal R&D/Defense)  │     │  (Stress & Espionage)   │     │   (Exploited CVEs)      │
└────────────┬────────────┘     └────────────┬────────────┘     └────────────┬────────────┘
             │                               │                               │
             └───────────────────────────────┼───────────────────────────────┘
                                             ▼
                             ┌───────────────────────────────┐
                             │           ingest.py           │
                             │  • Automated GitHub Actions   │
                             │  • Sector Classification      │
                             │  • Token-Overlap Dedupe       │
                             │  • Schema Self-Migration      │
                             └───────────────┬───────────────┘
                                             ▼
                             ┌───────────────────────────────┐
                             │     data/threat_intel.db      │
                             │  (Normalized SQLite Storage)  │
                             └───────────────┬───────────────┘
                                             ▼
                             ┌───────────────────────────────┐
                             │            app.py             │
                             │  • Interactive Streamlit UI   │
                             │  • Cross-Thread Convergence   │
                             │  • Clickable NVD/Source Links │
                             │  • Live Analyst BLUF Panel    │
                             └───────────────────────────────┘

```

### Tech Stack

* **Ingestion & NLP Normalization:** Python 3.11 (`requests`, `xml.etree.ElementTree`, `re`, `sqlite3`)
* **Database Layer:** SQLite (`data/threat_intel.db`) with automated schema migration and `UPSERT` state management
* **Frontend & Analytics:** Streamlit & Pandas (`st.dataframe` with custom `LinkColumn` regex formatting and dynamic column visibility controls)
* **Automation / CI-CD:** GitHub Actions scheduled daily cron workflow (`Daily OSINT Feed Ingestion`) with zero external API keys or paid infrastructure

---

## Repository Structure

```text
├── .github/workflows/
│   └── ingest.yml           # Automated daily GitHub Actions ingestion & commit workflow
├── data/
│   └── threat_intel.db      # Self-updating SQLite database powering the live dashboard
├── app.py                   # Multi-tab Streamlit workbench & cross-thread correlation UI
├── ingest.py                # ETL pipeline, sector classifier, and token-overlap deduplicator
├── requirements.txt         # Minimal Python dependencies (streamlit, pandas, requests)
└── README.md                # System overview and analytical methodology

```

---

## Local Setup & Execution

To run the ingestion pipeline and dashboard locally:

```bash
# 1. Clone the repository
git clone [https://github.com/b4rtong/osint-dashboard.git](https://github.com/b4rtong/osint-dashboard.git)
cd osint-dashboard

# 2. Create a virtual environment and install dependencies
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt

# 3. Run the ingestion pipeline to populate SQLite
python ingest.py

# 4. Launch the Streamlit workbench
streamlit run app.py

```

---

## Disclaimer

All data ingested and displayed by this application is derived exclusively from publicly available, unclassified open-source feeds (CISA, USAspending.gov, and public news RSS endpoints). Entity convergence indicators represent automated open-source correlation hypotheses for analytical triage and do not constitute formal attribution or legal findings.

```
