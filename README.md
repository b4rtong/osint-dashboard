# Corporate Risk & Insider Threat Convergence Dashboard

An automated Open-Source Intelligence (OSINT) dashboard that tracks corporate risk convergence across major federal contractors and technology enterprises. Built on **Python**, **SQLite**, and **Streamlit**, the platform ingests live public datasets, deduplicates developing news stories into velocity-ranked clusters, and cross-references financial exposure, cyber vulnerabilities, workforce stressors, economic espionage cases, and executive insider trading activity in a single Convergence Matrix.

**Live Application:** [osint-dashboard3.streamlit.app](https://osint-dashboard3.streamlit.app/)

---

## Analytical Methodology & Convergence Thesis

Traditional security and risk feeds operate in silos: vulnerability alerts live in one queue, financial and contract disclosures in another, and workforce or legal news in raw RSS streams. This dashboard operationalizes an **all-source convergence model** designed to highlight where technical exposure and organizational stress overlap:

1. **Financial Footprint (`USAspending.gov`):** Identifies high-value federal R&D and defense prime contractors by obligated award volume.
2. **Technical Exposure (`CISA KEV`):** Maps active, known exploited vulnerabilities to vendor ecosystems.
3. **Human & Organizational Stressors (`Google News RSS`):** Tracks layoffs, restructuring, executive departures, and workforce turbulence.
4. **Economic Espionage & IP Theft (`Google News RSS`):** Monitors trade-secret litigation, insider theft, and foreign intelligence collection cases.
5. **Market & Insider Signals (`SEC EDGAR`):** Resolves public contractors via the SEC `company_tickers.json` registry (including defense subsidiary parent-ticker resolution for entities such as Raytheon/`RTX` and HII/`HII`, while filtering private entities like SpaceX) and flags spikes in executive **Form 4** beneficial ownership filings over a trailing 30-day window.

When multiple independent indicators converge on a single entity, the dashboard increments its composite **Indicator Count** to surface high-priority targets for deeper analyst review.

---

## Signal-to-Noise Engineering & Story Velocity Ranking

To prevent raw news feeds from flooding the interface with duplicate headlines, `ingest.py` normalizes headlines, clusters multi-outlet coverage of the same event, tracks source corroboration (`source_count`), and records cluster timestamps (`first_seen_utc`, `last_seen_utc`, and `last_run_increment`).

On the frontend, `apply_stressor_ranking` classifies and orders every story cluster across four velocity tiers:

| Tier | Badge | Criteria |
| :--- | :--- | :--- |
| **1. Breaking** | `🚨 Breaking` | First ingested or published within the last **24 hours** |
| **2. Trending Up** | `▲` | Existing story cluster that added **new corroborating outlets** on the latest run |
| **3. Steady** | `—` | Active story cluster updated within **48 hours** with no new outlet surge |
| **4. Cooling** | `▼` | Older cluster with no new reporting activity in **over 48 hours** |

Within each tier, clusters are ranked by **source corroboration count** (descending) and **recency** (descending) so multi-outlet developments consistently rise above single-source noise.

---

## Architecture & Tech Stack

* **Data Ingestion (`ingest.py`):**
  * Queries REST/JSON endpoints for **USAspending.gov**, **CISA Known Exploited Vulnerabilities (KEV)**, **SEC EDGAR** (`company_tickers.json` and `submissions/CIK*.json`), and targeted **Google News RSS** feeds.
  * Normalizes entity names, strips corporate suffixes, applies parent-company overrides for defense subsidiaries, deduplicates story clusters, and migrates schema columns safely.
* **Relational Storage (`data/threat_intel.db`):**
  * **SQLite** database persisting `economic_targets`, `insider_risk_triggers`, `vulnerabilities`, and `entity_rank_history`.
* **Interactive Frontend (`app.py`):**
  * **Streamlit** multi-tab interface featuring cross-thread entity correlation, trend velocity badges, clickable publisher hyperlinks, and dynamic filtering.

---

## Repository Structure

```text
osint-dashboard/
├── app.py                  # Streamlit frontend, Convergence Matrix, and velocity ranking UI
├── ingest.py               # Automated ETL pipeline (USAspending, CISA KEV, RSS, SEC EDGAR)
├── data/
│   └── threat_intel.db     # SQLite relational database storing normalized OSINT records
└── requirements.txt        # Python dependencies
```

---

## Running Locally

1. **Clone the repository:**
   ```bash
   git clone https://github.com/bartonhero/osint-dashboard.git
   cd osint-dashboard
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the ingestion pipeline to refresh `data/threat_intel.db`:**
   ```bash
   python ingest.py
   ```

4. **Launch the Streamlit dashboard:**
   ```bash
   streamlit run app.py
   ```

---

## Data Sources & Fair Use

* **USAspending.gov API:** Federal prime award obligations (public domain).
* **CISA Known Exploited Vulnerabilities Catalog:** Federal cyber vulnerability advisories (public domain).
* **SEC EDGAR Public JSON APIs:** Corporate CIK mappings and Form 4 filing metadata (accessed with compliant descriptive `User-Agent` headers).
* **Google News RSS:** Aggregated public news headlines linked directly to original publishers.