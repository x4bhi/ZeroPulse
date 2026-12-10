# ZeroPulse

**ZeroPulse** is an open source, real time CVE intelligence, CISA KEV, FIRST EPSS, SSVC decision, and vendor remediation radar built by **[@x4bhi](https://github.com/x4bhi)** with **FastAPI + SQLite (WAL + FTS5)** and **React + TypeScript + Tailwind CSS v4 + TanStack Table + Apache ECharts**.

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-cyan.svg)](LICENSE)
[![Author](https://img.shields.io/badge/Author-%40x4bhi-0ea5e9.svg)](https://github.com/x4bhi)
[![Python](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](backend/requirements.txt)
[![React](https://img.shields.io/badge/React-19-61dafb.svg)](frontend/package.json)

<p align="center">
  <img src="docs/screenshots/dashboard_dark.png" alt="ZeroPulse CVE Intelligence Dashboard Dark Theme" width="100%" />
</p>

- **Author:** [@x4bhi](https://github.com/x4bhi) (`Abhisht Pandey`)
- **Repository:** [https://github.com/x4bhi/ZeroPulse](https://github.com/x4bhi/ZeroPulse)
- **License:** Apache License 2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE))

## Screenshots

### Light Theme Overview
<p align="center">
  <img src="docs/screenshots/dashboard_light.png" alt="ZeroPulse CVE Intelligence Dashboard Light Theme" width="100%" />
</p>

### CVE Detail & Remediation Auditor Drawer
<p align="center">
  <img src="docs/screenshots/cve_detail_dark.png" alt="ZeroPulse CVE Detail Drawer and Remediation Evidence" width="100%" />
</p>

## Key Capabilities
- **Multi Source Vulnerability Intelligence:** Ingests CVEListV5 deltas, NVD API v2.0, CISA KEV, FIRST EPSS scores and history, OSV.dev, Red Hat Security Data, MSRC, ExploitDB, Nuclei Templates, and Geo CNA origins into a local SQLite WAL + FTS5 store.
- **Instant Full Text & Vendor Search:** Subsecond FTS5 search across CVE IDs, descriptions, CWEs, vendor advisories, remediations, and affected packages (`Ctrl+K` / `/` command palette).
- **Risk Prioritization & Triage:** Combines CVSS v4.0/v3.x/v2.0, EPSS probabilities, CISA KEV ransomware indicators, SSVC decision trees, saved watchlists, and scan triage.
- **Adaptive Dark & Light UI:** Clean dashboard interface built with BoardUI patterns, responsive layouts across desktop/tablet/mobile, and SEO optimized metadata.

## Data Sources
- **CVEListV5 (`CVE.org`):** Day zero CNA/ADP delta updates.
- **NVD API v2.0:** Normalized CVSS v4.0/v3.x/v2.0 scores, CWEs, and CPE 2.3 version ranges.
- **CISA KEV:** Actively exploited vulnerabilities and ransomware campaign indicators.
- **FIRST EPSS:** 30 day exploitation probability, percentile, and daily history snapshots.
- **OSV.dev / GHSA:** Ecosystem package and fixed version ranges.
- **Red Hat & MSRC:** Official vendor statements, errata, and KB remediation records.
- **ExploitDB + Nuclei Templates:** Public PoC and scanner template coverage.

## Quick Start

> **Note for GitHub clones:** The local SQLite database (`backend/data/*.db`) is excluded from Git because live feed snapshots exceed GitHub's 100 MB limit. Clone the repository and hydrate your own fresh local database with `sync-feeds.bat` or `sync_cli.py`.

```powershell
git clone https://github.com/x4bhi/ZeroPulse.git
cd ZeroPulse
```

### 1. Backend Setup (Python 3.11+)
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 2. Hydrate Live CVE Feeds
```powershell
cd backend
.\.venv\Scripts\python.exe sync_cli.py --feeds cvelist_v5 nvd cisa_kev first_epss osv exploits hydrate_db redhat geo_cna --nvd-days 14 --nvd-max-pages 12 --cvelist-limit 500 --osv-limit 50
```
On Windows, double-click `sync-feeds.bat` anytime to refresh feeds.

### 3. Build Frontend & Run Dashboard
```powershell
cd frontend
npm ci
npm run build
cd ..\backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000`. On Windows, `start-dashboard.bat` starts the server on `:8000` and launches your browser automatically.

For frontend hot reload during development:
```powershell
cd frontend
npm run dev
```

### 4. Run Tests
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```

## Production Deployment & SEO Notes
- `backend/app/main.py` serves `frontend/dist` directly on port `8000` (single origin API + SPA) along with `/robots.txt`, `/sitemap.xml`, `/manifest.webmanifest`, `/og_preview.png`, Open Graph tags, Twitter Cards, and JSON-LD `SoftwareApplication` metadata in `frontend/index.html`.
- Update `frontend/public/sitemap.xml` and Open Graph URLs in `frontend/index.html` with your public domain when hosting behind a reverse proxy or custom domain.

## Copyright, License & Mandatory Attribution

Copyright (c) 2026 **x4bhi** ([https://github.com/x4bhi](https://github.com/x4bhi)).

ZeroPulse is licensed under the **Apache License, Version 2.0** (see [LICENSE](LICENSE)) with a mandatory attribution [NOTICE](NOTICE).  
If you use, fork, modify, redistribute, or publicly deploy ZeroPulse (in source or built form), **you must preserve original copyright notices and credit the author**:

> Powered by **ZeroPulse** by **[@x4bhi](https://github.com/x4bhi)** (`https://github.com/x4bhi/ZeroPulse`)

Retaining the [NOTICE](NOTICE) file, footer attribution, and author metadata satisfies Section 4(c) and 4(d) of the Apache License 2.0.
