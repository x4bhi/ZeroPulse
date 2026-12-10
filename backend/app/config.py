"""ZeroPulse configuration settings loaded from environment variables with safe defaults.

Author: @x4bhi (https://github.com/x4bhi)
Copyright (c) 2026 x4bhi.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(
    os.environ.get("ZEROPULSE_DATA_DIR")
    or os.environ.get("VULNTRACKER_DATA_DIR")
    or (BASE_DIR / "data")
)
DB_PATH = Path(
    os.environ.get("ZEROPULSE_DB_PATH")
    or os.environ.get("VULNTRACKER_DB_PATH")
    or (DATA_DIR / "vulntracker.db")
)


@dataclass(frozen=True)
class Settings:
    db_path: Path = DB_PATH
    nvd_api_key: str | None = field(
        default_factory=lambda: os.environ.get("NVD_API_KEY") or None
    )
    github_token: str | None = field(
        default_factory=lambda: os.environ.get("GITHUB_TOKEN") or None
    )
    cors_origins: tuple[str, ...] = (
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    )
    request_timeout_s: float = 45.0
    enable_on_demand_hydration: bool = True

    # Official primary feed URLs
    cisa_kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/"
        "known_exploited_vulnerabilities.json"
    )
    first_epss_api_url: str = "https://api.first.org/data/v1/epss"
    first_epss_csv_url: str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    cvelist_delta_log_url: str = (
        "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
    )
    cvelist_raw_base_url: str = (
        "https://raw.githubusercontent.com/CVEProject/cvelistV5/main"
    )
    osv_api_url: str = "https://api.osv.dev/v1"
    exploitdb_csv_url: str = (
        "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
    )
    nuclei_cves_url: str = (
        "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
    )
    redhat_api_base_url: str = "https://access.redhat.com/hydra/rest/securitydata"
    msrc_api_base_url: str = "https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability"
    cna_list_url: str = (
        "https://raw.githubusercontent.com/CVEProject/cve-website/dev/src/assets/data/CNAsList.json"
    )
    nvd_sources_url: str = "https://services.nvd.nist.gov/rest/json/source/2.0"


def get_settings() -> Settings:
    return Settings()
