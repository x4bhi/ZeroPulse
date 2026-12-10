"""ZeroPulse CVE Intelligence — Feed Sync CLI.

Author: @x4bhi (https://github.com/x4bhi)
Copyright (c) 2026 x4bhi. Retain original attribution when redistributing.
"""

from __future__ import annotations

import argparse
import json

from app.config import get_settings
from app.db import init_db
from app.ingest.runner import ALL_FEEDS, run_sync_feeds


def main() -> None:
    parser = argparse.ArgumentParser(description="ZeroPulse CVE Intelligence Feed Sync CLI")
    parser.add_argument(
        "--feeds",
        nargs="+",
        default=["cvelist_v5", "nvd", "cisa_kev", "first_epss", "exploits", "hydrate_db"],
        choices=list(ALL_FEEDS),
        help="Feeds to synchronize",
    )
    parser.add_argument("--nvd-days", type=int, default=14)
    parser.add_argument("--nvd-max-pages", type=int, default=10)
    parser.add_argument("--cvelist-limit", type=int, default=300)
    parser.add_argument("--osv-limit", type=int, default=50)
    args = parser.parse_args()

    settings = get_settings()
    init_db(settings.db_path)
    results = run_sync_feeds(
        settings=settings,
        feeds=args.feeds,
        nvd_days=args.nvd_days,
        nvd_max_pages=args.nvd_max_pages,
        cvelist_limit=args.cvelist_limit,
        osv_limit=args.osv_limit,
    )
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
