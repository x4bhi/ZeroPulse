"""CVSS vector parser and severity normalizer (v2.0, v3.0, v3.1, v4.0).

Avoids guessing: extracts exact metrics directly from official CVSS vector strings
and normalizes severity labels cleanly without fabricating missing fields.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SEVERITY_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "NONE": 0,
    "UNKNOWN": -1,
}

V3_METRIC_NAMES = {
    "AV": ("Attack Vector", {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}),
    "AC": ("Attack Complexity", {"L": "Low", "H": "High"}),
    "PR": ("Privileges Required", {"N": "None", "L": "Low", "H": "High"}),
    "UI": ("User Interaction", {"N": "None", "R": "Required"}),
    "S": ("Scope", {"U": "Unchanged", "C": "Changed"}),
    "C": ("Confidentiality", {"N": "None", "L": "Low", "H": "High"}),
    "I": ("Integrity", {"N": "None", "L": "Low", "H": "High"}),
    "A": ("Availability", {"N": "None", "L": "Low", "H": "High"}),
}

V4_METRIC_NAMES = {
    "AV": ("Attack Vector", {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}),
    "AC": ("Attack Complexity", {"L": "Low", "H": "High"}),
    "AT": ("Attack Requirements", {"N": "None", "P": "Present"}),
    "PR": ("Privileges Required", {"N": "None", "L": "Low", "H": "High"}),
    "UI": ("User Interaction", {"N": "None", "P": "Passive", "A": "Active"}),
    "VC": ("Vulnerable Confidentiality", {"H": "High", "L": "Low", "N": "None"}),
    "VI": ("Vulnerable Integrity", {"H": "High", "L": "Low", "N": "None"}),
    "VA": ("Vulnerable Availability", {"H": "High", "L": "Low", "N": "None"}),
    "SC": ("Subsequent Confidentiality", {"H": "High", "L": "Low", "N": "None"}),
    "SI": ("Subsequent Integrity", {"H": "High", "L": "Low", "N": "None"}),
    "SA": ("Subsequent Availability", {"H": "High", "L": "Low", "N": "None"}),
}

V2_METRIC_NAMES = {
    "AV": ("Access Vector", {"N": "Network", "A": "Adjacent Network", "L": "Local"}),
    "AC": ("Access Complexity", {"L": "Low", "M": "Medium", "H": "High"}),
    "Au": ("Authentication", {"N": "None", "S": "Single", "M": "Multiple"}),
    "C": ("Confidentiality Impact", {"N": "None", "P": "Partial", "C": "Complete"}),
    "I": ("Integrity Impact", {"N": "None", "P": "Partial", "C": "Complete"}),
    "A": ("Availability Impact", {"N": "None", "P": "Partial", "C": "Complete"}),
}


@dataclass(frozen=True)
class CvssEntry:
    version: str
    score: float
    severity: str
    vector: str
    source: str
    entry_type: str = "Secondary"


def score_to_severity(score: float | None, version: str | None = None) -> str:
    """Convert numeric CVSS base score to qualitative severity per FIRST/NVD thresholds."""
    if score is None:
        return "UNKNOWN"
    if version and version.startswith("2"):
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        return "LOW"
    if score == 0.0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


def normalize_severity(raw: str | None, score: float | None = None, version: str | None = None) -> str:
    if raw:
        cleaned = raw.strip().upper()
        if cleaned in SEVERITY_ORDER:
            return cleaned
    return score_to_severity(score, version)


def parse_vector_breakdown(vector: str | None) -> list[dict[str, str]]:
    """Parse CVSS v2/v3.x/v4.0 vector string into structured human-readable metrics."""
    if not vector:
        return []
    cleaned = vector.strip()
    is_v4 = cleaned.startswith("CVSS:4.")
    is_v3 = cleaned.startswith("CVSS:3.")
    if cleaned.startswith("(") and cleaned.endswith(")"):
        cleaned = cleaned[1:-1]

    parts = cleaned.split("/")
    if is_v4 or is_v3:
        parts = parts[1:]  # skip CVSS:X.Y prefix

    mapping = V4_METRIC_NAMES if is_v4 else (V3_METRIC_NAMES if is_v3 else V2_METRIC_NAMES)
    breakdown: list[dict[str, str]] = []
    for token in parts:
        if ":" not in token:
            continue
        code, val = token.split(":", 1)
        if code in mapping:
            label, val_map = mapping[code]
            breakdown.append(
                {
                    "code": code,
                    "metric": label,
                    "value": val,
                    "label": val_map.get(val, val),
                }
            )
        else:
            breakdown.append({"code": code, "metric": code, "value": val, "label": val})
    return breakdown


def select_best_cvss(entries: list[CvssEntry]) -> dict[str, Any]:
    """Deterministically pick primary/best CVSS per version and overall effective score.

    Priority for effective score:
    1. Highest CVSS major version (4.0 > 3.1 > 3.0 > 2.0)
    2. Within a version: Primary type (e.g. NVD) over Secondary (CNA/ADP)
    3. Higher score on tie
    """
    if not entries:
        return {
            "cvss_score": None,
            "cvss_version": None,
            "cvss_vector": None,
            "severity": "UNKNOWN",
            "cvss_v4_score": None,
            "cvss_v4_vector": None,
            "cvss_v4_severity": None,
            "cvss_v4_source": None,
            "cvss_v3_score": None,
            "cvss_v3_vector": None,
            "cvss_v3_severity": None,
            "cvss_v3_source": None,
            "cvss_v2_score": None,
            "cvss_v2_vector": None,
            "cvss_v2_severity": None,
            "cvss_v2_source": None,
            "all_cvss": [],
        }

    def version_rank(v: str) -> tuple[int, int]:
        if v.startswith("4"):
            return (4, 0)
        if v == "3.1":
            return (3, 1)
        if v.startswith("3"):
            return (3, 0)
        if v.startswith("2"):
            return (2, 0)
        return (1, 0)

    def pick_for_major(major: str) -> CvssEntry | None:
        subset = [e for e in entries if e.version.startswith(major)]
        if not subset:
            return None
        return max(
            subset,
            key=lambda e: (
                version_rank(e.version),
                1 if e.entry_type.lower() == "primary" else 0,
                1 if "nvd" in e.source.lower() else 0,
                e.score,
            ),
        )

    v4 = pick_for_major("4")
    v3 = pick_for_major("3")
    v2 = pick_for_major("2")
    best = v4 or v3 or v2 or entries[0]

    dedup: dict[tuple[str, str, str], CvssEntry] = {}
    for e in entries:
        key = (e.version, e.source, e.vector)
        if key not in dedup or e.entry_type.lower() == "primary":
            dedup[key] = e

    all_cvss = [
        {
            "version": e.version,
            "score": e.score,
            "severity": e.severity,
            "vector": e.vector,
            "source": e.source,
            "type": e.entry_type,
        }
        for e in sorted(
            dedup.values(),
            key=lambda item: (
                version_rank(item.version),
                1 if item.entry_type.lower() == "primary" else 0,
                item.score,
            ),
            reverse=True,
        )
    ]

    return {
        "cvss_score": best.score,
        "cvss_version": best.version,
        "cvss_vector": best.vector,
        "severity": best.severity,
        "cvss_v4_score": v4.score if v4 else None,
        "cvss_v4_vector": v4.vector if v4 else None,
        "cvss_v4_severity": v4.severity if v4 else None,
        "cvss_v4_source": v4.source if v4 else None,
        "cvss_v3_score": v3.score if v3 else None,
        "cvss_v3_vector": v3.vector if v3 else None,
        "cvss_v3_severity": v3.severity if v3 else None,
        "cvss_v3_source": v3.source if v3 else None,
        "cvss_v2_score": v2.score if v2 else None,
        "cvss_v2_vector": v2.vector if v2 else None,
        "cvss_v2_severity": v2.severity if v2 else None,
        "cvss_v2_source": v2.source if v2 else None,
        "all_cvss": all_cvss,
    }
