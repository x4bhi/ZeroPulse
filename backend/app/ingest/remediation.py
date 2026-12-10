"""All-vendor remediation, backport build & product status extraction + Red Hat / MSRC enrichers."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any
from urllib.parse import urlparse

import httpx

from app.config import Settings
from app.db import json_loads_safe, refresh_remediation_cache, utc_now_iso

RH_ADVISORY_RE = re.compile(r"\b(RH(?:SA|BA|EA)-\d{4}:\d+)\b", re.IGNORECASE)
DEBIAN_ADVISORY_RE = re.compile(r"\b((?:DSA|DLA)-\d+(?:-\d+)?)\b", re.IGNORECASE)
UBUNTU_ADVISORY_RE = re.compile(r"\b(USN-\d+-\d+)\b", re.IGNORECASE)
DELL_DSA_RE = re.compile(r"\b(DSA-\d{4}-\d+)\b", re.IGNORECASE)
HPE_DOC_RE = re.compile(r"(emr_na-[a-z0-9]+|hpesb[a-z0-9]+)", re.IGNORECASE)
CISCO_SA_RE = re.compile(r"\b(cisco-sa-[a-z0-9-]+)\b", re.IGNORECASE)
VMWARE_SA_RE = re.compile(r"\b(VMSA-\d{4}-\d+)\b", re.IGNORECASE)
GHSA_RE = re.compile(r"\b(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b", re.IGNORECASE)
FORTINET_RE = re.compile(r"\b(FG-IR-\d{2}-\d+)\b", re.IGNORECASE)
RPM_OR_DIST_BACKPORT_RE = re.compile(
    r"(?:\.el\d|deb\d|\+deb|~esm|ubuntu|amzn|fc\d+|rhel\d|-\d+\.\d*\.el)",
    re.IGNORECASE,
)

OS_VENDORS = {
    "debian",
    "canonical",
    "ubuntu",
    "microsoft",
    "suse",
    "opensuse",
    "alpine",
    "rockylinux",
    "rocky",
    "almalinux",
    "alma",
    "oracle linux",
    "amazon",
    "apple",
    "google",
    "freebsd",
    "netbsd",
    "openbsd",
    "linux",
    "fedoraproject",
    "fedora",
}

_VENDOR_ALIASES = {
    "redhat": "Red Hat",
    "red_hat": "Red Hat",
    "red hat": "Red Hat",
    "red hat, inc.": "Red Hat",
    "microsoft": "Microsoft",
    "hp_inc.": "HP Inc.",
    "hp inc.": "HP Inc.",
    "hp": "HP Inc.",
    "hpe": "HPE",
    "hewlett_packard_enterprise": "HPE",
    "hewlett packard enterprise": "HPE",
    "dell": "Dell",
    "dell_emc": "Dell",
    "emc": "Dell",
    "oracle": "Oracle",
    "linux": "Linux",
    "linux_kernel": "Linux",
    "apple": "Apple",
    "cisco": "Cisco",
    "google": "Google",
    "adobe": "Adobe",
    "apache": "Apache",
    "ibm": "IBM",
    "vmware": "VMware",
    "broadcom": "Broadcom / VMware",
    "fortinet": "Fortinet",
    "nvidia": "NVIDIA",
    "lenovo": "Lenovo",
    "qualcomm": "Qualcomm",
    "hitachi": "Hitachi",
    "jetbrains": "JetBrains",
    "ffmpeg": "FFmpeg",
    "debian": "Debian",
    "canonical": "Ubuntu (Canonical)",
    "ubuntu": "Ubuntu (Canonical)",
    "suse": "SUSE / openSUSE",
    "opensuse": "SUSE / openSUSE",
    "fedoraproject": "Fedora",
    "fedora": "Fedora",
    "paloaltonetworks": "Palo Alto Networks",
    "juniper": "Juniper Networks",
    "wordfence": "Wordfence",
    "patchstack": "Patchstack",
}

_FIX_STATE_ALIASES = {
    "fixed": "Fixed",
    "patched": "Fixed",
    "fixed / patched": "Fixed",
    "backported": "Backported",
    "fixed in a different release": "Fixed in a Different Release",
    "affected": "Affected",
    "not affected": "Not Affected",
    "unaffected": "Not Affected",
    "will not fix": "Will Not Fix",
    "fix deferred": "Fix Deferred",
    "out of support scope": "Out of Support Scope",
    "under investigation": "Under Investigation",
    "advisory available": "Advisory Available",
}


def normalize_vendor_name(raw: str | None) -> str:
    val = (raw or "").strip()
    if not val:
        return ""
    low = val.lower()
    if low in _VENDOR_ALIASES:
        return _VENDOR_ALIASES[low]
    if "_" in val:
        cleaned = " ".join(p.capitalize() for p in val.split("_") if p)
        return _VENDOR_ALIASES.get(cleaned.lower(), cleaned)
    if val.islower() and len(val) > 2:
        return val.capitalize()
    return val


def normalize_fix_state(raw: str | None) -> str:
    val = (raw or "").strip()
    if not val:
        return "Advisory Available"
    return _FIX_STATE_ALIASES.get(val.lower(), val)


def _dedup_key(*parts: str) -> str:
    raw = "|".join(p.strip().lower() for p in parts)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:24]


def _split_rh_package(pkg_str: str) -> tuple[str, str]:
    raw = (pkg_str or "").strip()
    if not raw:
        return "", ""
    if ":" in raw and "/" in raw.split(":", 1)[0]:
        img, tag = raw.split(":", 1)
        return img.strip(), tag.strip()
    m = re.match(r"^(.+?)-(\d[^-]*-[^-]+)$", raw)
    if m:
        return m.group(1), m.group(2)
    return raw, raw


def _detect_hw_component_hint(text: str, fallback: str) -> str:
    low = text.lower()
    hints: list[str] = []
    if "bios" in low or "uefi" in low:
        hints.append("BIOS / UEFI")
    if "firmware" in low:
        hints.append("Firmware")
    if "ilo" in low:
        hints.append("iLO Management")
    if "idrac" in low:
        hints.append("iDRAC Management")
    if "proliant" in low:
        hints.append("ProLiant Server")
    if "poweredge" in low:
        hints.append("PowerEdge Server")
    if "recoverpoint" in low:
        hints.append("RecoverPoint")
    if "driver" in low:
        hints.append("Driver")
    if "storage" in low or "powerscale" in low or "unity" in low or "nimble" in low:
        hints.append("Storage System")
    return ", ".join(dict.fromkeys(hints)) if hints else fallback


_RH_CAT_RE = re.compile(r"\b(?:red hat|redhat|rhel)\b", re.IGNORECASE)
_HPE_CAT_RE = re.compile(r"\b(?:hpe|hewlett[\s_-]+packard|hp inc\.?)\b", re.IGNORECASE)
_DELL_CAT_RE = re.compile(r"\b(?:dell|emc|dell[\s_-]+emc)\b", re.IGNORECASE)
_OS_VENDORS_RE = re.compile(
    r"\b(?:" + "|".join(re.escape(v) for v in sorted(OS_VENDORS, key=len, reverse=True)) + r")\b",
    re.IGNORECASE,
)


def _vendor_category_for(vendor_name: str, ecosystem: str = "") -> str:
    v_low = f"{vendor_name} {ecosystem}".lower()
    if _RH_CAT_RE.search(v_low):
        return "Red Hat"
    if _HPE_CAT_RE.search(v_low):
        return "HPE"
    if _DELL_CAT_RE.search(v_low):
        return "Dell"
    if _OS_VENDORS_RE.search(v_low) or ecosystem.lower() == "os":
        return "OS"
    return "Other"


def _apply_cross_release_classification(rows: list[dict[str, Any]]) -> None:
    """Mark branch rows as 'Fixed in a Different Release' when the same vendor fixed another branch."""
    fixed_vendors: set[str] = set()
    for r in rows:
        st = normalize_fix_state(r.get("fix_state"))
        vkey = normalize_vendor_name(r.get("vendor_name")).lower() or r.get("vendor_category", "").lower()
        if vkey and st in ("Fixed", "Backported"):
            fixed_vendors.add(vkey)

    for r in rows:
        st = normalize_fix_state(r.get("fix_state"))
        r["fix_state"] = st
        vkey = normalize_vendor_name(r.get("vendor_name")).lower() or r.get("vendor_category", "").lower()
        if vkey in fixed_vendors and st in (
            "Fix Deferred",
            "Out of Support Scope",
            "Will Not Fix",
            "Affected",
        ):
            r["fix_state"] = "Fixed in a Different Release"
            base_sum = (r.get("summary") or "").strip()
            note = f"Branch status: {st} — another release of {r.get('vendor_name') or 'this vendor'} is already fixed/backported"
            if note not in base_sum:
                r["summary"] = f"{base_sum} · {note}" if base_sum else note


def _upsert_remediation_rows(
    conn: sqlite3.Connection,
    rows: list[dict[str, Any]],
) -> int:
    if not rows:
        return 0
    # Group by CVE so cross-release status detection has full per-CVE visibility
    by_cve: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        by_cve.setdefault(r["cve_id"], []).append(r)
    for cve_rows in by_cve.values():
        _apply_cross_release_classification(cve_rows)

    now = utc_now_iso()
    params = [
        (
            r["cve_id"],
            r["vendor_category"],
            normalize_vendor_name(r.get("vendor_name", "")),
            r.get("advisory_type", ""),
            r.get("advisory_id", ""),
            r.get("advisory_url", ""),
            r.get("release_date"),
            r.get("product_or_component", ""),
            r.get("package_name", ""),
            r.get("fixed_version", ""),
            normalize_fix_state(r.get("fix_state", "")),
            1 if r.get("is_backport") else 0,
            r.get("source", ""),
            r.get("summary", ""),
            _dedup_key(
                r["cve_id"],
                r["vendor_category"],
                r.get("advisory_id", ""),
                r.get("advisory_url", ""),
                r.get("product_or_component", ""),
                r.get("package_name", ""),
                r.get("fixed_version", ""),
                normalize_fix_state(r.get("fix_state", "")),
                r.get("source", ""),
            ),
            now,
        )
        for r in rows
    ]
    conn.executemany(
        """
        INSERT INTO cve_remediations (
            cve_id, vendor_category, vendor_name, advisory_type, advisory_id,
            advisory_url, release_date, product_or_component, package_name,
            fixed_version, fix_state, is_backport, source, summary, dedup_key, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(cve_id, dedup_key) DO UPDATE SET
            vendor_name = CASE WHEN excluded.vendor_name != '' THEN excluded.vendor_name ELSE cve_remediations.vendor_name END,
            advisory_type = CASE WHEN excluded.advisory_type != '' THEN excluded.advisory_type ELSE cve_remediations.advisory_type END,
            release_date = COALESCE(excluded.release_date, cve_remediations.release_date),
            fixed_version = CASE WHEN excluded.fixed_version != '' THEN excluded.fixed_version ELSE cve_remediations.fixed_version END,
            fix_state = CASE WHEN excluded.fix_state != '' THEN excluded.fix_state ELSE cve_remediations.fix_state END,
            is_backport = MAX(cve_remediations.is_backport, excluded.is_backport),
            summary = CASE WHEN excluded.summary != '' THEN excluded.summary ELSE cve_remediations.summary END,
            updated_at = excluded.updated_at
        """,
        params,
    )
    return len(params)


def _classify_reference(
    cve_id: str,
    ref: dict[str, Any],
    context_text: str,
) -> dict[str, Any] | None:
    url = str(ref.get("url") or "").strip()
    if not url:
        return None
    low_url = url.lower()
    tags = [str(t).strip() for t in (ref.get("tags") or []) if str(t).strip()]
    low_tags = {t.lower() for t in tags}
    host = urlparse(low_url).netloc

    # 1. Red Hat (RHSA / RHBA / RHEA / Bugzilla)
    rh_m = RH_ADVISORY_RE.search(url)
    if (
        rh_m
        or "access.redhat.com" in host
        or "errata.redhat.com" in host
        or "bugzilla.redhat.com" in host
        or "x_refsource_redhat" in low_tags
    ):
        adv_id = rh_m.group(1).upper() if rh_m else ""
        adv_type = adv_id.split("-")[0] if adv_id else ("Red Hat Bugzilla" if "bugzilla.redhat.com" in host else "Red Hat Advisory")
        return {
            "cve_id": cve_id,
            "vendor_category": "Red Hat",
            "vendor_name": "Red Hat",
            "advisory_type": adv_type,
            "advisory_id": adv_id or url.rstrip("/").split("/")[-1],
            "advisory_url": url,
            "release_date": None,
            "product_or_component": "Red Hat Product / Errata",
            "package_name": "",
            "fixed_version": "",
            "fix_state": "Advisory Available",
            "is_backport": adv_type in ("RHSA", "RHBA"),
            "source": "db_reference",
            "summary": f"Red Hat reference ({', '.join(tags[:3])})" if tags else "Red Hat vendor advisory",
        }

    # 2. HPE (Hardware / Firmware / BIOS / Drivers)
    if "hpe.com" in host:
        m_doc = HPE_DOC_RE.search(url)
        adv_id = m_doc.group(1).upper() if m_doc else ""
        comp = _detect_hw_component_hint(context_text, "HPE Server / Firmware / Hardware")
        return {
            "cve_id": cve_id,
            "vendor_category": "HPE",
            "vendor_name": "HPE",
            "advisory_type": "HPE Security Bulletin",
            "advisory_id": adv_id or "HPE Advisory",
            "advisory_url": url,
            "release_date": None,
            "product_or_component": comp,
            "package_name": "",
            "fixed_version": "",
            "fix_state": "Advisory Available",
            "is_backport": False,
            "source": "db_reference",
            "summary": f"HPE {comp} advisory",
        }

    # 3. Dell (Hardware / Firmware / Drivers)
    if "dell.com" in host:
        m_dsa = DELL_DSA_RE.search(url)
        adv_id = m_dsa.group(1).upper() if m_dsa else ""
        if not adv_id:
            kb_m = re.search(r"/(\d{6,})(?:/|$)", url)
            if kb_m:
                adv_id = f"DELL-KB-{kb_m.group(1)}"
        comp = _detect_hw_component_hint(context_text, "Dell Hardware / Firmware / Drivers")
        return {
            "cve_id": cve_id,
            "vendor_category": "Dell",
            "vendor_name": "Dell",
            "advisory_type": "Dell DSA",
            "advisory_id": adv_id or "Dell Advisory",
            "advisory_url": url,
            "release_date": None,
            "product_or_component": comp,
            "package_name": "",
            "fixed_version": "",
            "fix_state": "Advisory Available",
            "is_backport": False,
            "source": "db_reference",
            "summary": f"Dell {comp} advisory",
        }

    # 4. Operating System Advisories
    os_match: tuple[str, str, str, bool] | None = None
    if "debian.org" in host:
        dm = DEBIAN_ADVISORY_RE.search(url)
        aid = dm.group(1).upper() if dm else ""
        atype = "Debian DLA" if "lts" in low_url or aid.startswith("DLA") else "Debian DSA"
        os_match = ("Debian", atype, aid or url.rstrip("/").split("/")[-1], True)
    elif "ubuntu.com" in host:
        um = UBUNTU_ADVISORY_RE.search(url)
        aid = um.group(1).upper() if um else url.rstrip("/").split("/")[-1]
        os_match = ("Ubuntu (Canonical)", "Ubuntu USN", aid, True)
    elif "msrc.microsoft.com" in host:
        os_match = ("Microsoft", "MSRC Update", cve_id, False)
    elif "suse.com" in host or "opensuse.org" in host:
        os_match = ("SUSE / openSUSE", "SUSE Advisory", url.rstrip("/").split("/")[-1], True)
    elif "fedoraproject.org" in host:
        os_match = ("Fedora", "Fedora Advisory", url.rstrip("/").split("/")[-1], True)
    elif "oracle.com" in host and "linux" in low_url:
        os_match = ("Oracle", "Oracle ELSA", url.rstrip("/").split("/")[-1], True)
    elif "rockylinux.org" in host:
        os_match = ("Rocky Linux", "Rocky RLSA", url.rstrip("/").split("/")[-1], True)
    elif "almalinux.org" in host:
        os_match = ("AlmaLinux", "AlmaLinux ALSA", url.rstrip("/").split("/")[-1], True)
    elif "alpinelinux.org" in host:
        os_match = ("Alpine Linux", "Alpine Advisory", url.rstrip("/").split("/")[-1], True)
    elif "alas.aws.amazon.com" in host:
        os_match = ("Amazon Linux", "Amazon ALAS", url.rstrip("/").split("/")[-1], True)
    elif "support.apple.com" in host:
        os_match = ("Apple", "Apple Security Update", url.rstrip("/").split("/")[-1], False)
    elif "source.android.com" in host and "bulletin" in low_url:
        os_match = ("Android", "Android Security Bulletin", url.rstrip("/").split("/")[-1], False)

    if os_match:
        vname, atype, aid, is_bp = os_match
        return {
            "cve_id": cve_id,
            "vendor_category": "OS",
            "vendor_name": vname,
            "advisory_type": atype,
            "advisory_id": aid,
            "advisory_url": url,
            "release_date": None,
            "product_or_component": f"{vname} OS",
            "package_name": "",
            "fixed_version": "",
            "fix_state": "Backported" if is_bp else "Advisory Available",
            "is_backport": is_bp,
            "source": "db_reference",
            "summary": f"{vname} operating system security advisory",
        }

    # 5. All Other Vendors (official PSIRTs or patch/vendor-advisory/mitigation tags)
    known_other = [
        ("cisco.com", "Cisco", "Cisco Advisory", CISCO_SA_RE),
        ("oracle.com", "Oracle", "Oracle CPU / Advisory", None),
        ("broadcom.com", "Broadcom / VMware", "VMware / Broadcom Advisory", VMWARE_SA_RE),
        ("vmware.com", "VMware", "VMware VMSA", VMWARE_SA_RE),
        ("nvidia.", "NVIDIA", "NVIDIA Security Bulletin", None),
        ("lenovo.com", "Lenovo", "Lenovo PSIRT", None),
        ("fortiguard.com", "Fortinet", "Fortinet PSIRT", FORTINET_RE),
        ("paloaltonetworks.com", "Palo Alto Networks", "PAN-OS Advisory", None),
        ("juniper.net", "Juniper Networks", "Juniper JSA", None),
        ("github.com", "GitHub Advisory", "GHSA Advisory", GHSA_RE),
        ("apache.org", "Apache", "Apache Advisory", None),
        ("kernel.org", "Linux", "Linux Kernel Patch", None),
        ("mozilla.org", "Mozilla", "Mozilla Advisory", None),
        ("adobe.com", "Adobe", "Adobe Security Bulletin", None),
        ("jetbrains.com", "JetBrains", "JetBrains Security Bulletin", None),
        ("sap.com", "SAP", "SAP Security Note", None),
    ]
    for dom, vname, atype, pat in known_other:
        if dom in host and (
            "security" in low_url
            or "advis" in low_url
            or "custhelp" in host
            or "kb" in low_url
            or "git" in host
            or "vendor-advisory" in low_tags
            or "patch" in low_tags
        ):
            m_id = pat.search(url) if pat else None
            return {
                "cve_id": cve_id,
                "vendor_category": "Other",
                "vendor_name": vname,
                "advisory_type": atype,
                "advisory_id": m_id.group(1) if m_id else f"{vname} Advisory",
                "advisory_url": url,
                "release_date": None,
                "product_or_component": _detect_hw_component_hint(context_text, vname),
                "package_name": "",
                "fixed_version": "",
                "fix_state": "Advisory Available",
                "is_backport": False,
                "source": "db_reference",
                "summary": f"{vname} vendor advisory",
            }

    if {"patch", "vendor advisory", "vendor-advisory", "mitigation"} & low_tags:
        clean_host = host.removeprefix("www.").removeprefix("support.").removeprefix("security.").removeprefix("lists.")
        parts = [p for p in clean_host.split(".") if p]
        # Avoid generic second-level words like 'lists' or 'bugzilla'
        if parts and parts[0] in ("bugzilla", "kb", "portal", "docs") and len(parts) >= 2:
            raw_v = parts[1]
        else:
            raw_v = parts[0] if parts else "Vendor"
        v_guess = normalize_vendor_name(raw_v)
        atype = "Vendor Patch" if "patch" in low_tags else "Mitigation" if "mitigation" in low_tags else "Vendor Advisory"
        return {
            "cve_id": cve_id,
            "vendor_category": _vendor_category_for(v_guess),
            "vendor_name": v_guess,
            "advisory_type": atype,
            "advisory_id": f"{v_guess} Ref",
            "advisory_url": url,
            "release_date": None,
            "product_or_component": "",
            "package_name": "",
            "fixed_version": "",
            "fix_state": "Fixed" if "patch" in low_tags else "Advisory Available",
            "is_backport": False,
            "source": "db_reference",
            "summary": f"{atype} ({', '.join(tags[:3])})",
        }
    return None


def _rhel_product_from_cpe(cpe_uri: str, fallback_product: str) -> str:
    """Turn 'cpe:2.3:o:redhat:enterprise_linux:9.0:*' or '_eus' into 'Red Hat Enterprise Linux 9'."""
    low = (cpe_uri or "").lower()
    if ":redhat:enterprise_linux" in low:
        parts = low.split(":")
        ver = parts[5] if len(parts) > 5 else ""
        major_m = re.match(r"^(\d+)", ver)
        suffix = " EUS" if "eus" in low else (" SAP" if "sap" in low else "")
        if major_m:
            return f"Red Hat Enterprise Linux {major_m.group(1)}{suffix}"
        return f"Red Hat Enterprise Linux{suffix}"
    if ":redhat:openshift" in low:
        parts = low.split(":")
        ver = parts[5] if len(parts) > 5 else ""
        if ver and ver != "*":
            return f"Red Hat OpenShift Container Platform {ver}"
        return "Red Hat OpenShift"
    return fallback_product


def detect_rhel_stream(product_name: str) -> str:
    """Classify a Red Hat product string into a canonical stream label for filtering & grouping."""
    low = (product_name or "").lower()
    if low == "red hat enterprise linux / openshift":
        return "Red Hat (General)"
    m = re.search(r"(?:red hat enterprise linux|rhel)\s*(\d+)", low)
    if m:
        return f"RHEL {m.group(1)}"
    m_for = re.search(r"for\s+rhel\s*(\d+)", low)
    if m_for:
        return f"RHEL {m_for.group(1)}"
    if "openshift" in low:
        return "OpenShift"
    if "enterprise_linux" in low:
        return "RHEL (General)"
    return "Other Red Hat"


def _extract_version_remediation(cve_id: str, aff: sqlite3.Row) -> list[dict[str, Any]]:
    """Extract Fixed, Backported, Not Affected, and Affected records across ALL vendors."""
    out: list[dict[str, Any]] = []
    source = str(aff["source"] or "")
    vendor = normalize_vendor_name(str(aff["vendor"] or ""))
    cpe_uri = str(aff["cpe_uri"] or "").strip() if "cpe_uri" in aff.keys() else ""
    product = str(aff["product"] or aff["package_name"] or "").strip()
    ecosystem = str(aff["ecosystem"] or "").strip()
    pkg_name = str(aff["package_name"] or product).strip()
    ranges = json_loads_safe(aff["version_ranges_json"], [])
    ver_summary = str(aff["version_summary"] or "").strip()
    is_vuln = bool(aff["vulnerable"])
    v_display = vendor or normalize_vendor_name(ecosystem) or "Upstream"
    cat = _vendor_category_for(v_display, ecosystem)
    if cat == "Red Hat" and cpe_uri:
        product = _rhel_product_from_cpe(cpe_uri, product)

    fixed_vals: list[str] = []
    unaffected_vals: list[str] = []
    for rng in ranges:
        if not isinstance(rng, dict):
            continue
        for ev in rng.get("events") or []:
            if isinstance(ev, dict) and ev.get("fixed"):
                fixed_vals.append(str(ev["fixed"]).strip())
        if rng.get("versionEndExcluding"):
            fixed_vals.append(f">= {rng['versionEndExcluding']}")
        if str(rng.get("status") or "").lower() == "unaffected":
            uv = str(rng.get("version") or "").strip()
            if uv:
                unaffected_vals.append(uv)

    if not fixed_vals and ver_summary:
        for m in re.finditer(r"<\s*([^;)\]]+)", ver_summary):
            val = m.group(1).strip()
            if val and val != "*":
                fixed_vals.append(f">= {val}")

    for fv in list(dict.fromkeys(fixed_vals))[:5]:
        is_bp = bool(RPM_OR_DIST_BACKPORT_RE.search(fv))
        out.append(
            {
                "cve_id": cve_id,
                "vendor_category": cat,
                "vendor_name": v_display,
                "advisory_type": "Backported Package Fix" if is_bp else "Version Fix",
                "advisory_id": f"{product or pkg_name}",
                "advisory_url": "",
                "release_date": None,
                "product_or_component": product or ecosystem,
                "package_name": pkg_name,
                "fixed_version": fv,
                "fix_state": "Backported" if is_bp else "Fixed",
                "is_backport": is_bp,
                "source": f"version_range:{source}",
                "summary": f"Patched version threshold from {source.upper()} metadata",
            }
        )

    if not is_vuln or unaffected_vals:
        u_ver = ", ".join(list(dict.fromkeys(unaffected_vals))[:4]) or ver_summary or "Not affected"
        out.append(
            {
                "cve_id": cve_id,
                "vendor_category": cat,
                "vendor_name": v_display,
                "advisory_type": "Vendor Applicability",
                "advisory_id": f"{product or pkg_name}",
                "advisory_url": "",
                "release_date": None,
                "product_or_component": product or ecosystem,
                "package_name": pkg_name,
                "fixed_version": u_ver,
                "fix_state": "Not Affected",
                "is_backport": False,
                "source": f"applicability:{source}",
                "summary": f"Marked unaffected / not vulnerable by {source.upper()}",
            }
        )
    if is_vuln and not fixed_vals and (vendor or product or pkg_name):
        aff_ver = "; ".join(
            p.strip() for p in ver_summary.split(";") if p.strip() and not p.strip().lower().startswith("unaffected:")
        )
        out.append(
            {
                "cve_id": cve_id,
                "vendor_category": cat,
                "vendor_name": v_display,
                "advisory_type": "Vendor Applicability",
                "advisory_id": f"{product or pkg_name}",
                "advisory_url": "",
                "release_date": None,
                "product_or_component": product or ecosystem,
                "package_name": pkg_name,
                "fixed_version": aff_ver if aff_ver and aff_ver != "*" else "Affected (no fixed version recorded)",
                "fix_state": "Affected",
                "is_backport": False,
                "source": f"applicability:{source}",
                "summary": f"Affected component tracked in {source.upper()} without a verified fixed version bound",
            }
        )

    return out


def extract_remediations_for_cves(
    conn: sqlite3.Connection,
    cve_ids: list[str] | None = None,
) -> int:
    """Parse real references_json & cve_affected rows into cve_remediations across all vendors."""
    if cve_ids is None:
        cve_rows = conn.execute(
            "SELECT cve_id, title, description, references_json FROM cves"
        ).fetchall()
    else:
        ph = ",".join("?" for _ in cve_ids)
        cve_rows = conn.execute(
            f"SELECT cve_id, title, description, references_json FROM cves WHERE cve_id IN ({ph})",
            cve_ids,
        ).fetchall()

    target_ids = [r["cve_id"] for r in cve_rows]
    if not target_ids:
        return 0

    batch: list[dict[str, Any]] = []
    for r in cve_rows:
        cid = r["cve_id"]
        ctx = f"{r['title'] or ''} {r['description'] or ''}"
        for ref in json_loads_safe(r["references_json"], []):
            if isinstance(ref, dict):
                item = _classify_reference(cid, ref, ctx)
                if item:
                    batch.append(item)

    for start in range(0, len(target_ids), 400):
        chunk = target_ids[start : start + 400]
        ph = ",".join("?" for _ in chunk)
        aff_rows = conn.execute(
            f"SELECT * FROM cve_affected WHERE cve_id IN ({ph})", chunk
        ).fetchall()
        for aff in aff_rows:
            batch.extend(_extract_version_remediation(aff["cve_id"], aff))

    inserted = _upsert_remediation_rows(conn, batch)
    refresh_remediation_cache(conn, target_ids)
    return inserted


def ingest_redhat_cve_payload(
    conn: sqlite3.Connection,
    cve_id: str,
    payload: dict[str, Any],
) -> int:
    """Ingest official Red Hat Security Data API CVE JSON (RHSA/RHBA/RHEA + EVR build + metadata)."""
    cid = cve_id.strip().upper()
    if not isinstance(payload, dict):
        return 0
    # Ensure parent cves row exists before inserting FK-linked metadata
    if not conn.execute("SELECT 1 FROM cves WHERE cve_id = ?", (cid,)).fetchone():
        return 0

    rows: list[dict[str, Any]] = []
    bugzilla = payload.get("bugzilla")
    bz_id = ""
    bz_desc = ""
    if isinstance(bugzilla, dict):
        bz_id = str(bugzilla.get("id") or "").strip()
        bz_desc = str(bugzilla.get("description") or "").strip()

    cvss3 = payload.get("cvss3") if isinstance(payload.get("cvss3"), dict) else {}
    rh_cvss3_score: float | None = None
    try:
        if cvss3.get("cvss3_base_score") is not None:
            rh_cvss3_score = float(cvss3["cvss3_base_score"])
    except (TypeError, ValueError):
        rh_cvss3_score = None

    mitigation_raw = payload.get("mitigation")
    if isinstance(mitigation_raw, dict):
        rh_mitigation = str(mitigation_raw.get("value") or "").strip()
    else:
        rh_mitigation = str(mitigation_raw or "").strip()

    rh_public_date = str(payload.get("public_date") or "").strip() or None
    rh_threat_sev = str(payload.get("threat_severity") or "").strip()
    rh_statement = str(payload.get("statement") or "").strip()

    conn.execute(
        """
        INSERT INTO redhat_advisory_meta (
            cve_id, rh_public_date, rh_threat_severity,
            rh_cvss3_score, rh_cvss3_vector, rh_cvss3_status,
            rh_bugzilla_id, rh_bugzilla_desc, rh_statement, rh_mitigation, fetched_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(cve_id) DO UPDATE SET
            rh_public_date = COALESCE(excluded.rh_public_date, redhat_advisory_meta.rh_public_date),
            rh_threat_severity = excluded.rh_threat_severity,
            rh_cvss3_score = excluded.rh_cvss3_score,
            rh_cvss3_vector = excluded.rh_cvss3_vector,
            rh_cvss3_status = excluded.rh_cvss3_status,
            rh_bugzilla_id = excluded.rh_bugzilla_id,
            rh_bugzilla_desc = excluded.rh_bugzilla_desc,
            rh_statement = excluded.rh_statement,
            rh_mitigation = excluded.rh_mitigation,
            fetched_at = excluded.fetched_at
        """,
        (
            cid,
            rh_public_date,
            rh_threat_sev,
            rh_cvss3_score,
            str(cvss3.get("cvss3_scoring_vector") or "").strip(),
            str(cvss3.get("status") or "").strip(),
            bz_id,
            bz_desc,
            rh_statement,
            rh_mitigation,
            utc_now_iso(),
        ),
    )

    raw_ar = payload.get("affected_release")
    ar_list = [raw_ar] if isinstance(raw_ar, dict) else (raw_ar if isinstance(raw_ar, list) else [])
    for rel in ar_list:
        if not isinstance(rel, dict):
            continue
        adv = str(rel.get("advisory") or "").strip().upper()
        adv_type = adv.split("-")[0] if "-" in adv else "Red Hat Errata"
        rel_date = str(rel.get("release_date") or "").strip() or None
        prod = str(rel.get("product_name") or "").strip()
        pkg_raw = str(rel.get("package") or "").strip()
        pkg_name, ver_build = _split_rh_package(pkg_raw)
        cpe = str(rel.get("cpe") or "").strip()
        adv_url = f"https://access.redhat.com/errata/{adv}" if adv else f"https://access.redhat.com/security/cve/{cid}"
        is_bp = bool(pkg_raw) and (adv_type in ("RHSA", "RHBA") or bool(RPM_OR_DIST_BACKPORT_RE.search(pkg_raw)))
        rows.append(
            {
                "cve_id": cid,
                "vendor_category": "Red Hat",
                "vendor_name": "Red Hat",
                "advisory_type": adv_type,
                "advisory_id": adv,
                "advisory_url": adv_url,
                "release_date": rel_date,
                "product_or_component": prod,
                "package_name": pkg_name,
                "fixed_version": pkg_raw or ver_build,
                "fix_state": "Backported" if is_bp else "Fixed",
                "is_backport": is_bp,
                "source": "redhat_api",
                "summary": f"{prod} — Build: {pkg_raw}" + (f" ({cpe})" if cpe else ""),
            }
        )

    raw_ps = payload.get("package_state")
    ps_list = [raw_ps] if isinstance(raw_ps, dict) else (raw_ps if isinstance(raw_ps, list) else [])
    for st in ps_list:
        if not isinstance(st, dict):
            continue
        prod = str(st.get("product_name") or "").strip()
        pkg = str(st.get("package_name") or "").strip()
        fstate = normalize_fix_state(str(st.get("fix_state") or "").strip() or "Affected")
        cpe = str(st.get("cpe") or "").strip()
        rows.append(
            {
                "cve_id": cid,
                "vendor_category": "Red Hat",
                "vendor_name": "Red Hat",
                "advisory_type": "Red Hat Status",
                "advisory_id": fstate,
                "advisory_url": f"https://access.redhat.com/security/cve/{cid}",
                "release_date": None,
                "product_or_component": prod,
                "package_name": pkg,
                "fixed_version": "",
                "fix_state": fstate,
                "is_backport": False,
                "source": "redhat_api",
                "summary": bz_desc or (f"{prod} ({cpe})" if cpe else prod),
            }
        )

    count = _upsert_remediation_rows(conn, rows)
    if count:
        refresh_remediation_cache(conn, [cid])
    return count


def fetch_redhat_cve(cve_id: str, settings: Settings) -> dict[str, Any] | None:
    url = f"{settings.redhat_api_base_url.rstrip('/')}/cve/{cve_id.upper()}.json"
    with httpx.Client(timeout=12.0, follow_redirects=True) as client:
        r = client.get(url)
        if r.status_code != 200:
            return None
        data = r.json()
        if isinstance(data, str):
            data = json.loads(data)
        return data if isinstance(data, dict) else None


def fetch_msrc_cve(cve_id: str, settings: Settings) -> dict[str, Any] | None:
    url = f"{settings.msrc_api_base_url.rstrip('/')}/{cve_id.upper()}"
    with httpx.Client(timeout=12.0, follow_redirects=True) as client:
        r = client.get(url)
        return r.json() if r.status_code == 200 else None


def enrich_cve_vendor_advisories(
    conn: sqlite3.Connection,
    cve_id: str,
    settings: Settings,
) -> int:
    """On-demand enrichment for a single CVE (DB extraction + live Red Hat & Microsoft advisories)."""
    cid = cve_id.strip().upper()
    total = extract_remediations_for_cves(conn, [cid])

    row = conn.execute(
        "SELECT assigner, vendors_cache, references_json FROM cves WHERE cve_id = ?",
        (cid,),
    ).fetchone()
    if not row:
        return total
    blob = f"{row['assigner']} {row['vendors_cache']} {row['references_json']}".lower()

    if any(k in blob for k in ("redhat", "rhsa-", "rhba-", "rhea-", "rhel")):
        try:
            rh_data = fetch_redhat_cve(cid, settings)
            if rh_data:
                total += ingest_redhat_cve_payload(conn, cid, rh_data)
        except Exception:
            pass

    if "microsoft" in blob or "msrc" in blob:
        try:
            msrc_data = fetch_msrc_cve(cid, settings)
            if msrc_data and msrc_data.get("releaseDate"):
                rel_num = str(msrc_data.get("releaseNumber") or cid).strip()
                title = str(msrc_data.get("cveTitle") or "").strip()
                total += _upsert_remediation_rows(
                    conn,
                    [
                        {
                            "cve_id": cid,
                            "vendor_category": "OS",
                            "vendor_name": "Microsoft",
                            "advisory_type": "MSRC",
                            "advisory_id": f"MSRC-{rel_num}",
                            "advisory_url": f"https://msrc.microsoft.com/update-guide/vulnerability/{cid}",
                            "release_date": str(msrc_data["releaseDate"]).strip(),
                            "product_or_component": title or "Microsoft Windows / Products",
                            "package_name": "",
                            "fixed_version": rel_num,
                            "fix_state": "Fixed",
                            "is_backport": False,
                            "source": "msrc_api",
                            "summary": title or "Official Microsoft Security Update",
                        }
                    ],
                )
                refresh_remediation_cache(conn, [cid])
        except Exception:
            pass

    return total


def ensure_redhat_cve_synced(
    conn: sqlite3.Connection,
    cve_id: str,
    settings: Settings,
) -> bool:
    """Fetch and store official Red Hat advisory metadata & entries for a CVE if not yet fetched."""
    cid = cve_id.strip().upper()
    if not conn.execute("SELECT 1 FROM cves WHERE cve_id = ?", (cid,)).fetchone():
        return False
    rh_data = fetch_redhat_cve(cid, settings)
    if not rh_data:
        return False
    ingest_redhat_cve_payload(conn, cid, rh_data)
    return True


def sync_redhat_advisories(
    conn: sqlite3.Connection,
    settings: Settings,
    limit: int = 120,
) -> dict[str, Any]:
    """Enrich Red Hat CVEs in local DB with real RHSA/RHBA/RHEA errata, EVR builds & release dates."""
    candidates = [
        r["cve_id"]
        for r in conn.execute(
            """
            SELECT c.cve_id
            FROM cves c
            WHERE (
                c.references_json LIKE '%RHSA-%'
                OR c.references_json LIKE '%RHBA-%'
                OR c.references_json LIKE '%RHEA-%'
                OR c.references_json LIKE '%redhat.com%'
                OR c.assigner = 'secalert@redhat.com'
                OR EXISTS (
                    SELECT 1 FROM cve_affected a
                    WHERE a.cve_id = c.cve_id AND LOWER(a.vendor) IN ('redhat', 'red hat')
                )
            )
            AND NOT EXISTS (
                SELECT 1 FROM redhat_advisory_meta m WHERE m.cve_id = c.cve_id
            )
            ORDER BY c.is_kev DESC, COALESCE(c.cvss_score, 0) DESC, c.published_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    ]
    fetched: list[tuple[str, dict[str, Any]]] = []
    if candidates:
        with ThreadPoolExecutor(max_workers=6) as pool:
            futs = {pool.submit(fetch_redhat_cve, cid, settings): cid for cid in candidates}
            for fut in as_completed(futs):
                cid = futs[fut]
                try:
                    data = fut.result()
                    if data:
                        fetched.append((cid, data))
                except Exception:
                    continue

    upserted = 0
    for cid, data in fetched:
        upserted += ingest_redhat_cve_payload(conn, cid, data)

    db_extracted = extract_remediations_for_cves(conn)
    return {
        "processed": len(candidates),
        "upserted": upserted + db_extracted,
        "cursor": f"rh:{len(fetched)}",
        "details": f"Enriched {len(fetched)} Red Hat CVE details; refreshed all-vendor remediation catalog",
    }
