#!/usr/bin/env python3
"""Build a provenance-preserving candidate domain feed for AMORYG GUARDIAN.

All imported indicators remain CANDIDATE. This script never creates BLOCKED records.
Only Python's standard library is required.
"""
from __future__ import annotations

import argparse
import bz2
import csv
import gzip
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

USER_AGENT = "AMORYG-GUARDIAN-Intel/0.1 (defensive domain reputation feed)"
TIMEOUT_SECONDS = 30
MAX_RESPONSE_BYTES = 40 * 1024 * 1024

SOURCE_INFO = {
    "hagezi_gambling": {
        "category": "gambling",
        "source_url": "https://github.com/hagezi/dns-blocklists",
        "confidence": 60,
        "evidence": ["included_in_hagezi_gambling_list"],
    },
    "blocklistproject_gambling": {
        "category": "gambling",
        "source_url": "https://github.com/blocklistproject/Lists",
        "confidence": 60,
        "evidence": ["included_in_blocklistproject_gambling_list"],
    },
    "openphish": {
        "category": "phishing",
        "source_url": "https://www.openphish.eu/api-docs",
        "confidence": 70,
        "evidence": ["listed_by_source", "source_status_verified"],
    },
    "urlhaus": {
        "category": "malware",
        "source_url": "https://urlhaus.abuse.ch/api/",
        "confidence": 75,
        "evidence": ["listed_by_urlhaus_malware_feed"],
    },
    "phishtank": {
        "category": "phishing",
        "source_url": "https://phishtank.org/developer_info.php",
        "confidence": 75,
        "evidence": ["listed_by_phishtank", "source_status_verified", "reported_online"],
    },
}


def normalize_host(value: str) -> str | None:
    """Extract a public DNS hostname from a URL or hostname."""
    raw = (value or "").strip()
    if not raw or any(ch.isspace() for ch in raw):
        return None
    candidate = raw if "://" in raw else "//" + raw
    try:
        parsed = urllib.parse.urlsplit(candidate)
        host = parsed.hostname
        if not host:
            return None
        host = host.rstrip(".").lower()
        if not host or len(host) > 253:
            return None
        try:
            ipaddress.ip_address(host)
            return None
        except ValueError:
            pass
        ascii_host = host.encode("idna").decode("ascii").lower()
        labels = ascii_host.split(".")
        if len(labels) < 2:
            return None
        if any(not label or len(label) > 63 for label in labels):
            return None
        if not re.fullmatch(r"[a-z0-9.-]+", ascii_host):
            return None
        if any(label.startswith("-") or label.endswith("-") for label in labels):
            return None
        return ascii_host
    except (ValueError, UnicodeError):
        return None


def extract_url(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        for key in ("url", "URL", "urlhaus_reference"):
            candidate = value.get(key)
            if isinstance(candidate, str):
                return candidate
    return None


def fetch_bytes(url: str, headers: dict[str, str] | None = None) -> bytes:
    request_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        request_headers.update(headers)
    request = urllib.request.Request(url, headers=request_headers)
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
        payload = response.read(MAX_RESPONSE_BYTES + 1)
    if len(payload) > MAX_RESPONSE_BYTES:
        raise ValueError("Source response exceeded the 40 MiB safety limit")
    return payload


def parse_openphish(payload: bytes) -> list[str]:
    data = json.loads(payload.decode("utf-8"))
    if not isinstance(data, list):
        raise ValueError("OpenPhish response was not a JSON list")
    return [
        item["url"] for item in data
        if isinstance(item, dict)
        and isinstance(item.get("url"), str)
        and normalize_host(item["url"]) is not None
    ]


def parse_domain_list(payload: bytes) -> list[str]:
    """Parse plain domains, hosts files, dnsmasq and common adblock syntax."""
    domains: list[str] = []
    seen: set[str] = set()
    for raw_line in payload.decode("utf-8-sig", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", "!", "[", "@@")):
            continue
        if line.startswith("||") and line.endswith("^"):
            line = line[2:-1]
        elif line.startswith(("0.0.0.0 ", "127.0.0.1 ", ":: ", "::1 ", "0.0.0.0\\t", "127.0.0.1\\t")):
            parts = line.split()
            if len(parts) < 2:
                continue
            line = parts[-1]
        elif line.startswith("server=/") and line.endswith("/"):
            line = line[len("server=/"):-1]
        elif line.startswith("address=/") and line.endswith("/"):
            line = line[len("address=/"):-1]
        line = line.removeprefix("*.").removeprefix(".")
        host = normalize_host(line)
        if host and host not in seen:
            seen.add(host)
            domains.append(host)
    return domains


def parse_urlhaus(payload: bytes) -> list[str]:
    text = payload.decode("utf-8-sig", errors="replace")
    rows = (line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#"))
    reader = csv.DictReader(rows)
    if not reader.fieldnames:
        raise ValueError("URLhaus CSV did not contain a header")
    url_key = next((key for key in reader.fieldnames if key and key.strip().lower() == "url"), None)
    if not url_key:
        raise ValueError("URLhaus CSV did not contain a URL column")
    return [row[url_key] for row in reader if row.get(url_key)]


def parse_phishtank(payload: bytes) -> list[str]:
    try:
        decoded = bz2.decompress(payload)
    except OSError:
        decoded = payload
    data = json.loads(decoded.decode("utf-8"))
    if isinstance(data, dict):
        entries = data.get("entries", data.get("data", []))
    else:
        entries = data
    if not isinstance(entries, list):
        raise ValueError("PhishTank JSON did not contain an entries list")
    urls = []
    for item in entries:
        if not isinstance(item, dict):
            continue
        if item.get("verified") not in (None, "yes", True):
            continue
        if item.get("online") not in (None, "yes", True):
            continue
        url = item.get("url")
        if isinstance(url, str):
            urls.append(url)
    return urls


def records_for(source: str, urls: list[str], now_ms: int) -> list[dict[str, Any]]:
    info = SOURCE_INFO[source]
    output = []
    seen = set()
    for url in urls:
        host = normalize_host(url)
        if not host or host in seen:
            continue
        seen.add(host)
        output.append({
            "host": host,
            "category": info["category"],
            "source": source,
            "source_url": info["source_url"],
            "discovered_at_epoch_millis": now_ms,
            "status": "CANDIDATE",
            "confidence": info["confidence"],
            "evidence": info.get("evidence", ["listed_by_source"]),
        })
    return output


def collect() -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    now_ms = int(time.time() * 1000)
    all_records: dict[tuple[str, str], dict[str, Any]] = {}
    source_status: list[dict[str, str]] = []

    jobs = [
        (
            "hagezi_gambling",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/gambling.medium-onlydomains.txt",
            None,
            parse_domain_list,
        ),
        (
            "blocklistproject_gambling",
            "https://blocklistproject.github.io/Lists/alt-version/gambling-nl.txt",
            None,
            parse_domain_list,
        ),
        ("openphish", "https://openphish.eu/api/phish?status=verified&limit=1000", None, parse_openphish),
    ]
    urlhaus_key = os.environ.get("URLHAUS_AUTH_KEY", "").strip()
    if urlhaus_key:
        safe_key = urllib.parse.quote(urlhaus_key, safe="")
        jobs.append((
            "urlhaus",
            f"https://urlhaus-api.abuse.ch/v2/files/exports/{safe_key}/recent.csv",
            None,
            parse_urlhaus,
        ))

    phishtank_key = os.environ.get("PHISHTANK_APP_KEY", "").strip()
    if phishtank_key:
        safe_key = urllib.parse.quote(phishtank_key, safe="")
        jobs.append((
            "phishtank",
            f"https://data.phishtank.com/data/{safe_key}/online-valid.json.bz2",
            {"Accept": "application/json"},
            parse_phishtank,
        ))

    for source, endpoint, headers, parser in jobs:
        try:
            payload = fetch_bytes(endpoint, headers)
            urls = parser(payload)
            records = records_for(source, urls, now_ms)
            for record in records:
                key = (record["host"], record["source"])
                all_records[key] = record
            source_status.append({"source": source, "status": "ok", "candidate_count": str(len(records))})
        except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError, OSError) as exc:
            source_status.append({"source": source, "status": "error", "detail": str(exc)[:240]})

    if not any(item["status"] == "ok" for item in source_status):
        raise RuntimeError("No threat-intelligence source completed successfully; existing data must be preserved")
    return sorted(all_records.values(), key=lambda item: (item["host"], item["source"])), source_status


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="data/domain-intel/candidates.json.gz")
    args = parser.parse_args()
    records, source_status = collect()
    generated_at = int(time.time() * 1000)
    document = {
        "schema_version": 1,
        "generated_at_epoch_millis": generated_at,
        "policy": "All imported domains are CANDIDATE. No source automatically authorizes blocking.",
        "sources": source_status,
        "records": records,
    }
    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    temporary = args.output + ".tmp"
    with open(temporary, "wb") as raw_handle:
        with gzip.GzipFile(fileobj=raw_handle, mode="wb", compresslevel=9, mtime=0) as compressed:
            compressed.write(json.dumps(document, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    os.replace(temporary, args.output)
    summary_path = os.path.join(os.path.dirname(args.output) or ".", "summary.json")
    summary = {
        "schema_version": 1,
        "generated_at_epoch_millis": generated_at,
        "total_candidates": len(records),
        "by_category": {},
        "sources": source_status,
        "policy": "All imported domains remain CANDIDATE; no automatic blocking.",
    }
    for record in records:
        category = record["category"]
        summary["by_category"][category] = summary["by_category"].get(category, 0) + 1
    with open(summary_path, "w", encoding="utf-8") as handle:
        json.dump(summary, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")
    print(f"Wrote {len(records)} candidate records to {args.output}")
    for source in source_status:
        print(f"{source['source']}: {source['status']} {source.get('candidate_count', source.get('detail', ''))}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"Domain intelligence ingestion failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
