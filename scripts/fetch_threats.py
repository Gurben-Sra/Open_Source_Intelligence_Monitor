#!/usr/bin/env python3
"""Fetch and normalize live crisis data into a single GeoJSON file."""

from __future__ import annotations

import csv
import html
import hashlib
from html.parser import HTMLParser
import io
import json
import math
import re
import sys
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

import requests


USGS_URL = (
    "https://earthquake.usgs.gov/fdsnws/event/1/query"
    "?format=geojson&minmagnitude=4.5&orderby=time&limit=200"
)
GDELT_GEO_URL = "https://api.gdeltproject.org/api/v2/geo/geo"
GDELT_LASTUPDATE_URL = "https://data.gdeltproject.org/gdeltv2/lastupdate.txt"
NRC_EVENT_REPORT_URL = (
    "https://www.nrc.gov/documents-reports/document-collections/"
    "events-reports-associated-with/event-notification-reports/en"
)
CENSUS_GAZETTEER_URL = (
    "https://www2.census.gov/geo/docs/maps-data/data/gazetteer/"
    "2025_Gazetteer/2025_Gaz_place_national.zip"
)
OUTPUT_PATH = Path(__file__).resolve().parents[1] / "public" / "data" / "threats.json"
HISTORY_PATH = (
    Path(__file__).resolve().parents[1] / "public" / "data" / "threat-history.json"
)
CENSUS_GAZETTEER_CACHE_PATH = (
    Path.home()
    / ".cache"
    / "osint-threat-monitor"
    / "2025_Gaz_place_national.zip"
)
TIMEOUT_SECONDS = 30
PROXIMITY_KM = 50.0
GDELT_EXPORT_INTERVALS = 3
HISTORY_RETENTION_DAYS = 30
ALLOWED_CATEGORIES = {
    "Conflict",
    "Disaster",
    "Cyberattack",
    "AI Incident",
    "Nuclear Hazard",
}
ALLOWED_SEVERITIES = {"red", "amber"}
RED_HEADLINE_PATTERN = re.compile(
    r"\b(?:attack(?:ed|s)?|bomb(?:ed|ing|s)?|explosion|shooting|"
    r"killed|killings|murder|massacre|violence|airstrike|shelling|"
    r"clashes|war)\b",
    re.IGNORECASE,
)
AMBER_HEADLINE_PATTERN = re.compile(
    r"\b(?:protest(?:s|ed|ing)?|unrest|riot(?:s|ed)?|"
    r"demonstrat(?:ion|ions|ed|ing)|rally|march|strike)\b",
    re.IGNORECASE,
)
NON_CONFLICT_HEADLINE_PATTERN = re.compile(
    r"\b(?:accidents?|crashes|collision|cyber|cybersecurity|trial|judge|court|"
    r"accused|sentence|sentenced|appeal|charged|convicted|plead|"
    r"investigation|investigates)\b",
    re.IGNORECASE,
)
RETROSPECTIVE_HEADLINE_PATTERN = re.compile(
    r"\b(?:revives? focus|anniversary|years? after|decades? after|cold case)\b",
    re.IGNORECASE,
)
CYBER_ATTACK_PATTERN = re.compile(
    r"\b(?:cyber[- ]?attack|ransomware|data breach|data stolen|malware|"
    r"phishing|ddos|denial[- ]of[- ]service|"
    r"cyber espionage)\b",
    re.IGNORECASE,
)
CYBER_HACK_PATTERN = re.compile(r"\b(?:hacked|hackers?)\b", re.IGNORECASE)
CYBER_CONTEXT_PATTERN = re.compile(
    r"\b(?:data|account|website|system|network|computer|database|server|"
    r"email|customer|personal information)\b",
    re.IGNORECASE,
)
CYBER_IMPACT_PATTERN = re.compile(
    r"\b(?:ransomware|data breach|stolen|exposed|compromised|breached|hacked|outage|"
    r"disrupted|shutdown|exfiltrat\w*|stole)\b",
    re.IGNORECASE,
)
AI_CONTEXT_PATTERN = re.compile(
    r"\b(?:artificial intelligence|generative ai|ai|chatbot|"
    r"large language model|llm|deep ?fake|machine learning|"
    r"ai[- ](?:generated|powered|enabled)|foundation model|"
    r"facial recognition|voice clone|self[- ]driving)\b",
    re.IGNORECASE,
)
AI_INCIDENT_PATTERN = re.compile(
    r"\b(?:incident|accident|crash|malfunction|harm|injur\w*|death|died|"
    r"suicid\w*|misinformation|disinformation|deep ?fake\w*|"
    r"hallucinat\w*|unsafe|dangerous|safety failure|lawsuit|"
    r"investigation|bias|discriminat\w*|privacy breach|privacy violation|"
    r"data (?:breach|leak|exposure)|copyright (?:dispute|lawsuit|infringement)|"
    r"misidentif\w*|wrongful arrest|impersonat\w*|fraud|scam|surveillance)\b",
    re.IGNORECASE,
)
AI_HIGH_IMPACT_PATTERN = re.compile(
    r"\b(?:accident|crash|malfunction|harm|injur\w*|death|died|suicid\w*|"
    r"fatal\w*|killed|hospitali[sz]\w*)\b",
    re.IGNORECASE,
)
NUCLEAR_INCIDENT_PATTERN = re.compile(
    r"\b(?:"
    r"(?:nuclear|atomic)\s+(?:threats?|attacks?|strikes?|tests?|explosions?|"
    r"accidents?|emergency|incident|meltdown|leak|release|detonation|war)"
    r"|(?:nuclear\s+(?:power\s+)?plant|nuclear\s+facility|reactor)"
    r".{0,80}\b(?:fire|explosion|meltdown|leak|release|accident|emergency|"
    r"incident|attack|evacuat\w*|breach)\b"
    r"|(?:nuclear|atomic)\s+(?:weapons?|warheads?)\s+"
    r"(?:test|detonation|strike|attack|use)"
    r"|(?:radiation|radioactive|radiological)\s+"
    r"(?:leak|release|contamination|exposure|poisoning|spike|emergency|"
    r"incident|accident)\b"
    r"|dirty\s+bomb"
    r")",
    re.IGNORECASE,
)
NUCLEAR_THREAT_PATTERN = re.compile(
    r"\b(?:threat\w*|warn\w*|vow\w*)\b.{0,60}\b(?:nuclear|atomic)\b"
    r"|\b(?:nuclear|atomic)\b.{0,60}\b(?:threat\w*|warn\w*|vow\w*)\b",
    re.IGNORECASE,
)
NUCLEAR_HIGH_IMPACT_PATTERN = re.compile(
    r"\b(?:meltdown\w*|explosion\w*|leak\w*|release\w*|contamination|"
    r"exposure|poisoning|fire|accident\w*|detonat\w*|evacuat\w*|"
    r"fatal\w*|killed|injur\w*|hospitali[sz]\w*)\b",
    re.IGNORECASE,
)
NRC_NUCLEAR_RELEVANCE_PATTERN = re.compile(
    r"\b(?:nuclear|reactor|radiation|radioactive|radiological|criticality|"
    r"fuel damage|fuel leak|lost source|stolen source|overexposure|"
    r"radioactive material)\b",
    re.IGNORECASE,
)
NRC_HIGH_IMPACT_PATTERN = re.compile(
    r"\b(?:general emergency|site area emergency|reactor accident|meltdown|"
    r"core damage|uncontrolled criticality|radiation (?:leak|release|exposure)|"
    r"radioactive (?:release|contamination)|overexposure|contamination|"
    r"fatal\w*|killed|injur\w*|evacuat\w*)\b"
    r"|\b(?:category|cat\.?)\s*[12]\b",
    re.IGNORECASE,
)


def iso_timestamp(value: object = None) -> str:
    """Convert USGS milliseconds, GDELT date strings, or now to ISO 8601."""
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value / 1000, timezone.utc).isoformat()

    if isinstance(value, str):
        text = value.strip()
        if text:
            try:
                parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                return parsed.astimezone(timezone.utc).isoformat()
            except ValueError:
                pass

            for pattern in ("%Y%m%d%H%M%S", "%Y-%m-%d %H:%M:%S"):
                try:
                    parsed = datetime.strptime(text, pattern).replace(tzinfo=timezone.utc)
                    return parsed.isoformat()
                except ValueError:
                    continue

    return datetime.now(timezone.utc).isoformat()


def fetch_json(session: requests.Session, url: str, params: dict | None = None) -> dict:
    response = session.get(url, params=params, timeout=TIMEOUT_SECONDS)
    response.raise_for_status()
    payload = response.json()
    return payload if isinstance(payload, dict) else {}


def fetch_usgs(session: requests.Session) -> list[dict]:
    payload = fetch_json(session, USGS_URL)
    if payload.get("type") != "FeatureCollection" or not isinstance(
        payload.get("features"), list
    ):
        raise ValueError("USGS response was not a GeoJSON FeatureCollection")
    features: list[dict] = []

    for source_feature in payload.get("features", []):
        if not isinstance(source_feature, dict):
            continue

        geometry = source_feature.get("geometry")
        properties = source_feature.get("properties", {})
        if not isinstance(geometry, dict) or not isinstance(properties, dict):
            continue
        coordinates = geometry.get("coordinates")
        if not (
            isinstance(coordinates, list)
            and len(coordinates) >= 2
            and isinstance(coordinates[0], (int, float))
            and isinstance(coordinates[1], (int, float))
        ):
            continue

        magnitude = properties.get("mag")
        try:
            magnitude = float(magnitude)
        except (TypeError, ValueError):
            continue

        if 4.5 <= magnitude < 6.0:
            severity = "amber"
        elif magnitude >= 6.0:
            severity = "red"
        else:
            continue

        event_id = str(source_feature.get("id") or properties.get("code") or "")
        if not event_id:
            event_id = hashlib.sha1(
                f"usgs:{properties.get('place')}:{properties.get('time')}".encode()
            ).hexdigest()

        features.append(
            {
                "type": "Feature",
                "geometry": {"type": "Point", "coordinates": [coordinates[0], coordinates[1]]},
                "properties": {
                    "id": f"usgs:{event_id}",
                    "title": str(properties.get("place") or "Unspecified earthquake"),
                    "category": "Disaster",
                    "severity": severity,
                    "source": "USGS",
                    "evidence_type": "official_feed",
                    "source_count": 1,
                    "timestamp": iso_timestamp(properties.get("time")),
                    "url": str(properties.get("url") or "https://earthquake.usgs.gov/"),
                    "classification_method": "USGS magnitude threshold",
                },
            }
        )

    return features


def get_source_count(properties: dict) -> int | None:
    for key in ("source_count", "sources", "num_sources", "numsources"):
        value = properties.get(key)
        if isinstance(value, (int, float)):
            return int(value)
        if isinstance(value, str):
            try:
                return int(float(value))
            except ValueError:
                continue
    return None


def first_coordinates(geometry: dict) -> list[float] | None:
    coordinates = geometry.get("coordinates")

    def find_point(value: object) -> list[float] | None:
        if not isinstance(value, list):
            return None
        if (
            len(value) >= 2
            and isinstance(value[0], (int, float))
            and isinstance(value[1], (int, float))
        ):
            return [float(value[0]), float(value[1])]
        for item in value:
            point = find_point(item)
            if point:
                return point
        return None

    return find_point(coordinates)


def get_mention_count(properties: dict) -> int:
    for key in ("count", "mentions", "mentioncount", "mention_count", "nummentions", "count_articles"):
        value = properties.get(key)
        if isinstance(value, (int, float)):
            return int(value)
        if isinstance(value, str):
            try:
                return int(float(value))
            except ValueError:
                continue
    return 0


def gdelt_timestamp(properties: dict) -> str:
    for key in ("timestamp", "datetime", "date", "seendate"):
        if key in properties:
            return iso_timestamp(properties[key])
    return iso_timestamp()


def gdelt_url(properties: dict) -> str:
    for key in ("url", "link", "sourceurl", "shareimage", "urlpic"):
        value = properties.get(key)
        if isinstance(value, str) and value.startswith(("http://", "https://")):
            return value
    return "https://www.gdeltproject.org/"


def parse_gdelt_payload(payload: dict, keyword_group: str) -> list[dict]:
    features: list[dict] = []
    for source_feature in payload.get("features", []):
        if not isinstance(source_feature, dict):
            continue

        properties = source_feature.get("properties", {})
        if not isinstance(properties, dict):
            properties = {}

        geometry = source_feature.get("geometry")
        coordinates = None
        if isinstance(geometry, dict):
            coordinates = first_coordinates(geometry)

        if coordinates is None:
            latitude = properties.get("lat")
            longitude = properties.get("lon", properties.get("long"))
            try:
                if latitude is not None and longitude is not None:
                    coordinates = [float(longitude), float(latitude)]
            except (TypeError, ValueError):
                coordinates = None
        if coordinates is None:
            continue

        mention_count = get_mention_count(properties)
        if mention_count < 10:
            continue

        title = str(
            properties.get("name")
            or properties.get("title")
            or properties.get("location")
            or "GDELT location"
        )
        if keyword_group == "violent":
            severity = "red"
        else:
            severity = "amber"

        stable_text = f"gdelt:{title}:{coordinates[0]:.4f}:{coordinates[1]:.4f}:{keyword_group}"
        event_id = hashlib.sha1(stable_text.encode()).hexdigest()
        normalized_properties = {
            "id": f"gdelt:{event_id}",
            "title": title,
            "category": "Conflict",
            "severity": severity,
            "source": "GDELT GEO 2.0",
            "evidence_type": "media_report",
            "classification_method": "GDELT GEO keyword aggregation",
            "timestamp": gdelt_timestamp(properties),
            "url": gdelt_url(properties),
            "mention_count": mention_count,
        }
        source_count = get_source_count(properties)
        if source_count is not None:
            normalized_properties["source_count"] = source_count

        features.append(
            {
                "type": "Feature",
                "geometry": {"type": "Point", "coordinates": coordinates},
                "properties": normalized_properties,
            }
        )

    return features


def fetch_gdelt(session: requests.Session) -> tuple[list[dict], bool]:
    features: list[dict] = []
    geo_available = False
    groups = (
        ("violent", "violent OR explosion OR bomb OR bombing OR attack OR terrorism"),
        ("protest", "protest OR unrest OR riot OR demonstration OR strike"),
    )

    for keyword_group, query in groups:
        try:
            payload = fetch_json(
                session,
                GDELT_GEO_URL,
                {
                    "QUERY": query,
                    "TIMESPAN": "7d",
                    "FORMAT": "GeoJSON",
                    "MAXROWS": 250,
                },
            )
            if payload.get("type") != "FeatureCollection" or not isinstance(
                payload.get("features"), list
            ):
                raise ValueError("GDELT GEO response was not a GeoJSON FeatureCollection")
            geo_available = True
            features.extend(parse_gdelt_payload(payload, keyword_group))
        except requests.HTTPError as exc:
            print(f"GDELT GEO 2.0 {keyword_group} query failed: {exc}")
            if exc.response is not None and exc.response.status_code == 404:
                break
        except (requests.RequestException, json.JSONDecodeError, ValueError) as exc:
            print(f"GDELT GEO 2.0 {keyword_group} query failed: {exc}")

    try:
        event_features, events_available = fetch_gdelt_event_exports(session)
        features.extend(event_features)
    except (requests.RequestException, ValueError, zipfile.BadZipFile) as exc:
        print(f"GDELT Events + GKG fetch failed: {exc}")
        events_available = False

    return features, geo_available or events_available


def fetch_gdelt_event_exports(
    session: requests.Session,
) -> tuple[list[dict], bool]:
    """Fetch recent event records, validating event codes against GKG headlines."""
    response = session.get(GDELT_LASTUPDATE_URL, timeout=TIMEOUT_SECONDS)
    response.raise_for_status()
    export_url = next(
        (
            line.split()[-1]
            for line in response.text.splitlines()
            if line.split() and ".export.CSV.zip" in line.split()[-1]
        ),
        None,
    )
    if not export_url:
        raise ValueError("GDELT lastupdate feed did not contain an Events export")

    latest_filename = export_url.rsplit("/", 1)[-1].split(".", 1)[0]
    latest_timestamp = datetime.strptime(latest_filename, "%Y%m%d%H%M%S")
    export_base_url = export_url.rsplit("/", 1)[0].replace("http://", "https://")
    features: list[dict] = []
    source_available = False
    violent_codes = {"18", "19", "20"}
    protest_codes = {"14"}

    for interval in range(GDELT_EXPORT_INTERVALS):
        timestamp = latest_timestamp.replace(tzinfo=timezone.utc) - timedelta(
            minutes=15 * interval
        )
        timestamp_text = timestamp.strftime("%Y%m%d%H%M%S")
        event_url = f"{export_base_url}/{timestamp_text}.export.CSV.zip"
        gkg_url = f"{export_base_url}/{timestamp_text}.gkg.csv.zip"
        try:
            gkg_rows = fetch_gkg_rows(session, gkg_url)
            source_available = True
            headlines = gkg_headlines(gkg_rows)
            features.extend(parse_gkg_incidents(gkg_rows))
            export_response = session.get(event_url, timeout=TIMEOUT_SECONDS)
            export_response.raise_for_status()
            with zipfile.ZipFile(io.BytesIO(export_response.content)) as archive:
                csv_name = next(
                    (name for name in archive.namelist() if name.lower().endswith(".csv")),
                    None,
                )
                if csv_name is None:
                    raise ValueError("GDELT export archive contained no CSV file")
                with archive.open(csv_name) as csv_file:
                    reader = csv.reader(
                        io.TextIOWrapper(csv_file, encoding="utf-8", newline=""),
                        delimiter="\t",
                    )
                    for row in reader:
                        if len(row) < 61:
                            continue

                        event_root = row[28].strip().zfill(2)
                        if event_root not in violent_codes | protest_codes:
                            continue

                        source_url = row[60].strip()
                        headline = headlines.get(normalize_article_url(source_url))
                        if not headline:
                            continue
                        severity = classify_conflict_headline(headline, event_root)
                        if severity is None:
                            continue

                        try:
                            latitude = float(row[56])
                            longitude = float(row[57])
                        except ValueError:
                            continue
                        if (
                            not -90 <= latitude <= 90
                            or not -180 <= longitude <= 180
                            or (latitude == 0 and longitude == 0)
                        ):
                            continue

                        event_id = row[0].strip()
                        if not event_id:
                            continue

                        location = " ".join(row[52].split()) or "unidentified location"
                        if not source_url.startswith(("http://", "https://")):
                            source_url = "https://www.gdeltproject.org/"
                        mention_count = parse_integer(row[31])
                        source_count = parse_integer(row[32])
                        article_count = parse_integer(row[33])

                        features.append(
                            {
                                "type": "Feature",
                                "geometry": {
                                    "type": "Point",
                                    "coordinates": [longitude, latitude],
                                },
                                "properties": {
                                    "id": f"gdelt-event:{event_id}",
                                    "title": f"{headline} — {location}",
                                    "category": "Conflict",
                                    "severity": severity,
                                    "source": "GDELT Events + GKG",
                                    "evidence_type": "media_report",
                                    "classification_method": (
                                        "GDELT CAMEO and headline rules"
                                    ),
                                    "source_count": source_count,
                                    "article_count": article_count,
                                    "timestamp": iso_timestamp(row[59]),
                                    "url": source_url,
                                    "event_code": row[26].strip(),
                                    "mention_count": mention_count,
                                },
                            }
                        )
        except (requests.RequestException, zipfile.BadZipFile, ValueError) as exc:
            print(f"GDELT Events export {timestamp_text} unavailable: {exc}")

    return features, source_available


def classify_conflict_headline(headline: str, event_root: str) -> str | None:
    if (
        NON_CONFLICT_HEADLINE_PATTERN.search(headline)
        or RETROSPECTIVE_HEADLINE_PATTERN.search(headline)
    ):
        return None
    if event_root in {"18", "19", "20"} and RED_HEADLINE_PATTERN.search(headline):
        return "red"
    if event_root == "14" and AMBER_HEADLINE_PATTERN.search(headline):
        return "amber"
    return None


def normalize_article_url(value: str) -> str:
    parsed = urlsplit(value.strip())
    hostname = (parsed.hostname or "").lower().removeprefix("www.")
    return f"{hostname}{parsed.path.rstrip('/')}"


def parse_integer(value: str) -> int:
    try:
        return int(value or 0)
    except ValueError:
        return 0


def fetch_gkg_rows(session: requests.Session, url: str) -> list[list[str]]:
    response = session.get(url, timeout=TIMEOUT_SECONDS)
    response.raise_for_status()
    rows: list[list[str]] = []

    with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
        csv_name = next(
            (name for name in archive.namelist() if name.lower().endswith(".csv")),
            None,
        )
        if csv_name is None:
            raise ValueError("GDELT GKG archive contained no CSV file")
        with archive.open(csv_name) as csv_file:
            reader = csv.reader(
                io.TextIOWrapper(csv_file, encoding="utf-8", newline=""),
                delimiter="\t",
            )
            rows.extend(row for row in reader if len(row) > 26)

    return rows


def extract_gkg_title(row: list[str]) -> str:
    if len(row) <= 26:
        return ""
    title_match = re.search(
        r"<PAGE_TITLE>(.*?)</PAGE_TITLE>",
        row[26],
        flags=re.IGNORECASE,
    )
    return html.unescape(title_match.group(1).strip()) if title_match else ""


def gkg_headlines(rows: list[list[str]]) -> dict[str, str]:
    return {
        normalize_article_url(row[4]): title
        for row in rows
        if len(row) > 4
        and row[4]
        and (title := extract_gkg_title(row))
    }


def classify_gkg_incident(headline: str) -> tuple[str, str] | None:
    explicit_cyber_attack = CYBER_ATTACK_PATTERN.search(headline)
    contextual_hacking = CYBER_HACK_PATTERN.search(
        headline
    ) and CYBER_CONTEXT_PATTERN.search(headline)
    if explicit_cyber_attack or contextual_hacking:
        severity = "red" if CYBER_IMPACT_PATTERN.search(headline) else "amber"
        return "Cyberattack", severity
    if NUCLEAR_INCIDENT_PATTERN.search(headline) or NUCLEAR_THREAT_PATTERN.search(
        headline
    ):
        severity = "red" if NUCLEAR_HIGH_IMPACT_PATTERN.search(headline) else "amber"
        return "Nuclear Hazard", severity
    if AI_CONTEXT_PATTERN.search(headline) and AI_INCIDENT_PATTERN.search(headline):
        severity = "red" if AI_HIGH_IMPACT_PATTERN.search(headline) else "amber"
        return "AI Incident", severity
    return None


class NRCEventReportParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.div_depth = 0
        self.heading_parts: list[str] = []
        self.is_event_report_page = False
        self.in_heading = False
        self.in_bold = False
        self.bold_parts: list[str] = []
        self.pending_event_text = False
        self.event_metadata: dict | None = None
        self.event_metadata_depth: int | None = None
        self.event_text: dict | None = None
        self.event_text_depth: int | None = None
        self.event_records: list[dict] = []
        self.event_texts: list[str] = []

    def handle_starttag(self, tag: str, attributes: list[tuple[str, str | None]]) -> None:
        values = dict(attributes)
        if tag == "h1":
            self.in_heading = True
        if tag == "div":
            self.div_depth += 1
            element_id = values.get("id") or ""
            classes = set((values.get("class") or "").split())
            if re.fullmatch(r"en\d+", element_id) and "grid" in classes:
                self.event_metadata = {"html_id": element_id, "parts": []}
                self.event_metadata_depth = self.div_depth
            elif (
                self.pending_event_text
                and "border" in classes
                and "grid" not in classes
            ):
                self.event_text = {"parts": []}
                self.event_text_depth = self.div_depth
                self.pending_event_text = False
        elif tag == "br":
            if self.event_metadata is not None:
                self.event_metadata["parts"].append("\n")
            if self.event_text is not None:
                self.event_text["parts"].append("\n")
        elif tag == "b":
            self.in_bold = True
            self.bold_parts = []

    def handle_data(self, data: str) -> None:
        if self.in_heading:
            self.heading_parts.append(data)
        if self.event_metadata is not None:
            self.event_metadata["parts"].append(data)
        if self.event_text is not None:
            self.event_text["parts"].append(data)
        if self.in_bold:
            self.bold_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "b":
            if " ".join(self.bold_parts).strip().casefold() == "event text":
                self.pending_event_text = True
            self.in_bold = False
        elif tag == "h1":
            heading = " ".join(self.heading_parts).strip()
            self.is_event_report_page = heading.startswith(
                "Event Notification Report for"
            )
            self.in_heading = False
        elif tag == "div":
            if (
                self.event_metadata is not None
                and self.event_metadata_depth == self.div_depth
            ):
                self.event_records.append(
                    {
                        "html_id": self.event_metadata["html_id"],
                        "metadata": "".join(self.event_metadata["parts"]),
                    }
                )
                self.event_metadata = None
                self.event_metadata_depth = None
            if (
                self.event_text is not None
                and self.event_text_depth == self.div_depth
            ):
                self.event_texts.append("".join(self.event_text["parts"]))
                self.event_text = None
                self.event_text_depth = None
            self.div_depth -= 1


def normalize_place_name(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", value.casefold()).strip()


def normalize_gazetteer_place_name(value: str) -> str:
    name = re.sub(
        r"\s+(?:city|town|village|borough|cdp|municipality)$",
        "",
        value.strip(),
        flags=re.IGNORECASE,
    )
    return normalize_place_name(name)


def parse_nrc_event_records(document: str) -> list[dict]:
    parser = NRCEventReportParser()
    parser.feed(document)
    parser.close()
    if not parser.is_event_report_page:
        raise ValueError("NRC response was not an Event Notification Report")

    report_date_match = re.search(
        r"Event Notification Report for\s+([A-Za-z]+\s+\d{1,2},\s+\d{4})",
        " ".join(parser.heading_parts),
    )
    report_date = report_date_match.group(1) if report_date_match else ""
    records = []
    for index, event in enumerate(parser.event_records):
        metadata = event["metadata"].replace("\xa0", " ")
        event_number_match = re.search(r"\bEvent Number:\s*(\d+)", metadata)
        city_state_match = re.search(
            r"\bCity:\s*(.*?)\s+\bState:\s*([A-Z]{2})\b",
            metadata,
        )
        event_date_match = re.search(
            r"\bEvent Date:\s*(\d{1,2}/\d{1,2}/\d{4})",
            metadata,
        )
        notification_date_match = re.search(
            r"\bNotification Date:\s*(\d{1,2}/\d{1,2}/\d{4})",
            metadata,
        )
        emergency_match = re.search(
            r"\bEmergency Class:\s*([^\n]+)",
            metadata,
            flags=re.IGNORECASE,
        )
        event_number = (
            event_number_match.group(1)
            if event_number_match
            else event["html_id"][2:]
        )
        city = city_state_match.group(1).strip() if city_state_match else ""
        state = city_state_match.group(2) if city_state_match else ""
        event_text = (
            parser.event_texts[index]
            if index < len(parser.event_texts)
            else ""
        )
        records.append(
            {
                "event_number": event_number,
                "metadata": metadata,
                "event_text": event_text,
                "city": city,
                "state": state,
                "event_date": (
                    event_date_match.group(1) if event_date_match else ""
                ),
                "notification_date": (
                    notification_date_match.group(1)
                    if notification_date_match
                    else ""
                ),
                "report_date": report_date,
                "emergency_class": (
                    emergency_match.group(1).strip() if emergency_match else ""
                ),
            }
        )
    return records


def classify_nrc_event(record: dict) -> tuple[str, str] | None:
    text = " ".join(
        (
            record.get("metadata", ""),
            record.get("event_text", ""),
            record.get("emergency_class", ""),
        )
    )
    if not NRC_NUCLEAR_RELEVANCE_PATTERN.search(text):
        return None
    severity = "red" if NRC_HIGH_IMPACT_PATTERN.search(text) else "amber"
    return "Nuclear Hazard", severity


def nrc_event_timestamp(record: dict) -> str | None:
    for value in (
        record.get("event_date"),
        record.get("notification_date"),
        record.get("report_date"),
    ):
        if not value:
            continue
        for date_format in ("%m/%d/%Y", "%B %d, %Y"):
            try:
                return datetime.strptime(value, date_format).replace(
                    tzinfo=timezone.utc
                ).isoformat()
            except ValueError:
                continue
    return None


def census_place_centroids(session: requests.Session) -> dict[tuple[str, str], list[float]]:
    gazetteer_bytes = None
    try:
        cached_bytes = CENSUS_GAZETTEER_CACHE_PATH.read_bytes()
        with zipfile.ZipFile(io.BytesIO(cached_bytes)) as archive:
            if any(name.lower().endswith(".txt") for name in archive.namelist()):
                gazetteer_bytes = cached_bytes
            else:
                raise ValueError("Cached Census gazetteer contained no text file")
    except FileNotFoundError:
        pass
    except (OSError, zipfile.BadZipFile, ValueError) as exc:
        print(f"Ignoring invalid Census gazetteer cache: {exc}")

    if gazetteer_bytes is None:
        response = session.get(CENSUS_GAZETTEER_URL, timeout=TIMEOUT_SECONDS)
        response.raise_for_status()
        gazetteer_bytes = response.content
        try:
            CENSUS_GAZETTEER_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
            temporary_path = CENSUS_GAZETTEER_CACHE_PATH.with_suffix(".tmp")
            temporary_path.write_bytes(gazetteer_bytes)
            temporary_path.replace(CENSUS_GAZETTEER_CACHE_PATH)
        except OSError as exc:
            print(f"Unable to cache Census gazetteer: {exc}")

    centroids = {}
    with zipfile.ZipFile(io.BytesIO(gazetteer_bytes)) as archive:
        text_name = next(
            (
                name
                for name in archive.namelist()
                if name.lower().endswith(".txt")
            ),
            None,
        )
        if text_name is None:
            raise ValueError("Census gazetteer archive contained no text file")
        with archive.open(text_name) as text_file:
            reader = csv.DictReader(
                io.TextIOWrapper(text_file, encoding="utf-8", newline=""),
                delimiter="|",
            )
            for row in reader:
                state = row.get("USPS", "").strip().upper()
                place = normalize_gazetteer_place_name(row.get("NAME", ""))
                try:
                    latitude = float(row["INTPTLAT"])
                    longitude = float(row["INTPTLONG"])
                except (KeyError, ValueError):
                    continue
                if state and place and -90 <= latitude <= 90 and -180 <= longitude <= 180:
                    centroids[(state, place)] = [longitude, latitude]
    return centroids


def fetch_nrc(session: requests.Session) -> tuple[list[dict], bool]:
    response = session.get(NRC_EVENT_REPORT_URL, timeout=TIMEOUT_SECONDS)
    response.raise_for_status()
    records = parse_nrc_event_records(response.text)
    candidates = []
    for record in records:
        classification = classify_nrc_event(record)
        if not classification:
            continue
        if not record["city"] or not record["state"]:
            print(
                f"NRC event {record['event_number']} skipped: "
                "location is missing"
            )
            continue
        timestamp = nrc_event_timestamp(record)
        if not timestamp:
            print(
                f"NRC event {record['event_number']} skipped: "
                "event date is missing or invalid"
            )
            continue
        candidates.append((record, classification, timestamp))

    if not candidates:
        return [], True

    centroids = census_place_centroids(session)
    features = []
    for record, classification, timestamp in candidates:
        coordinates = centroids.get(
            (record["state"], normalize_place_name(record["city"]))
        )
        if not coordinates:
            print(
                f"NRC event {record['event_number']} skipped: "
                f"no Census place centroid for {record['city']}, {record['state']}"
            )
            continue

        category, severity = classification
        summary = next(
            (
                " ".join(line.split())
                for line in record["event_text"].splitlines()
                if line.strip()
            ),
            "NRC event notification",
        )
        title = f"{summary[:160]} — {record['city']}, {record['state']}"
        features.append(
            {
                "type": "Feature",
                "geometry": {"type": "Point", "coordinates": coordinates},
                "properties": {
                    "id": f"nrc:{record['event_number']}",
                    "title": title,
                    "category": category,
                    "severity": severity,
                    "source": "U.S. NRC Event Notification",
                    "evidence_type": "official_feed",
                    "source_count": 1,
                    "timestamp": timestamp,
                    "url": f"{NRC_EVENT_REPORT_URL}#en{record['event_number']}",
                    "classification_method": "NRC event notice",
                    "location_precision": "census_place_centroid",
                },
            }
        )
    return features, True


def parse_gkg_locations(value: str) -> list[tuple[int, str, float, float]]:
    locations = []
    for location in value.split(";"):
        parts = location.split("#")
        if len(parts) < 6:
            continue
        try:
            location_type = int(parts[0])
            latitude = float(parts[4])
            longitude = float(parts[5])
        except ValueError:
            continue
        if (
            -90 <= latitude <= 90
            and -180 <= longitude <= 180
            and not (latitude == 0 and longitude == 0)
        ):
            locations.append((location_type, parts[1].strip(), latitude, longitude))
    return sorted(locations, key=lambda location: location[0], reverse=True)


def select_gkg_location(
    locations: list[tuple[int, str, float, float]], headline: str
) -> tuple[int, str, float, float] | None:
    if not locations:
        return None

    headline_words = set(re.findall(r"[a-z]{3,}", headline.lower()))

    def score(location: tuple[int, str, float, float]) -> tuple[int, int]:
        location_type, name, _, _ = location
        location_words = set(re.findall(r"[a-z]{3,}", name.lower()))
        return len(headline_words & location_words), location_type

    return max(locations, key=score)


def parse_gkg_incidents(rows: list[list[str]]) -> list[dict]:
    features = []
    for row in rows:
        if len(row) <= 9 or not row[4]:
            continue
        title = extract_gkg_title(row)
        classification = classify_gkg_incident(title)
        locations = parse_gkg_locations(row[9])
        selected_location = select_gkg_location(locations, title)
        if not classification or not selected_location:
            continue

        category, severity = classification
        _, location, latitude, longitude = selected_location
        source_url = row[4].strip()
        if not source_url.startswith(("http://", "https://")):
            continue
        stable_text = f"{row[0]}:{source_url}:{category}"
        event_id = hashlib.sha1(stable_text.encode()).hexdigest()

        features.append(
            {
                "type": "Feature",
                "geometry": {
                    "type": "Point",
                    "coordinates": [longitude, latitude],
                },
                "properties": {
                    "id": f"gdelt-gkg:{event_id}",
                    "title": f"{title} — {location}",
                    "category": category,
                    "severity": severity,
                    "source": "GDELT GKG",
                    "evidence_type": "media_report",
                    "classification_method": "GDELT headline keyword rules",
                    "source_count": 1,
                    "timestamp": iso_timestamp(row[1]),
                    "url": source_url,
                },
            }
        )

    return features


def haversine_km(first: Iterable[float], second: Iterable[float]) -> float:
    lon1, lat1 = first
    lon2, lat2 = second
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    delta_phi = math.radians(lat2 - lat1)
    delta_lambda = math.radians(lon2 - lon1)
    a = (
        math.sin(delta_phi / 2) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(delta_lambda / 2) ** 2
    )
    return 6371.0 * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def deduplicate(features: list[dict]) -> list[dict]:
    unique: list[dict] = []
    seen_ids: set[str] = set()
    seen_sources: set[tuple[str, str, str]] = set()

    for feature in features:
        properties = feature["properties"]
        feature_id = properties["id"]
        if feature_id in seen_ids:
            continue

        source_key = (
            properties.get("category", ""),
            properties.get("severity", ""),
            normalize_article_url(properties.get("url", "")),
        )
        if source_key[2] and source_key in seen_sources:
            continue

        coordinates = feature["geometry"]["coordinates"]
        duplicate = False
        for existing in unique:
            if (
                existing["properties"].get("category")
                != properties.get("category")
                or existing["properties"].get("severity")
                != properties.get("severity")
            ):
                continue
            existing_coordinates = existing["geometry"]["coordinates"]
            if haversine_km(coordinates, existing_coordinates) <= PROXIMITY_KM:
                duplicate = True
                break

        if not duplicate:
            seen_ids.add(feature_id)
            if source_key[2]:
                seen_sources.add(source_key)
            unique.append(feature)

    return unique


def features_from_source(features: list[dict], provider: str) -> list[dict]:
    retained = []
    for feature in features:
        if not isinstance(feature, dict):
            continue
        properties = feature.get("properties")
        geometry = feature.get("geometry")
        if (
            not isinstance(properties, dict)
            or not properties.get("id")
            or not isinstance(geometry, dict)
            or not isinstance(geometry.get("coordinates"), list)
        ):
            continue
        source = str(properties.get("source") or "")
        if (
            (provider == "USGS" and source == "USGS")
            or (provider == "GDELT" and source.startswith("GDELT"))
            or (provider == "NRC" and source.startswith("U.S. NRC"))
        ):
            retained.append(feature)
    return retained


def build_payload(
    session: requests.Session,
    previous_payload: dict,
    checked_at: str,
) -> dict:
    previous_features = previous_payload.get("features", [])
    if not isinstance(previous_features, list):
        previous_features = []
    previous_health = previous_payload.get("source_health", {})
    if not isinstance(previous_health, dict):
        previous_health = {}

    features: list[dict] = []
    source_results: dict[str, bool] = {}
    try:
        features.extend(fetch_usgs(session))
        source_results["USGS"] = True
    except (requests.RequestException, json.JSONDecodeError, ValueError) as exc:
        print(f"USGS fetch failed: {exc}")
        source_results["USGS"] = False

    try:
        gdelt_features, source_results["GDELT"] = fetch_gdelt(session)
        features.extend(gdelt_features)
        if not source_results["GDELT"]:
            print("GDELT fetch failed: no GDELT feed responded")
    except (requests.RequestException, ValueError, zipfile.BadZipFile) as exc:
        print(f"GDELT fetch failed: {exc}")
        source_results["GDELT"] = False

    try:
        nrc_features, source_results["NRC"] = fetch_nrc(session)
        features.extend(nrc_features)
        if not source_results["NRC"]:
            print("NRC fetch failed: no NRC Event Notification data responded")
    except (
        requests.RequestException,
        ValueError,
        zipfile.BadZipFile,
    ) as exc:
        print(f"NRC fetch failed: {exc}")
        source_results["NRC"] = False

    source_health = {}
    for provider, succeeded in source_results.items():
        previous_record = previous_health.get(provider, {})
        if not isinstance(previous_record, dict):
            previous_record = {}
        source_health[provider] = {
            "status": "available" if succeeded else "unavailable",
            "last_success_at": (
                checked_at
                if succeeded
                else previous_record.get("last_success_at")
            ),
        }
        if not succeeded:
            features.extend(features_from_source(previous_features, provider))

    any_source_succeeded = any(source_results.values())
    generated_at = (
        checked_at if any_source_succeeded else previous_payload.get("generated_at")
    )
    return {
        "type": "FeatureCollection",
        "generated_at": generated_at,
        "checked_at": checked_at,
        "source_health": source_health,
        "features": deduplicate(features),
    }


def load_previous_payload() -> dict:
    if not OUTPUT_PATH.exists():
        return {}
    try:
        payload = json.loads(OUTPUT_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Unable to read existing threat data: {exc}") from exc
    if (
        not isinstance(payload, dict)
        or payload.get("type") != "FeatureCollection"
        or not isinstance(payload.get("features"), list)
    ):
        raise ValueError("Existing threat data is not a valid FeatureCollection")
    return payload


def load_previous_history() -> dict:
    if not HISTORY_PATH.exists():
        return {}
    try:
        payload = json.loads(HISTORY_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Unable to read existing threat history: {exc}") from exc
    if (
        not isinstance(payload, dict)
        or payload.get("type") != "FeatureCollection"
        or not isinstance(payload.get("features"), list)
    ):
        raise ValueError("Existing threat history is not a valid FeatureCollection")
    return payload


def build_history_payload(
    current_payload: dict,
    previous_history: dict,
    checked_at: datetime,
) -> dict:
    cutoff = checked_at - timedelta(days=HISTORY_RETENTION_DAYS)
    features_by_id: dict[str, tuple[datetime, dict]] = {}
    candidates = [
        *previous_history.get("features", []),
        *current_payload.get("features", []),
    ]

    for feature in candidates:
        if not isinstance(feature, dict):
            continue
        properties = feature.get("properties")
        if not isinstance(properties, dict):
            continue
        identifier = properties.get("id") or feature.get("id")
        timestamp = properties.get("timestamp")
        if not identifier or not isinstance(timestamp, str):
            continue
        try:
            parsed_timestamp = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )
        except ValueError:
            continue
        if parsed_timestamp.tzinfo is None:
            parsed_timestamp = parsed_timestamp.replace(tzinfo=timezone.utc)
        parsed_timestamp = parsed_timestamp.astimezone(timezone.utc)
        if parsed_timestamp < cutoff:
            continue
        features_by_id[str(identifier)] = (parsed_timestamp, feature)

    ordered_features = [
        feature
        for _, feature in sorted(
            features_by_id.values(),
            key=lambda item: (item[0], str(item[1]["properties"].get("id", ""))),
            reverse=True,
        )
    ]
    previous_features = previous_history.get("features", [])
    archive_changed = previous_features != ordered_features
    generated_at = (
        checked_at.isoformat()
        if archive_changed or not previous_history.get("generated_at")
        else previous_history["generated_at"]
    )
    return {
        "type": "FeatureCollection",
        "generated_at": generated_at,
        "retention_days": HISTORY_RETENTION_DAYS,
        "features": ordered_features,
    }


def validate_feature_collection(payload: dict, label: str) -> None:
    if not isinstance(payload, dict) or payload.get("type") != "FeatureCollection":
        raise ValueError(f"{label} is not a GeoJSON FeatureCollection")
    features = payload.get("features")
    if not isinstance(features, list):
        raise ValueError(f"{label} has no feature list")

    generated_at = payload.get("generated_at")
    if not isinstance(generated_at, str):
        raise ValueError(f"{label} has no generated_at timestamp")
    try:
        generated_timestamp = datetime.fromisoformat(
            generated_at.replace("Z", "+00:00")
        )
    except ValueError as exc:
        raise ValueError(f"{label} has an invalid generated_at timestamp") from exc
    if generated_timestamp.tzinfo is None:
        raise ValueError(f"{label} generated_at timestamp has no timezone")

    for index, feature in enumerate(features):
        feature_label = f"{label} feature {index}"
        if not isinstance(feature, dict) or feature.get("type") != "Feature":
            raise ValueError(f"{feature_label} is not a GeoJSON Feature")
        geometry = feature.get("geometry")
        coordinates = geometry.get("coordinates") if isinstance(geometry, dict) else None
        if (
            not isinstance(geometry, dict)
            or geometry.get("type") != "Point"
            or not isinstance(coordinates, list)
            or len(coordinates) < 2
        ):
            raise ValueError(f"{feature_label} is not a point")
        try:
            longitude, latitude = float(coordinates[0]), float(coordinates[1])
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{feature_label} has invalid coordinates") from exc
        if (
            not math.isfinite(longitude)
            or not math.isfinite(latitude)
            or not -180 <= longitude <= 180
            or not -90 <= latitude <= 90
        ):
            raise ValueError(f"{feature_label} has out-of-range coordinates")

        properties = feature.get("properties")
        if not isinstance(properties, dict):
            raise ValueError(f"{feature_label} has no properties")
        for key in ("id", "title", "category", "severity", "source", "timestamp", "url"):
            if not isinstance(properties.get(key), str) or not properties[key].strip():
                raise ValueError(f"{feature_label} is missing {key}")
        if properties["category"] not in ALLOWED_CATEGORIES:
            raise ValueError(f"{feature_label} has an unsupported category")
        if properties["severity"] not in ALLOWED_SEVERITIES:
            raise ValueError(f"{feature_label} has an unsupported severity")
        try:
            timestamp = datetime.fromisoformat(
                properties["timestamp"].replace("Z", "+00:00")
            )
        except ValueError as exc:
            raise ValueError(f"{feature_label} has an invalid timestamp") from exc
        if timestamp.tzinfo is None:
            raise ValueError(f"{feature_label} timestamp has no timezone")
        source_url = urlsplit(properties["url"])
        if source_url.scheme not in {"http", "https"} or not source_url.netloc:
            raise ValueError(f"{feature_label} has an invalid source URL")


def validate_output_files() -> None:
    for path, label in (
        (OUTPUT_PATH, "Live threat data"),
        (HISTORY_PATH, "Threat history"),
    ):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"Unable to read {label}: {exc}") from exc
        validate_feature_collection(payload, label)
    print("Validated live threat data and 30-day history.")


def main() -> None:
    session = requests.Session()
    session.headers.update({"User-Agent": "OSINT-Threat-Monitor/1.0"})
    checked_at = datetime.now(timezone.utc)
    payload = build_payload(
        session,
        load_previous_payload(),
        checked_at.isoformat(),
    )
    source_statuses = {
        provider: record["status"]
        for provider, record in payload["source_health"].items()
    }
    print(
        "Provider status: "
        + ", ".join(
            f"{provider}={status}"
            for provider, status in source_statuses.items()
        )
    )
    if not any(status == "available" for status in source_statuses.values()):
        raise RuntimeError(
            "All threat providers are unavailable; leaving published data unchanged."
        )
    validate_feature_collection(payload, "Live threat data")

    history = build_history_payload(
        payload,
        load_previous_history(),
        checked_at,
    )
    validate_feature_collection(history, "Threat history")

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = OUTPUT_PATH.with_suffix(".json.tmp")
    temporary_history_path = HISTORY_PATH.with_suffix(".json.tmp")
    temporary_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    temporary_history_path.write_text(
        json.dumps(history, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    temporary_path.replace(OUTPUT_PATH)
    temporary_history_path.replace(HISTORY_PATH)
    print(f"Wrote {len(payload['features'])} threats to {OUTPUT_PATH}")
    print(f"Retained {len(history['features'])} threats in {HISTORY_PATH}")
    validate_output_files()


if __name__ == "__main__":
    if sys.argv[1:] == ["--validate"]:
        validate_output_files()
    elif sys.argv[1:]:
        raise SystemExit("Usage: fetch_threats.py [--validate]")
    else:
        main()
