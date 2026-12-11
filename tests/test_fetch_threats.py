import contextlib
import io
import tempfile
import zipfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from requests.exceptions import ConnectionError

from scripts.fetch_threats import (
    NRCEventReportParser,
    build_history_payload,
    build_payload,
    classify_gkg_incident,
    classify_nrc_event,
    census_place_centroids,
    fetch_nrc,
    main as fetch_threats_main,
    parse_nrc_event_records,
    validate_feature_collection,
)


class AIIncidentClassificationTests(unittest.TestCase):
    def test_detects_privacy_and_deepfake_incidents(self):
        examples = (
            (
                "AI chatbot privacy violation exposes private conversations",
                ("AI Incident", "amber"),
            ),
            (
                "AI-generated voice clone used to scam elderly voters",
                ("AI Incident", "amber"),
            ),
            (
                "Facial recognition misidentifies man, leading to wrongful arrest",
                ("AI Incident", "amber"),
            ),
        )
        for headline, expected in examples:
            with self.subTest(headline=headline):
                self.assertEqual(classify_gkg_incident(headline), expected)

    def test_marks_fatal_autonomous_vehicle_incident_red(self):
        self.assertEqual(
            classify_gkg_incident("Self-driving vehicle crash kills two passengers"),
            ("AI Incident", "red"),
        )

    def test_keeps_data_breach_classification_as_cyberattack(self):
        self.assertEqual(
            classify_gkg_incident("AI chatbot data breach exposes private conversations"),
            ("Cyberattack", "red"),
        )

    def test_ignores_routine_ai_product_news(self):
        self.assertIsNone(
            classify_gkg_incident("AI company launches a new assistant"),
        )


class NuclearHazardClassificationTests(unittest.TestCase):
    def test_marks_active_radiation_hazards_red(self):
        examples = (
            "Radiation leak forces evacuation near nuclear reactor",
            "Nuclear plant explosion exposes workers to radiation",
        )
        for headline in examples:
            with self.subTest(headline=headline):
                self.assertEqual(
                    classify_gkg_incident(headline),
                    ("Nuclear Hazard", "red"),
                )

    def test_marks_nuclear_weapon_threats_amber(self):
        self.assertEqual(
            classify_gkg_incident("Leader threatens nuclear strike amid crisis"),
            ("Nuclear Hazard", "amber"),
        )

    def test_ignores_routine_nuclear_energy_news(self):
        self.assertIsNone(
            classify_gkg_incident("Country approves new nuclear power plant"),
        )

    def test_keeps_cyber_incidents_ahead_of_nuclear_context(self):
        self.assertEqual(
            classify_gkg_incident(
                "Cyberattack causes an outage at nuclear plant after hackers breach network"
            ),
            ("Cyberattack", "red"),
        )


NRC_EVENT_REPORT_HTML = """
<html><body>
<h1>Event Notification Report for December 11, 2026</h1>
<div class="nrc-event-report-day">
  <div class="grid border" id="en58555">
    <div><b>Event Number:</b> 58555<br>
      <b>City:</b> Maryland Heights &nbsp; <b>State:</b> MO<br>
    </div>
    <div><b>Notification Date:</b> 12/04/2026<br>
      <b>Event Date:</b> 12/04/2026<br>
    </div>
    <div><b>Emergency Class:</b> Non Emergency<br>
      Lost/Stolen LNM&gt;10x
    </div>
  </div>
  <b>Event Text</b>
  <div class="border">LOST SOURCE<br>
    Package containing a radioactive source was lost in transit.
  </div>
</div>
</body></html>
"""


class NuclearRegulatoryCommissionFeedTests(unittest.TestCase):
    def test_classifies_nrc_notices_by_reported_impact(self):
        self.assertEqual(
            classify_nrc_event(
                {"event_text": "Radiation release forces evacuation"}
            ),
            ("Nuclear Hazard", "red"),
        )
        self.assertEqual(
            classify_nrc_event(
                {"event_text": "Radioactive source lost during transit"}
            ),
            ("Nuclear Hazard", "amber"),
        )
        self.assertIsNone(
            classify_nrc_event({"event_text": "Routine transformer maintenance"}),
        )

    def test_parses_event_records_and_details(self):
        records = parse_nrc_event_records(NRC_EVENT_REPORT_HTML)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["event_number"], "58555")
        self.assertEqual(records[0]["city"], "Maryland Heights")
        self.assertEqual(records[0]["state"], "MO")
        self.assertEqual(records[0]["event_date"], "12/04/2026")
        self.assertIn("radioactive source was lost", records[0]["event_text"])

    def test_fetches_official_feature_using_census_place_centroid(self):
        gazetteer = io.StringIO(
            "USPS|GEOID|NAME|INTPTLAT|INTPTLONG\n"
            "MO|2910770|Maryland Heights city|38.7131|-90.4298\n"
        )
        gazetteer_bytes = io.BytesIO()
        with zipfile.ZipFile(gazetteer_bytes, "w") as archive:
            archive.writestr(
                "2025_Gaz_place_national.txt",
                gazetteer.getvalue(),
            )
        nrc_response = Mock(
            text=NRC_EVENT_REPORT_HTML,
            raise_for_status=Mock(),
        )
        census_response = Mock(
            content=gazetteer_bytes.getvalue(),
            raise_for_status=Mock(),
        )
        session = Mock()
        session.get.side_effect = [nrc_response, census_response]

        with tempfile.TemporaryDirectory() as temporary_directory:
            with patch(
                "scripts.fetch_threats.CENSUS_GAZETTEER_CACHE_PATH",
                Path(temporary_directory) / "census.zip",
            ):
                features, available = fetch_nrc(session)

        self.assertTrue(available)
        self.assertEqual(len(features), 1)
        feature = features[0]
        self.assertEqual(
            feature["geometry"]["coordinates"],
            [-90.4298, 38.7131],
        )
        self.assertEqual(feature["properties"]["category"], "Nuclear Hazard")
        self.assertEqual(feature["properties"]["severity"], "amber")
        self.assertEqual(
            feature["properties"]["evidence_type"],
            "official_feed",
        )
        self.assertEqual(
            feature["properties"]["location_precision"],
            "census_place_centroid",
        )
        self.assertIn("#en58555", feature["properties"]["url"])

    def test_reuses_cached_census_gazetteer_without_network_request(self):
        gazetteer = io.StringIO(
            "USPS|GEOID|NAME|INTPTLAT|INTPTLONG\n"
            "MO|2910770|Maryland Heights city|38.7131|-90.4298\n"
        )
        gazetteer_bytes = io.BytesIO()
        with zipfile.ZipFile(gazetteer_bytes, "w") as archive:
            archive.writestr(
                "2025_Gaz_place_national.txt",
                gazetteer.getvalue(),
            )

        with tempfile.TemporaryDirectory() as temporary_directory:
            cache_path = Path(temporary_directory) / "census.zip"
            cache_path.write_bytes(gazetteer_bytes.getvalue())
            session = Mock()
            with patch(
                "scripts.fetch_threats.CENSUS_GAZETTEER_CACHE_PATH",
                cache_path,
            ):
                centroids = census_place_centroids(session)

        session.get.assert_not_called()
        self.assertEqual(centroids[("MO", "maryland heights")], [-90.4298, 38.7131])

    def test_rejects_an_unrecognized_nrc_page(self):
        parser = NRCEventReportParser()
        parser.feed("<html><h1>Not an NRC event report</h1></html>")
        self.assertFalse(parser.is_event_report_page)
        with self.assertRaisesRegex(ValueError, "Event Notification Report"):
            parse_nrc_event_records(
                "<html><h1>Not an NRC event report</h1></html>"
            )


class ThreatPayloadValidationTests(unittest.TestCase):
    def setUp(self):
        self.payload = {
            "type": "FeatureCollection",
            "generated_at": "2026-12-11T10:00:00+00:00",
            "features": [
                {
                    "type": "Feature",
                    "geometry": {
                        "type": "Point",
                        "coordinates": [-90.4298, 38.7131],
                    },
                    "properties": {
                        "id": "nrc:58555",
                        "title": "Lost source",
                        "category": "Nuclear Hazard",
                        "severity": "amber",
                        "source": "U.S. NRC Event Notification",
                        "timestamp": "2026-12-11T09:00:00+00:00",
                        "url": "https://www.nrc.gov/reports#en58555",
                    },
                }
            ],
        }

    def test_accepts_valid_point_feature_collection(self):
        validate_feature_collection(self.payload, "test payload")

    def test_rejects_invalid_coordinates_and_missing_properties(self):
        invalid_coordinates = {
            **self.payload,
            "features": [
                {
                    **self.payload["features"][0],
                    "geometry": {
                        "type": "Point",
                        "coordinates": [181, 38],
                    },
                }
            ],
        }
        with self.assertRaisesRegex(ValueError, "out-of-range coordinates"):
            validate_feature_collection(invalid_coordinates, "test payload")

        missing_url = {
            **self.payload,
            "features": [
                {
                    **self.payload["features"][0],
                    "properties": {
                        key: value
                        for key, value in self.payload["features"][0][
                            "properties"
                        ].items()
                        if key != "url"
                    },
                }
            ],
        }
        with self.assertRaisesRegex(ValueError, "missing url"):
            validate_feature_collection(missing_url, "test payload")


class FeedHealthTests(unittest.TestCase):
    def setUp(self):
        self.checked_at = "2026-12-11T11:00:00+00:00"
        self.previous_payload = {
            "type": "FeatureCollection",
            "generated_at": "2026-12-11T10:00:00+00:00",
            "features": [
                self.feature("usgs:old", "USGS", "Disaster", "amber", [-120, 40]),
                self.feature(
                    "gdelt:old",
                    "GDELT GKG",
                    "Conflict",
                    "red",
                    [20, 10],
                ),
                self.feature(
                    "nrc:old",
                    "U.S. NRC Event Notification",
                    "Nuclear Hazard",
                    "amber",
                    [-90, 38],
                ),
            ],
            "source_health": {
                "USGS": {
                    "status": "available",
                    "last_success_at": "2026-12-11T09:30:00+00:00",
                },
                "GDELT": {
                    "status": "available",
                    "last_success_at": "2026-12-11T09:45:00+00:00",
                },
                "NRC": {
                    "status": "available",
                    "last_success_at": "2026-12-11T09:50:00+00:00",
                },
            },
        }

    @staticmethod
    def feature(identifier, source, category, severity, coordinates):
        return {
            "type": "Feature",
            "geometry": {"type": "Point", "coordinates": coordinates},
            "properties": {
                "id": identifier,
                "title": identifier,
                "category": category,
                "severity": severity,
                "source": source,
                "timestamp": "2026-12-11T10:00:00+00:00",
                "url": f"https://example.com/{identifier}",
            },
        }

    def test_partial_failure_retains_data_and_source_success_times(self):
        fresh_usgs = self.feature(
            "usgs:new",
            "USGS",
            "Disaster",
            "amber",
            [-100, 30],
        )
        with (
            patch("scripts.fetch_threats.fetch_usgs", return_value=[fresh_usgs]),
            patch("scripts.fetch_threats.fetch_gdelt", return_value=([], False)),
            patch("scripts.fetch_threats.fetch_nrc", return_value=([], False)),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            payload = build_payload(
                object(),
                self.previous_payload,
                self.checked_at,
            )

        self.assertEqual(payload["generated_at"], self.checked_at)
        self.assertEqual(payload["source_health"]["USGS"]["status"], "available")
        self.assertEqual(
            payload["source_health"]["USGS"]["last_success_at"],
            self.checked_at,
        )
        self.assertEqual(payload["source_health"]["GDELT"]["status"], "unavailable")
        self.assertEqual(
            payload["source_health"]["GDELT"]["last_success_at"],
            "2026-12-11T09:45:00+00:00",
        )
        self.assertEqual(payload["source_health"]["NRC"]["status"], "unavailable")
        self.assertEqual(
            payload["source_health"]["NRC"]["last_success_at"],
            "2026-12-11T09:50:00+00:00",
        )
        self.assertEqual(
            {feature["properties"]["id"] for feature in payload["features"]},
            {"usgs:new", "gdelt:old", "nrc:old"},
        )

    def test_empty_successful_feeds_are_available(self):
        with (
            patch("scripts.fetch_threats.fetch_usgs", return_value=[]),
            patch("scripts.fetch_threats.fetch_gdelt", return_value=([], True)),
            patch("scripts.fetch_threats.fetch_nrc", return_value=([], True)),
        ):
            payload = build_payload(
                object(),
                self.previous_payload,
                self.checked_at,
            )

        self.assertEqual(payload["generated_at"], self.checked_at)
        self.assertEqual(
            {name: record["status"] for name, record in payload["source_health"].items()},
            {"USGS": "available", "GDELT": "available", "NRC": "available"},
        )

    def test_total_failure_preserves_previous_data_timestamp(self):
        with (
            patch(
                "scripts.fetch_threats.fetch_usgs",
                side_effect=ConnectionError("offline"),
            ),
            patch("scripts.fetch_threats.fetch_gdelt", return_value=([], False)),
            patch("scripts.fetch_threats.fetch_nrc", return_value=([], False)),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            payload = build_payload(
                object(),
                self.previous_payload,
                self.checked_at,
            )

        self.assertEqual(
            payload["generated_at"],
            self.previous_payload["generated_at"],
        )
        self.assertEqual(
            {feature["properties"]["id"] for feature in payload["features"]},
            {"usgs:old", "gdelt:old", "nrc:old"},
        )
        self.assertTrue(
            all(
                source["status"] == "unavailable"
                for source in payload["source_health"].values()
            )
        )

    def test_main_does_not_replace_published_files_when_all_sources_fail(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            output_path = Path(temporary_directory) / "threats.json"
            history_path = Path(temporary_directory) / "history.json"
            output_path.write_text("existing live data", encoding="utf-8")
            history_path.write_text("existing history", encoding="utf-8")
            with (
                patch("scripts.fetch_threats.OUTPUT_PATH", output_path),
                patch("scripts.fetch_threats.HISTORY_PATH", history_path),
                patch(
                    "scripts.fetch_threats.load_previous_payload",
                    return_value=self.previous_payload,
                ),
                patch(
                    "scripts.fetch_threats.load_previous_history",
                    return_value={"type": "FeatureCollection", "features": []},
                ),
                patch(
                    "scripts.fetch_threats.fetch_usgs",
                    side_effect=ConnectionError("offline"),
                ),
                patch(
                    "scripts.fetch_threats.fetch_gdelt",
                    return_value=([], False),
                ),
                patch(
                    "scripts.fetch_threats.fetch_nrc",
                    return_value=([], False),
                ),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                with self.assertRaisesRegex(RuntimeError, "All threat providers"):
                    fetch_threats_main()

            self.assertEqual(
                output_path.read_text(encoding="utf-8"),
                "existing live data",
            )
            self.assertEqual(
                history_path.read_text(encoding="utf-8"),
                "existing history",
            )


class ThreatHistoryTests(unittest.TestCase):
    def test_history_deduplicates_by_id_and_expires_old_events(self):
        now = datetime(2026, 12, 11, 11, tzinfo=timezone.utc)
        old_feature = FeedHealthTests.feature(
            "gdelt:expired",
            "GDELT GKG",
            "Conflict",
            "red",
            [30, 10],
        )
        old_feature["properties"]["timestamp"] = (
            now - timedelta(days=31)
        ).isoformat()
        previous_feature = FeedHealthTests.feature(
            "usgs:revised",
            "USGS",
            "Disaster",
            "amber",
            [-120, 40],
        )
        current_feature = FeedHealthTests.feature(
            "usgs:revised",
            "USGS",
            "Disaster",
            "amber",
            [-120, 40],
        )
        current_feature["properties"]["title"] = "Updated earthquake report"
        new_feature = FeedHealthTests.feature(
            "gdelt:new",
            "GDELT GKG",
            "Conflict",
            "red",
            [30, 10],
        )

        payload = build_history_payload(
            {"features": [current_feature, new_feature]},
            {
                "generated_at": "2026-12-10T00:00:00+00:00",
                "features": [old_feature, previous_feature],
            },
            now,
        )

        archived = {
            feature["properties"]["id"]: feature for feature in payload["features"]
        }
        self.assertEqual(set(archived), {"usgs:revised", "gdelt:new"})
        self.assertEqual(
            archived["usgs:revised"]["properties"]["title"],
            "Updated earthquake report",
        )
        self.assertEqual(payload["retention_days"], 30)

    def test_unchanged_history_keeps_its_last_change_time(self):
        first_check = datetime(2026, 12, 11, 11, tzinfo=timezone.utc)
        feature = FeedHealthTests.feature(
            "usgs:stable",
            "USGS",
            "Disaster",
            "amber",
            [-120, 40],
        )
        original = build_history_payload(
            {"features": [feature]},
            {},
            first_check,
        )
        next_check = first_check + timedelta(minutes=15)
        updated = build_history_payload(
            {"features": [feature]},
            original,
            next_check,
        )

        self.assertEqual(updated["generated_at"], original["generated_at"])


if __name__ == "__main__":
    unittest.main()
