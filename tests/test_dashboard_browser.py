import json
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright


PUBLIC_DIRECTORY = Path(__file__).resolve().parents[1] / "public"


MAPLIBRE_STUB = """
window.__mapState = { layers: {}, sources: {}, flyTo: null, popup: "" };
window.maplibregl = {
  Map: class {
    constructor() {
      this.layers = window.__mapState.layers;
      this.sources = window.__mapState.sources;
      this.handlers = {};
      this.canvas = { style: {} };
    }
    addControl() {}
    jumpTo(view) { this.view = view; }
    on(event, layerOrHandler, handler) {
      const callback = typeof layerOrHandler === "function" ? layerOrHandler : handler;
      (this.handlers[event] ||= []).push(callback);
      if (event === "load") setTimeout(callback, 0);
    }
    addSource(id, source) {
      this.sources[id] = {
        ...source,
        setData(data) { this.data = data; },
        getClusterExpansionZoom: async () => 6,
      };
    }
    getSource(id) { return this.sources[id]; }
    addLayer(layer) { this.layers[layer.id] = layer; }
    getLayer(id) { return this.layers[id]; }
    setPaintProperty(id, name, value) {
      this.layers[id].paint[name] = value;
    }
    isStyleLoaded() { return true; }
    getCanvas() { return this.canvas; }
    getZoom() { return 2; }
    getCenter() { return { lng: 0, lat: 20 }; }
    getBearing() { return 0; }
    getPitch() { return 0; }
    flyTo(view) { window.__mapState.flyTo = view; }
    easeTo() {}
  },
  NavigationControl: class {},
  AttributionControl: class {},
  Popup: class {
    setLngLat() { return this; }
    setHTML(html) { window.__mapState.popup = html; return this; }
    addTo() { return this; }
    remove() { return this; }
  },
};
"""


def build_payload():
    now = datetime.now(timezone.utc)
    reports = (
        (
            "nrc:58555",
            "Radiation source lost in transit — Maryland Heights, MO",
            "Nuclear Hazard",
            "amber",
            "U.S. NRC Event Notification",
            [-90.471843, 38.716774],
            "official_feed",
            "NRC event notice",
            "census_place_centroid",
        ),
        (
            "gdelt:conflict",
            "Violence reported near the border",
            "Conflict",
            "red",
            "GDELT GKG",
            [35.0, 31.0],
            "media_report",
            "GDELT headline keyword rules",
            None,
        ),
        (
            "usgs:earthquake",
            "Magnitude 5.0 earthquake",
            "Disaster",
            "amber",
            "USGS",
            [-120.0, 38.0],
            "official_feed",
            "USGS magnitude threshold",
            None,
        ),
    )
    features = []
    for index, report in enumerate(reports):
        (
            identifier,
            title,
            category,
            severity,
            source,
            coordinates,
            evidence_type,
            classification_method,
            location_precision,
        ) = report
        properties = {
            "id": identifier,
            "title": title,
            "category": category,
            "severity": severity,
            "source": source,
            "timestamp": (now - timedelta(minutes=index + 1)).isoformat(),
            "url": f"https://example.com/{identifier}",
            "evidence_type": evidence_type,
            "classification_method": classification_method,
        }
        if location_precision:
            properties["location_precision"] = location_precision
        features.append(
            {
                "type": "Feature",
                "geometry": {"type": "Point", "coordinates": coordinates},
                "properties": properties,
            }
        )

    return {
        "type": "FeatureCollection",
        "generated_at": now.isoformat(),
        "features": features,
        "source_health": {
            provider: {
                "status": "available",
                "last_success_at": now.isoformat(),
            }
            for provider in ("USGS", "GDELT", "NRC")
        },
    }


class DashboardRequestHandler(SimpleHTTPRequestHandler):
    threats_payload = {}
    history_payload = {}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(PUBLIC_DIRECTORY), **kwargs)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/data/threats.json":
            self.respond_json(self.threats_payload)
            return
        if path == "/data/threat-history.json":
            self.respond_json(self.history_payload)
            return
        self.path = path
        super().do_GET()

    def respond_json(self, payload):
        content = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, _format, *_args):
        pass


class DashboardBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        DashboardRequestHandler.threats_payload = build_payload()
        DashboardRequestHandler.history_payload = {
            "type": "FeatureCollection",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "features": [],
        }
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), DashboardRequestHandler)
        cls.server_thread = threading.Thread(
            target=cls.server.serve_forever,
            daemon=True,
        )
        cls.server_thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.playwright.stop()
        cls.server.shutdown()
        cls.server.server_close()
        cls.server_thread.join(timeout=5)

    def test_dashboard_renders_nuclear_provenance_and_map_interactions(self):
        page = self.browser.new_page()
        page.add_init_script(MAPLIBRE_STUB)
        page.route(
            "https://unpkg.com/**",
            lambda route: route.fulfill(
                status=200,
                content_type="text/javascript",
                body="",
            ),
        )
        try:
            page.goto(self.base_url, wait_until="domcontentloaded")
            page.locator("#feed-list .feed-item").first.wait_for(state="attached")

            self.assertEqual(page.locator("#red-count").inner_text(), "1")
            self.assertEqual(page.locator("#amber-count").inner_text(), "2")
            self.assertIn("NRC: Available", page.locator("#source-health").inner_text())

            page.get_by_role("button", name="Nuclear hazards").click()
            nuclear_report = page.locator("#feed-list .feed-item")
            self.assertEqual(nuclear_report.count(), 1)
            self.assertIn("Radiation source lost", nuclear_report.inner_text())
            self.assertEqual(
                page.evaluate(
                    "window.__mapState.layers['threat-pulse-nuclear'].paint['circle-color']"
                ),
                "#39ff14",
            )

            nuclear_report.click()
            self.assertEqual(
                page.evaluate("window.__mapState.flyTo.center"),
                [-90.471843, 38.716774],
            )
            self.assertIn(
                "Approximate city centroid",
                page.evaluate("window.__mapState.popup"),
            )

            page.get_by_role("button", name="Collapse threat feed").click()
            self.assertIn("collapsed", page.locator("#feed-panel").get_attribute("class"))
            page.get_by_role("button", name="Open threat feed").click()
            self.assertNotIn(
                "collapsed",
                page.locator("#feed-panel").get_attribute("class"),
            )
        finally:
            page.close()

    def test_mobile_starts_with_map_visible_and_panels_collapsible(self):
        page = self.browser.new_page(
            viewport={"width": 390, "height": 844},
            is_mobile=True,
            has_touch=True,
        )
        page.add_init_script(MAPLIBRE_STUB)
        page.route(
            "https://unpkg.com/**",
            lambda route: route.fulfill(
                status=200,
                content_type="text/javascript",
                body="",
            ),
        )
        try:
            page.goto(self.base_url, wait_until="domcontentloaded")
            page.locator("#feed-list .feed-item").first.wait_for(state="attached")

            self.assertNotIn(
                "expanded",
                page.locator("#control-panel").get_attribute("class"),
            )
            self.assertEqual(
                page.locator(".status-row").evaluate(
                    "element => getComputedStyle(element).display"
                ),
                "none",
            )
            self.assertIn(
                "collapsed",
                page.locator("#feed-panel").get_attribute("class"),
            )
            self.assertTrue(page.get_by_role("button", name="Open threat feed").is_visible())
            self.assertEqual(
                page.locator("#map").evaluate(
                    "element => [element.clientWidth, element.clientHeight]"
                ),
                [390, 844],
            )

            menu_toggle = page.get_by_role(
                "button",
                name="Toggle Sentinel controls",
            )
            self.assertEqual(menu_toggle.get_attribute("aria-expanded"), "false")
            menu_toggle.click()
            self.assertIn(
                "expanded",
                page.locator("#control-panel").get_attribute("class"),
            )
            self.assertEqual(menu_toggle.get_attribute("aria-expanded"), "true")
            self.assertNotEqual(
                page.locator(".status-row").evaluate(
                    "element => getComputedStyle(element).display"
                ),
                "none",
            )
            menu_toggle.click()
            self.assertNotIn(
                "expanded",
                page.locator("#control-panel").get_attribute("class"),
            )
            self.assertEqual(menu_toggle.get_attribute("aria-expanded"), "false")

            page.get_by_role("button", name="Open threat feed").click()
            self.assertNotIn(
                "collapsed",
                page.locator("#feed-panel").get_attribute("class"),
            )
        finally:
            page.close()


if __name__ == "__main__":
    unittest.main()
