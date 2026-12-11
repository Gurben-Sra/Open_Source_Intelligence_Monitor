# Sentinel OSINT Threat Map

Sentinel is a static, dark-mode map for exploring reported crises and threats.
It combines public, keyless data feeds into GeoJSON, then renders those files in
a MapLibre dashboard. There is no application server or database in the
production data path.

The project is designed around free services, but external API availability,
rate limits, terms, and hosting plans can change. Classification is heuristic:
map entries are indicators for situational awareness, not independently
verified incidents.

## Architecture

### Scheduled data pipeline

The updater runs every 15 minutes or on manual dispatch. It tests the fetcher,
collects source data, normalizes and deduplicates reports, updates the current
feed and rolling history, validates both files, and pushes changes to `main`.

```mermaid
flowchart LR
  trigger["GitHub Actions<br/>15-minute schedule or manual"]
  tests["Fetcher unit tests"]
  fetcher["scripts/fetch_threats.py<br/>fetch, classify, normalize, deduplicate"]
  validate["Validate current feed and history"]
  changed{"Files changed?"}
  commit["Commit and push to main"]
  repo["Repository data files"]
  host["Static hosting configured separately<br/>for example, Cloudflare Pages"]

  usgs["USGS Earthquake API"]
  gdelt["GDELT GEO API"]
  events["GDELT Events exports + GKG headlines"]
  nrc["U.S. NRC Event Notification Reports"]
  census["U.S. Census 2025 place Gazetteer"]
  cache["Local / Actions cache<br/>download Gazetteer on cache miss"]
  current["public/data/threats.json"]
  history["public/data/threat-history.json"]

  trigger --> tests --> fetcher
  usgs --> fetcher
  gdelt --> fetcher
  events --> fetcher
  nrc --> fetcher
  census --> cache --> fetcher
  fetcher --> current
  fetcher --> history
  current --> validate
  history --> validate
  validate --> changed
  changed -->|yes| commit --> repo
  changed -->|no| done["No data commit"]
  repo -.-> host
```

The fetcher preserves previously published data when a provider fails and
refuses to publish if every provider is unavailable. A failed provider does not
cause its last-known reports to be replaced by an empty result.

### Dashboard runtime

The website is static: the browser downloads the dashboard and GeoJSON files
from the configured host. MapLibre renders the points and requests basemap
tiles from OpenFreeMap.

```mermaid
flowchart TD
  visitor["Visitor"]
  assets["Static site<br/>public/index.html, app.js, styles.css"]
  feed["threats.json<br/>current reports + source health"]
  archive["threat-history.json<br/>rolling 30-day archive"]
  load["Load, validate basic shape,<br/>merge current and archived reports by ID"]
  controls["Filters, search, region,<br/>timeline, watch"]
  visible["Filtered report collection"]
  map["MapLibre map<br/>clusters, markers, popups"]
  list["Chronological report feed"]
  tiles["OpenFreeMap style and tiles"]
  actions["Export GeoJSON / CSV<br/>Copy shareable URL"]

  visitor --> assets
  assets --> feed
  assets --> archive
  feed --> load
  archive --> load
  load --> controls --> visible
  visible --> map
  visible --> list
  map --> tiles
  controls --> actions
```

The browser refreshes the feeds every five minutes. Watch rules are stored in
the current browser and only detect newly observed feed IDs while the dashboard
is open; they do not run as a background service.

On mobile screens, the Sentinel filter menu and report feed start collapsed so
the map remains visible. Use the menu button beside the title or the feed button
to open either panel.

## Data sources and interpretation

| Source | Data used | Interpretation and limitations |
| --- | --- | --- |
| [USGS Earthquake API](https://earthquake.usgs.gov/fdsnws/event/1/) | Earthquakes with magnitude 4.5 or greater | Magnitude 4.5-5.9 is amber; magnitude 6.0 or greater is red. This is an official feed. |
| GDELT GEO 2.0 | Keyword-aggregated locations and mention counts for the last seven days | Violent or explosion-related queries are red; protests and unrest are amber. It is media-derived reporting. |
| GDELT Events and GKG | Recent event exports matched with article headlines and source URLs | CAMEO event roots 18-20 are red and root 14 is amber, subject to a headline relevance check. Headline wording and available locations can cause misses or false positives. |
| GDELT GKG headlines | Cyberattack, AI incident, and media-derived nuclear indicators | Keyword rules classify reports by headline wording. These rules are not a complete incident taxonomy or independent verification. |
| U.S. NRC Event Notification Reports | Official nuclear and radiological event notices | U.S.-only coverage. The notice location is mapped to a Census city/place centroid, which is approximate rather than the incident's exact coordinates. Notices without a usable city and state match are skipped. |

The categories are `Disaster`, `Conflict`, `Cyberattack`, `AI Incident`, and
`Nuclear Hazard`; severities are `red` and `amber`. Nuclear reports pulse bright
green on the map independently of severity. NRC notice text and media headlines
are classified heuristically.

The fetcher deduplicates identical IDs, matching URLs within the same category
and severity, and nearby reports with the same category and severity within
50 km. This helps reduce duplicates from overlapping sources, but may also
merge separate reports about nearby events.

## Data files and freshness

[`public/data/threats.json`](public/data/threats.json) is the current feed.
[`public/data/threat-history.json`](public/data/threat-history.json) contains a
rolling 30-day archive. Each report is a GeoJSON Point Feature with required
`id`, `title`, `category`, `severity`, `source`, `timestamp` (ISO 8601), and
`url` properties. Optional properties record evidence type, classification
method, source counts, mention counts, and coordinate precision.

The feed includes `generated_at`, `checked_at`, and per-provider availability
and last-success timestamps. `generated_at` advances when at least one provider
succeeds. The dashboard identifies partial or stale data and marks it stale
after 30 minutes. If a provider fails, its prior reports are retained.

The NRC geocoder data is the U.S. Census Bureau's 2025 place Gazetteer. It is
cached at `~/.cache/osint-threat-monitor/`; the scheduled workflow restores the
cache so the Gazetteer is not downloaded on every run.

## Repository layout

| Path | Purpose |
| --- | --- |
| [`.github/workflows/update-threats.yml`](.github/workflows/update-threats.yml) | Scheduled/manual feed refresh, validation, and conditional data commit |
| [`.github/workflows/test-dashboard.yml`](.github/workflows/test-dashboard.yml) | Python unit tests and Chromium dashboard regression test |
| [`scripts/fetch_threats.py`](scripts/fetch_threats.py) | Fetches, classifies, normalizes, deduplicates, validates, and writes feeds |
| [`public/index.html`](public/index.html) | Dashboard structure and MapLibre CDN entry points |
| [`public/app.js`](public/app.js) | Map, filters, timeline, feed, watch, export, and share behavior |
| [`public/styles.css`](public/styles.css) | Dashboard layout and theme |
| [`public/data/`](public/data/) | Published current and historical GeoJSON |
| [`tests/`](tests/) | Fetcher unit tests and browser regression test |
| [`requirements.txt`](requirements.txt) | Runtime dependency (`requests`) |
| [`requirements-test.txt`](requirements-test.txt) | Test dependencies, including Playwright |

## Run locally

To preview the committed data and dashboard without making live API requests:

```sh
python -m http.server 8000 --directory public
```

Open <http://localhost:8000>. The dashboard uses the local static files and
still needs internet access for the MapLibre CDN and OpenFreeMap tiles.

To fetch fresh data locally, install the runtime requirements and run the
fetcher. This writes updated files under `public/data/`:

```sh
python -m pip install -r requirements.txt
python scripts/fetch_threats.py
python scripts/fetch_threats.py --validate
```

`--validate` checks the existing current feed and history without contacting
providers.

## Tests and automation

Run the unit and browser tests with:

```sh
python -m pip install -r requirements-test.txt
python -m playwright install chromium
python -B -m unittest discover -s tests -v
```

The browser test uses fixture data and a stub map renderer, so it checks the
dashboard behavior without relying on live feeds or map tiles. CI installs
Chromium and runs the same test suite.

The data workflow runs at `*/15 * * * *` and supports manual
`workflow_dispatch`. It tests the fetcher, runs collection, validates the
generated files, then commits only changed feed files to `main`. For the push
to work, the repository must use `main` as its default branch and GitHub Actions
must have read/write repository contents permission enabled.

## Static deployment

The site has no frontend build step. Configure a static host to serve the
`public/` directory. For Cloudflare Pages, use `public` as the build output
directory and leave the build command empty. The scheduled data workflow only
commits GeoJSON; static hosting and deployment are configured separately.
