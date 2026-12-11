"use strict";

const DATA_URL = "./data/threats.json";
const HISTORY_DATA_URL = "./data/threat-history.json";
const REFRESH_INTERVAL_MS = 5 * 60 * 1000;
const FRESHNESS_UPDATE_INTERVAL_MS = 60 * 1000;
const STALE_AFTER_MS = 30 * 60 * 1000;
const HISTORY_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
const ALERT_RULE_STORAGE_KEY = "sentinel-monitored-area";
const THREAT_SOURCE_ID = "threats";
const MOBILE_LAYOUT = window.matchMedia("(max-width: 760px)");
const SEVERITY_COLORS = {
  red: "#ff3b30",
  amber: "#ff9500",
};
const NUCLEAR_COLOR = "#39ff14";
const DATA_PROVIDERS = [
  ["USGS", "USGS"],
  ["GDELT", "GDELT"],
  ["NRC", "NRC"],
];
const REGION_BOUNDS = {
  "north-america": [[-170, 5, -50, 85]],
  "south-america": [[-82, -58, -34, 14]],
  europe: [[-25, 34, 60, 72]],
  africa: [[-20, -35, 55, 38]],
  "middle-east": [[25, 12, 65, 43]],
  asia: [[60, -10, 180, 82]],
  oceania: [
    [110, -50, 180, 10],
    [-180, -50, -130, 10],
  ],
};

const map = new maplibregl.Map({
  container: "map",
  style: "https://tiles.openfreemap.org/styles/dark",
  center: [0, 20],
  zoom: 2,
  attributionControl: false,
});

map.addControl(new maplibregl.NavigationControl({ visualizePitch: true }), "bottom-right");
map.addControl(
  new maplibregl.AttributionControl({ compact: true }),
  "bottom-left",
);

const feedPanel = document.querySelector("#feed-panel");
const feedList = document.querySelector("#feed-list");
const feedReopen = document.querySelector("#feed-reopen");
const feedClose = document.querySelector("#feed-close");
const controlPanel = document.querySelector("#control-panel");
const controlToggle = document.querySelector("#control-toggle");
const dataError = document.querySelector("#data-error");
const feedStatus = document.querySelector("#feed-status");
const feedStatusText = document.querySelector("#feed-status-text");
const feedFreshness = document.querySelector("#feed-freshness");
const sourceHealthElement = document.querySelector("#source-health");
const historyStatusElement = document.querySelector("#history-status");
const filterButtons = [...document.querySelectorAll("[data-filter]")];
const threatSearch = document.querySelector("#threat-search");
const regionFilter = document.querySelector("#region-filter");
const watchToggle = document.querySelector("#watch-toggle");
const watchStatus = document.querySelector("#watch-status");
const timeWindowButtons = [...document.querySelectorAll("[data-time-window]")];
const timelineSlider = document.querySelector("#timeline-slider");
const timelinePlay = document.querySelector("#timeline-play");
const timelineCurrent = document.querySelector("#timeline-current");
const timelineStart = document.querySelector("#timeline-start");
const timelineEnd = document.querySelector("#timeline-end");
const timelineSummary = document.querySelector("#timeline-summary");
const exportGeoJsonButton = document.querySelector("#export-geojson");
const exportCsvButton = document.querySelector("#export-csv");
const shareViewButton = document.querySelector("#share-view");
const shareUrlInput = document.querySelector("#share-url");
const actionStatus = document.querySelector("#action-status");

function readSharedView() {
  const parameters = new URLSearchParams(window.location.search);
  const requestedFilter = parameters.get("filter") || "all";
  const requestedRegion = parameters.get("region") || "global";
  const requestedWindow = parameters.get("window") || "all";
  const requestedCursor = Number(parameters.get("at"));
  const requestedMapValues = ["lng", "lat", "zoom", "bearing", "pitch"].map(
    (key) => parameters.get(key),
  );
  const requestedMapNumbers = requestedMapValues.map(Number);
  const validFilter = filterButtons.some(
    (button) => button.dataset.filter === requestedFilter,
  );
  const validRegion = [...regionFilter.options].some(
    (option) => option.value === requestedRegion,
  );
  const validWindow = timeWindowButtons.some(
    (button) => button.dataset.timeWindow === requestedWindow,
  );
  const hasMapView = requestedMapValues.every((value) => value !== null);
  const validMapView =
    hasMapView &&
    requestedMapNumbers.every(Number.isFinite) &&
    requestedMapNumbers[0] >= -180 &&
    requestedMapNumbers[0] <= 180 &&
    requestedMapNumbers[1] >= -85 &&
    requestedMapNumbers[1] <= 85 &&
    requestedMapNumbers[2] >= 0 &&
    requestedMapNumbers[2] <= 20 &&
    Math.abs(requestedMapNumbers[3]) <= 360 &&
    requestedMapNumbers[4] >= 0 &&
    requestedMapNumbers[4] <= 85;

  return {
    filter: validFilter ? requestedFilter : "all",
    search: (parameters.get("q") || "").trim().toLowerCase(),
    region: validRegion ? requestedRegion : "global",
    timeWindow: validWindow
      ? requestedWindow === "all"
        ? "all"
        : Number(requestedWindow)
      : "all",
    cursor:
      Number.isFinite(requestedCursor) && requestedCursor > 0
        ? requestedCursor
        : null,
    mapView: validMapView
      ? {
          center: [requestedMapNumbers[0], requestedMapNumbers[1]],
          zoom: requestedMapNumbers[2],
          bearing: requestedMapNumbers[3],
          pitch: requestedMapNumbers[4],
        }
      : null,
  };
}

const initialSharedView = readSharedView();
let features = [];
let generatedAt = null;
let sourceHealth = null;
let activeFilter = initialSharedView.filter;
let activeSearch = initialSharedView.search;
let activeRegion = initialSharedView.region;
let activeTimeWindow = initialSharedView.timeWindow;
let watchRule = null;
let watchPersistenceError = "";
let hasLoadedThreatData = false;
const knownFeatureIds = new Set();
let timelineMin = 0;
let timelineMax = Date.now();
let timelineCursor = initialSharedView.cursor ?? timelineMax;
let timelinePlayback = null;
let activePopup = null;
let pulseAnimationStarted = false;

threatSearch.value = activeSearch;
regionFilter.value = activeRegion;
for (const button of filterButtons) {
  const active = button.dataset.filter === activeFilter;
  button.classList.toggle("active", active);
  button.setAttribute("aria-pressed", String(active));
}
if (initialSharedView.mapView) {
  map.jumpTo(initialSharedView.mapView);
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function safeUrl(value) {
  try {
    const url = new URL(value);
    return ["http:", "https:"].includes(url.protocol) ? url.href : "https://www.gdeltproject.org/";
  } catch {
    return "#";
  }
}

function timestampValue(value) {
  const timestamp = Date.parse(value);
  return Number.isFinite(timestamp) ? timestamp : 0;
}

function formatTimelineTime(value) {
  return new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  }).format(new Date(value));
}

function configureTimeline({ resetCursor = false } = {}) {
  const previousMax = timelineMax;
  const wasAtEnd = timelineCursor >= previousMax - 1000;
  const timestamps = features
    .map((feature) => Date.parse(feature.properties?.timestamp || ""))
    .filter(Number.isFinite);
  const oldest = timestamps.length ? Math.min(...timestamps) : Date.now();
  timelineMax = Math.max(Date.now(), ...(timestamps.length ? timestamps : [Date.now()]));
  timelineMin =
    activeTimeWindow === "all"
      ? oldest
      : timelineMax - activeTimeWindow;
  timelineMin = Math.floor(timelineMin);
  timelineMax = Math.max(timelineMax, timelineMin + 1);

  if (resetCursor || wasAtEnd) {
    timelineCursor = timelineMax;
  } else {
    timelineCursor = Math.min(timelineMax, Math.max(timelineMin, timelineCursor));
  }

  timelineSlider.min = String(Math.floor(timelineMin));
  timelineSlider.max = String(Math.ceil(timelineMax));
  timelineSlider.value = String(Math.floor(timelineCursor));

  for (const button of timeWindowButtons) {
    const isActive = button.dataset.timeWindow === String(activeTimeWindow);
    button.classList.toggle("active", isActive);
    button.setAttribute("aria-pressed", String(isActive));
  }

  updateTimelineLabels();
}

function updateTimelineLabels() {
  timelineCurrent.textContent = `Showing through ${formatTimelineTime(timelineCursor)}`;
  timelineStart.textContent = formatTimelineTime(timelineMin);
  timelineEnd.textContent =
    timelineCursor >= timelineMax - 1000
      ? "Now"
      : formatTimelineTime(timelineCursor);
  timelineSlider.setAttribute("aria-valuetext", timelineCurrent.textContent);
}

function updateTimelineSummary(count) {
  timelineSummary.textContent = `Showing ${count} of ${features.length} reports`;
}

function formatTimestamp(value) {
  const timestamp = new Date(value);
  if (!Number.isFinite(timestamp.getTime())) {
    return "Time unavailable";
  }

  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(timestamp);
}

function evidenceSummary(properties) {
  const source = properties.source || "Unknown source";
  const isOfficial = properties.evidence_type === "official_feed";
  const details = [`${source} · ${isOfficial ? "Official feed" : "Media report"}`];
  if (Number.isFinite(Number(properties.source_count)) && Number(properties.source_count) > 0) {
    const count = Number(properties.source_count);
    details.push(`${count} reported source${count === 1 ? "" : "s"}`);
  }
  if (Number.isFinite(Number(properties.mention_count)) && Number(properties.mention_count) > 0) {
    details.push(`${Number(properties.mention_count)} mentions`);
  }
  if (properties.classification_method) {
    details.push(`Classification: ${properties.classification_method}`);
  }
  if (properties.location_precision === "census_place_centroid") {
    details.push("Approximate city centroid");
  }
  return details.join(" · ");
}

function elapsedLabel(milliseconds) {
  if (milliseconds < 60_000) return "just now";
  const minutes = Math.floor(milliseconds / 60_000);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

function updateFreshness(timestamp, health = sourceHealth) {
  const updatedAt = Date.parse(timestamp || "");
  const classes = ["stale", "unknown", "partial"];
  feedStatus.classList.remove(...classes);
  feedFreshness.classList.remove(...classes);

  if (!Number.isFinite(updatedAt)) {
    feedStatus.classList.add("unknown");
    feedFreshness.classList.add("unknown");
    feedStatusText.textContent = "Unknown";
    feedFreshness.textContent = "Update time unavailable";
    return;
  }

  const age = Date.now() - updatedAt;
  if (age < -60_000) {
    feedStatus.classList.add("unknown");
    feedFreshness.classList.add("unknown");
    feedStatusText.textContent = "Clock check";
    feedFreshness.textContent = "Feed timestamp is in the future";
    return;
  }

  const elapsed = Math.max(0, age);
  const isStale = elapsed > STALE_AFTER_MS;
  const statuses = DATA_PROVIDERS.map(
    ([provider]) => health?.[provider]?.status,
  );
  const isPartial = statuses.includes("unavailable");
  const healthUnknown = statuses.some(
    (status) => status !== "available" && status !== "unavailable",
  );
  const statusClass = isStale
    ? "stale"
    : isPartial
      ? "partial"
      : healthUnknown
        ? "unknown"
        : "";
  if (statusClass) {
    feedStatus.classList.add(statusClass);
    feedFreshness.classList.add(statusClass);
  }
  feedStatusText.textContent = isStale
    ? "Stale"
    : isPartial
      ? "Partial"
      : healthUnknown
        ? "Unverified"
        : "Current";
  const freshnessNote = isStale
    ? " · may be out of date"
    : isPartial
      ? " · a source is unavailable"
      : healthUnknown
        ? " · source status unknown"
        : "";
  feedFreshness.textContent = `Updated ${elapsedLabel(elapsed)}${freshnessNote}`;
}

function updateSourceHealth(health) {
  sourceHealthElement.replaceChildren();

  for (const [provider, label] of DATA_PROVIDERS) {
    const record = health?.[provider];
    const status =
      record?.status === "available" || record?.status === "unavailable"
        ? record.status
        : "unknown";
    const item = document.createElement("span");
    item.className = `source-health-item ${status}`;
    const statusLabel =
      status === "available"
        ? "Available"
        : status === "unavailable"
          ? "Unavailable"
          : "Status unknown";
    const lastSuccess = Date.parse(record?.last_success_at || "");
    const lastSuccessLabel = Number.isFinite(lastSuccess)
      ? ` · last success ${elapsedLabel(Math.max(0, Date.now() - lastSuccess))}`
      : status === "unavailable"
        ? " · last success unknown"
        : "";
    item.textContent = `${label}: ${statusLabel}${lastSuccessLabel}`;
    sourceHealthElement.append(item);
  }
}

function popupHtml(properties) {
  const severity = properties.severity === "red" ? "red" : "amber";
  const url = safeUrl(properties.url);

  return `
    <div class="threat-popup">
      <h3>${escapeHtml(properties.title)}</h3>
      <div class="popup-meta">
        <span class="popup-badge ${severity}">${escapeHtml(severity)}</span>
        <span class="popup-category">${escapeHtml(properties.category)}</span>
      </div>
      <p class="popup-time">${escapeHtml(formatTimestamp(properties.timestamp))}</p>
      <p class="popup-evidence">${escapeHtml(evidenceSummary(properties))}</p>
      ${url !== "#" ? `<a class="popup-link" href="${escapeHtml(url)}" target="_blank" rel="noopener noreferrer">View source report <span aria-hidden="true">&rarr;</span></a>` : ""}
    </div>
  `;
}

function openPopup(feature, coordinates) {
  if (activePopup) {
    activePopup.remove();
  }

  activePopup = new maplibregl.Popup({
    closeButton: true,
    closeOnClick: true,
    maxWidth: "320px",
    offset: 14,
  })
    .setLngLat(coordinates)
    .setHTML(popupHtml(feature.properties))
    .addTo(map);
}

function featureMatchesTypeFilter(feature, filter) {
  const properties = feature.properties || {};
  if (filter === "red") return properties.severity === "red";
  if (filter === "all") return true;
  return properties.category === filter;
}

function featureMatchesRegion(feature, region) {
  const bounds = REGION_BOUNDS[region];
  if (!bounds) return true;

  const coordinates = feature.geometry?.coordinates;
  if (
    !Array.isArray(coordinates) ||
    !Number.isFinite(Number(coordinates[0])) ||
    !Number.isFinite(Number(coordinates[1]))
  ) {
    return false;
  }

  const longitude = Number(coordinates[0]);
  const latitude = Number(coordinates[1]);
  return bounds.some(
    ([west, south, east, north]) =>
      longitude >= west &&
      longitude <= east &&
      latitude >= south &&
      latitude <= north,
  );
}

function featureMatchesFilter(feature) {
  const properties = feature.properties || {};
  if (!featureMatchesTypeFilter(feature, activeFilter)) return false;

  const timestamp = Date.parse(properties.timestamp || "");
  if (
    !Number.isFinite(timestamp) ||
    timestamp < timelineMin ||
    timestamp > timelineCursor
  ) {
    return false;
  }

  if (activeSearch) {
    const searchableText = [
      properties.title,
      properties.category,
      properties.severity,
      properties.source,
      properties.id,
      properties.url,
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
    if (!searchableText.includes(activeSearch)) return false;
  }

  return featureMatchesRegion(feature, activeRegion);
}

function filteredFeatures() {
  return features.filter(featureMatchesFilter);
}

function filterGeoJson() {
  return {
    type: "FeatureCollection",
    features: filteredFeatures(),
  };
}

function updateMapFilter() {
  clearActionStatus();
  if (!map.getSource(THREAT_SOURCE_ID)) return;

  map.getSource(THREAT_SOURCE_ID).setData(filterGeoJson());

  if (activePopup) {
    activePopup.remove();
    activePopup = null;
  }
}

function updateCounts() {
  const redCount = features.filter(
    (feature) => feature.properties?.severity === "red",
  ).length;
  const amberCount = features.filter(
    (feature) => feature.properties?.severity === "amber",
  ).length;

  document.querySelector("#threat-count span").textContent =
    `${features.length} Reports`;
  document.querySelector("#red-count").textContent = String(redCount);
  document.querySelector("#amber-count").textContent = String(amberCount);
}

function flyToFeature(feature) {
  const coordinates = feature.geometry?.coordinates;
  if (!Array.isArray(coordinates) || coordinates.length < 2) return;

  map.flyTo({
    center: [Number(coordinates[0]), Number(coordinates[1])],
    zoom: Math.max(map.getZoom(), 6),
    essential: true,
  });
  openPopup(feature, [Number(coordinates[0]), Number(coordinates[1])]);

  if (window.matchMedia("(max-width: 760px)").matches) {
    collapseFeed();
  }
}

function renderFeed() {
  const visibleFeatures = filteredFeatures().sort(
    (first, second) =>
      timestampValue(second.properties?.timestamp) -
      timestampValue(first.properties?.timestamp),
  );
  updateTimelineSummary(visibleFeatures.length);

  if (visibleFeatures.length === 0) {
    feedList.innerHTML =
      '<div class="feed-empty">No reports match this filter</div>';
    return;
  }

  feedList.innerHTML = visibleFeatures
    .map((feature, index) => {
      const properties = feature.properties || {};
      const severity =
        properties.severity === "red" ? "red" : "amber";
      const title = properties.title || "Untitled threat";
      const category = properties.category || "Unknown";
      const timestamp = formatTimestamp(properties.timestamp);

      return `
        <button
          class="feed-item"
          type="button"
          role="listitem"
          data-feature-index="${index}"
          aria-label="Locate ${escapeHtml(title)} on the map"
        >
          <span class="feed-severity ${severity}" aria-hidden="true"></span>
          <span class="feed-copy">
            <h3>${escapeHtml(title)}</h3>
            <span class="feed-meta">
              <span class="feed-category">${escapeHtml(category)}</span>
              <span>${escapeHtml(severity)} severity</span>
            </span>
            <span class="feed-meta">${escapeHtml(evidenceSummary(properties))}</span>
            <span class="feed-time">${escapeHtml(timestamp)}</span>
          </span>
          <span class="feed-arrow" aria-hidden="true">&rarr;</span>
        </button>
      `;
    })
    .join("");

  feedList.querySelectorAll(".feed-item").forEach((card) => {
    card.addEventListener("click", () => {
      const featureIndex = Number(card.dataset.featureIndex);
      const feature = visibleFeatures[featureIndex];
      if (feature) flyToFeature(feature);
    });
  });
}

function applyFilter(filter) {
  activeFilter = filter;
  for (const button of filterButtons) {
    const isActive = button.dataset.filter === filter;
    button.classList.toggle("active", isActive);
    button.setAttribute("aria-pressed", String(isActive));
  }

  updateMapFilter();
  renderFeed();
}

function stopTimelinePlayback() {
  if (timelinePlayback !== null) {
    clearInterval(timelinePlayback);
    timelinePlayback = null;
  }
  timelinePlay.textContent = "Play";
  timelinePlay.setAttribute("aria-pressed", "false");
}

function updateTimelineView() {
  timelineSlider.value = String(Math.floor(timelineCursor));
  updateTimelineLabels();
  updateMapFilter();
  renderFeed();
}

function toggleTimelinePlayback() {
  if (timelinePlayback !== null) {
    stopTimelinePlayback();
    return;
  }

  if (timelineCursor >= timelineMax - 1000) {
    timelineCursor = timelineMin;
    updateTimelineView();
  }

  timelinePlay.textContent = "Pause";
  timelinePlay.setAttribute("aria-pressed", "true");
  const increment = Math.max(1, (timelineMax - timelineMin) / 120);
  timelinePlayback = setInterval(() => {
    timelineCursor = Math.min(timelineMax, timelineCursor + increment);
    updateTimelineView();
    if (timelineCursor >= timelineMax) stopTimelinePlayback();
  }, 250);
}

function setupCircleLayers() {
  if (!map.getSource(THREAT_SOURCE_ID)) {
    map.addSource(THREAT_SOURCE_ID, {
      type: "geojson",
      data: filterGeoJson(),
      cluster: true,
      clusterRadius: 48,
      clusterMaxZoom: 8,
    });
  }

  const sharedFilter = [
    "all",
    ["!", ["has", "point_count"]],
    ["in", ["get", "severity"], ["literal", ["red", "amber"]]],
  ];

  if (!map.getLayer("threat-clusters")) {
    map.addLayer({
      id: "threat-clusters",
      type: "circle",
      source: THREAT_SOURCE_ID,
      filter: ["has", "point_count"],
      paint: {
        "circle-color": "#55d6c2",
        "circle-radius": [
          "step",
          ["get", "point_count"],
          17,
          10,
          22,
          50,
          28,
        ],
        "circle-stroke-color": "#edf3f8",
        "circle-stroke-width": 1.5,
        "circle-stroke-opacity": 0.75,
        "circle-opacity": 0.9,
      },
    });
  }

  if (!map.getLayer("threat-cluster-count")) {
    map.addLayer({
      id: "threat-cluster-count",
      type: "symbol",
      source: THREAT_SOURCE_ID,
      filter: ["has", "point_count"],
      layout: {
        "text-field": ["get", "point_count_abbreviated"],
        "text-font": ["Noto Sans Regular"],
        "text-size": 12,
        "text-allow-overlap": true,
        "text-ignore-placement": true,
      },
      paint: {
        "text-color": "#080b10",
        "text-halo-color": "#edf3f8",
        "text-halo-width": 0.5,
      },
    });
  }

  if (!map.getLayer("threat-pulse-red")) {
    map.addLayer({
      id: "threat-pulse-red",
      type: "circle",
      source: THREAT_SOURCE_ID,
      filter: [
        "all",
        ["!", ["has", "point_count"]],
        ["==", ["get", "severity"], "red"],
        ["!=", ["get", "category"], "Nuclear Hazard"],
      ],
      paint: {
        "circle-radius": 10,
        "circle-color": "#ff3b30",
        "circle-opacity": 0,
        "circle-stroke-color": "#ff3b30",
        "circle-stroke-width": 2,
        "circle-stroke-opacity": 0.48,
      },
    });
  }

  if (!map.getLayer("threat-pulse-amber")) {
    map.addLayer({
      id: "threat-pulse-amber",
      type: "circle",
      source: THREAT_SOURCE_ID,
      filter: [
        "all",
        ["!", ["has", "point_count"]],
        ["==", ["get", "severity"], "amber"],
        ["!=", ["get", "category"], "Nuclear Hazard"],
      ],
      paint: {
        "circle-radius": 10,
        "circle-color": "#ff9500",
        "circle-opacity": 0,
        "circle-stroke-color": "#ff9500",
        "circle-stroke-width": 2,
        "circle-stroke-opacity": 0.42,
      },
    });
  }

  if (!map.getLayer("threat-pulse-nuclear")) {
    map.addLayer({
      id: "threat-pulse-nuclear",
      type: "circle",
      source: THREAT_SOURCE_ID,
      filter: [
        "all",
        ["!", ["has", "point_count"]],
        ["==", ["get", "category"], "Nuclear Hazard"],
      ],
      paint: {
        "circle-radius": 10,
        "circle-color": NUCLEAR_COLOR,
        "circle-opacity": 0,
        "circle-stroke-color": NUCLEAR_COLOR,
        "circle-stroke-width": 2.5,
        "circle-stroke-opacity": 0.62,
      },
    });
  }

  if (!map.getLayer("threat-core")) {
    map.addLayer({
      id: "threat-core",
      type: "circle",
      source: THREAT_SOURCE_ID,
      filter: sharedFilter,
      paint: {
        "circle-radius": [
          "interpolate",
          ["linear"],
          ["zoom"],
          2,
          3.5,
          8,
          7,
        ],
        "circle-color": [
          "match",
          ["get", "category"],
          "Nuclear Hazard",
          NUCLEAR_COLOR,
          [
            "match",
            ["get", "severity"],
            "red",
            SEVERITY_COLORS.red,
            "amber",
            SEVERITY_COLORS.amber,
            "#ff9500",
          ],
        ],
        "circle-stroke-width": 1.5,
        "circle-stroke-color": "#ffffff",
        "circle-stroke-opacity": 0.72,
        "circle-blur": 0.08,
      },
    });
  }
}

function animatePulse() {
  if (pulseAnimationStarted) return;
  pulseAnimationStarted = true;
  let lastUpdate = 0;

  map.on("render", () => {
    const now = performance.now();
    if (now - lastUpdate < 50) return;
    lastUpdate = now;

    const cycle = (now % 1800) / 1800;
    const radius = 9 + cycle * 16;
    const opacity = 0.52 * (1 - cycle);

    if (map.getLayer("threat-pulse-red")) {
      map.setPaintProperty("threat-pulse-red", "circle-radius", radius);
      map.setPaintProperty(
        "threat-pulse-red",
        "circle-stroke-opacity",
        opacity,
      );
    }
    if (map.getLayer("threat-pulse-amber")) {
      map.setPaintProperty("threat-pulse-amber", "circle-radius", radius);
      map.setPaintProperty(
        "threat-pulse-amber",
        "circle-stroke-opacity",
        opacity,
      );
    }
    if (map.getLayer("threat-pulse-nuclear")) {
      map.setPaintProperty("threat-pulse-nuclear", "circle-radius", radius);
      map.setPaintProperty(
        "threat-pulse-nuclear",
        "circle-stroke-opacity",
        Math.min(0.72, opacity + 0.16),
      );
    }
  });
}

function setupMapClicks() {
  for (const layerId of [
    "threat-core",
    "threat-pulse-red",
    "threat-pulse-amber",
    "threat-pulse-nuclear",
  ]) {
    map.on("click", layerId, (event) => {
      const feature = event.features?.[0];
      if (!feature) return;
      openPopup(feature, event.lngLat);
    });
  }

  map.on("click", "threat-clusters", (event) => {
    const cluster = event.features?.[0];
    const clusterId = Number(cluster?.properties?.cluster_id);
    const coordinates = cluster?.geometry?.coordinates;
    const source = map.getSource(THREAT_SOURCE_ID);

    if (
      !source ||
      !Number.isInteger(clusterId) ||
      !Array.isArray(coordinates) ||
      coordinates.length < 2
    ) {
      console.error("Unable to expand threat cluster: invalid cluster data");
      return;
    }

    source
      .getClusterExpansionZoom(clusterId)
      .then((zoom) => {
        map.easeTo({
          center: [Number(coordinates[0]), Number(coordinates[1])],
          zoom,
        });
      })
      .catch((error) => {
        console.error("Unable to expand threat cluster:", error);
      });
  });

  for (const layerId of ["threat-core", "threat-clusters"]) {
    map.on("mouseenter", layerId, () => {
      map.getCanvas().style.cursor = "pointer";
    });
    map.on("mouseleave", layerId, () => {
      map.getCanvas().style.cursor = "";
    });
  }
}

function featureIdentifier(feature) {
  const identifier = feature.properties?.id ?? feature.id;
  return identifier === undefined || identifier === null
    ? ""
    : String(identifier);
}

function featureMatchesWatchRule(feature, rule) {
  return (
    featureMatchesTypeFilter(feature, rule.filter) &&
    featureMatchesRegion(feature, rule.region)
  );
}

function readWatchRule() {
  let storedRule;
  try {
    storedRule = window.localStorage.getItem(ALERT_RULE_STORAGE_KEY);
  } catch (error) {
    console.error("Unable to read monitored-area settings:", error);
    watchPersistenceError = "Could not read saved watch settings.";
    return null;
  }

  if (!storedRule) return null;

  try {
    const rule = JSON.parse(storedRule);
    const validRegion =
      rule?.region === "global" || Object.hasOwn(REGION_BOUNDS, rule?.region);
    const validFilter = filterButtons.some(
      (button) => button.dataset.filter === rule?.filter,
    );
    if (validRegion && validFilter) return rule;

    console.error("Saved monitored-area settings are invalid.");
    watchPersistenceError = "Saved watch settings are invalid.";
  } catch (error) {
    console.error("Unable to parse monitored-area settings:", error);
    watchPersistenceError = "Saved watch settings could not be parsed.";
  }
  return null;
}

function persistWatchRule(rule) {
  try {
    if (rule) {
      window.localStorage.setItem(ALERT_RULE_STORAGE_KEY, JSON.stringify(rule));
    } else {
      window.localStorage.removeItem(ALERT_RULE_STORAGE_KEY);
    }
    watchPersistenceError = "";
  } catch (error) {
    console.error("Unable to save monitored-area settings:", error);
    watchPersistenceError = "Watch settings could not be saved in this browser.";
  }
}

function regionDisplayName(region) {
  const option = [...regionFilter.options].find(
    (candidate) => candidate.value === region,
  );
  return option?.textContent || region;
}

function filterDisplayName(filter) {
  const button = filterButtons.find(
    (candidate) => candidate.dataset.filter === filter,
  );
  return button?.textContent.trim().replace(/\s+/g, " ") || filter;
}

function browserNotificationStatus() {
  if (!("Notification" in window)) return "browser notifications unavailable";
  if (window.Notification.permission === "granted") return "browser alerts on";
  if (window.Notification.permission === "denied") return "browser alerts blocked";
  return "browser permission not granted";
}

function updateWatchControls(message) {
  const isWatching = Boolean(watchRule);
  watchToggle.textContent = isWatching ? "Stop watching" : "Watch this area";
  watchToggle.setAttribute("aria-pressed", String(isWatching));

  if (message) {
    watchStatus.textContent = message;
  } else if (watchPersistenceError) {
    watchStatus.textContent = watchPersistenceError;
  } else if (watchRule) {
    watchStatus.textContent =
      `Watching ${regionDisplayName(watchRule.region)} · ${filterDisplayName(watchRule.filter)} · ${browserNotificationStatus()}. Keep dashboard open.`;
  } else {
    watchStatus.textContent =
      "Watch current region and category/severity for new reports; keep dashboard open.";
  }
}

async function requestBrowserNotificationPermission() {
  if (!("Notification" in window)) return "unavailable";
  if (window.Notification.permission !== "default") {
    return window.Notification.permission;
  }

  try {
    return await window.Notification.requestPermission();
  } catch (error) {
    console.error("Unable to request browser notification permission:", error);
    return "error";
  }
}

async function toggleWatch() {
  if (watchRule) {
    watchRule = null;
    persistWatchRule(null);
    updateWatchControls();
    return;
  }

  const rule = { region: activeRegion, filter: activeFilter };
  watchToggle.disabled = true;
  const permission = await requestBrowserNotificationPermission();
  watchToggle.disabled = false;
  watchRule = rule;
  persistWatchRule(rule);

  if (permission === "denied") {
    updateWatchControls("Watch active; browser notifications are blocked.");
  } else if (permission === "error") {
    updateWatchControls("Watch active; browser permission could not be requested.");
  } else {
    updateWatchControls();
  }
}

function newlyObservedFeatures(nextFeatures) {
  const newlyObserved = [];
  for (const feature of nextFeatures) {
    const identifier = featureIdentifier(feature);
    if (!identifier || knownFeatureIds.has(identifier)) continue;
    knownFeatureIds.add(identifier);
    newlyObserved.push(feature);
  }
  return newlyObserved;
}

function announceWatchMatches(matches) {
  if (matches.length === 0) return;

  const firstProperties = matches[0].properties || {};
  const firstTitle = firstProperties.title || "New report";
  const timestamp = formatTimestamp(firstProperties.timestamp);
  const otherCount = matches.length - 1;
  const countLabel = `${matches.length} newly observed matching report${matches.length === 1 ? "" : "s"}`;
  const body =
    otherCount > 0
      ? `${firstTitle} and ${otherCount} more. Reported ${timestamp}.`
      : `${firstTitle}. Reported ${timestamp}.`;
  watchStatus.textContent = `${countLabel}: ${body}`;

  if (
    !("Notification" in window) ||
    window.Notification.permission !== "granted"
  ) {
    return;
  }

  try {
    const notification = new window.Notification(
      `Sentinel · ${countLabel}`,
      { body },
    );
    notification.onclick = () => window.focus();
  } catch (error) {
    console.error("Unable to display monitored-area notification:", error);
    watchStatus.textContent += " Browser notification could not be displayed.";
  }
}

function validPointFeature(feature) {
  const coordinates = feature?.geometry?.coordinates;
  const identifier = feature?.properties?.id ?? feature?.id;
  return (
    feature?.type === "Feature" &&
    feature.geometry?.type === "Point" &&
    Boolean(identifier) &&
    Array.isArray(coordinates) &&
    coordinates.length >= 2 &&
    Number.isFinite(Number(coordinates[0])) &&
    Number.isFinite(Number(coordinates[1]))
  );
}

function featureWithinHistory(feature) {
  const timestamp = Date.parse(feature.properties?.timestamp || "");
  return (
    Number.isFinite(timestamp) &&
    timestamp >= Date.now() - HISTORY_RETENTION_MS
  );
}

function updateHistoryStatus(loadedCount) {
  historyStatusElement.classList.remove("unavailable");
  historyStatusElement.textContent =
    `30-day archive · ${loadedCount.toLocaleString()} reports`;
}

function mergeFeatureHistory(historicalFeatures, currentFeatures) {
  const featuresById = new Map();
  for (const feature of historicalFeatures) {
    featuresById.set(featureIdentifier(feature), feature);
  }
  for (const feature of currentFeatures) {
    featuresById.set(featureIdentifier(feature), feature);
  }
  return [...featuresById.values()];
}

function clearActionStatus() {
  shareUrlInput.hidden = true;
  shareUrlInput.value = "";
  actionStatus.textContent = "";
}

function buildShareUrl() {
  const url = new URL(window.location.href);
  const parameters = url.searchParams;
  for (const key of ["filter", "q", "region", "window", "at", "lng", "lat", "zoom", "bearing", "pitch"]) {
    parameters.delete(key);
  }

  if (activeFilter !== "all") parameters.set("filter", activeFilter);
  if (activeSearch) parameters.set("q", activeSearch);
  if (activeRegion !== "global") parameters.set("region", activeRegion);
  if (activeTimeWindow !== "all") {
    parameters.set("window", String(activeTimeWindow));
  }
  if (timelineCursor < timelineMax - 1000) {
    parameters.set("at", String(Math.floor(timelineCursor)));
  }

  const center = map.getCenter();
  const longitude = ((center.lng + 180) % 360 + 360) % 360 - 180;
  parameters.set("lng", longitude.toFixed(5));
  parameters.set("lat", center.lat.toFixed(5));
  parameters.set("zoom", map.getZoom().toFixed(2));
  parameters.set("bearing", map.getBearing().toFixed(1));
  parameters.set("pitch", map.getPitch().toFixed(1));
  return url.href;
}

async function copyShareUrl() {
  const shareUrl = buildShareUrl();
  shareUrlInput.value = shareUrl;
  shareUrlInput.hidden = false;

  try {
    if (!navigator.clipboard?.writeText) {
      throw new Error("Clipboard API is unavailable");
    }
    await navigator.clipboard.writeText(shareUrl);
    actionStatus.textContent = "Share link copied to clipboard.";
  } catch (error) {
    console.error("Unable to copy share link:", error);
    shareUrlInput.focus();
    shareUrlInput.select();
    actionStatus.textContent =
      "Copy unavailable; the link is selected for manual copying.";
  }
}

function csvCell(value) {
  let text = String(value ?? "");
  if (
    typeof value === "string" &&
    /^[\s]*[=+\-@]/.test(value)
  ) {
    text = `'${text}`;
  }
  return `"${text.replaceAll('"', '""')}"`;
}

function downloadTextFile(filename, contentType, content) {
  const blobUrl = URL.createObjectURL(
    new Blob([content], { type: contentType }),
  );
  const link = document.createElement("a");
  link.href = blobUrl;
  link.download = filename;
  link.hidden = true;
  document.body.append(link);
  try {
    link.click();
  } finally {
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
  }
}

function exportVisibleFeatures(format) {
  const visibleFeatures = filteredFeatures();
  const date = new Date().toISOString().slice(0, 10);
  try {
    if (format === "geojson") {
      const payload = {
        type: "FeatureCollection",
        generated_at: new Date().toISOString(),
        features: visibleFeatures,
      };
      downloadTextFile(
        `sentinel-reports-${date}.geojson`,
        "application/geo+json;charset=utf-8",
        JSON.stringify(payload, null, 2),
      );
    } else {
      const columns = [
        "id",
        "title",
        "category",
        "severity",
        "source",
        "timestamp",
        "url",
        "longitude",
        "latitude",
        "evidence_type",
        "source_count",
        "mention_count",
        "article_count",
      ];
      const rows = visibleFeatures.map((feature) => {
        const properties = feature.properties || {};
        const coordinates = feature.geometry.coordinates;
        return [
          properties.id,
          properties.title,
          properties.category,
          properties.severity,
          properties.source,
          properties.timestamp,
          properties.url,
          coordinates[0],
          coordinates[1],
          properties.evidence_type,
          properties.source_count,
          properties.mention_count,
          properties.article_count,
        ];
      });
      const csv = [columns, ...rows]
        .map((row) => row.map(csvCell).join(","))
        .join("\r\n");
      downloadTextFile(
        `sentinel-reports-${date}.csv`,
        "text/csv;charset=utf-8",
        csv,
      );
    }
    actionStatus.textContent =
      `Exported ${visibleFeatures.length.toLocaleString()} visible reports as ${format.toUpperCase()}.`;
  } catch (error) {
    console.error(`Unable to export reports as ${format}:`, error);
    actionStatus.textContent = `Export failed: ${error.message}`;
  }
}

async function loadThreatData({ initial = false } = {}) {
  try {
    const response = await fetch(
      `${DATA_URL}?v=${Date.now()}`,
      { cache: "no-store" },
    );
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }

    const payload = await response.json();
    if (payload.type !== "FeatureCollection" || !Array.isArray(payload.features)) {
      throw new Error("Invalid GeoJSON FeatureCollection");
    }
    generatedAt = payload.generated_at || null;
    sourceHealth = payload.source_health || null;
    updateFreshness(generatedAt, sourceHealth);
    updateSourceHealth(sourceHealth);

    const currentFeatures = payload.features.filter(
      (feature) => validPointFeature(feature) && featureWithinHistory(feature),
    );
    let historicalFeatures = [];
    try {
      const historyResponse = await fetch(
        `${HISTORY_DATA_URL}?v=${Date.now()}`,
        { cache: "no-store" },
      );
      if (!historyResponse.ok) {
        throw new Error(`HTTP ${historyResponse.status}`);
      }
      const historyPayload = await historyResponse.json();
      if (
        historyPayload.type !== "FeatureCollection" ||
        !Array.isArray(historyPayload.features)
      ) {
        throw new Error("Invalid threat history FeatureCollection");
      }
      historicalFeatures = historyPayload.features.filter(
        (feature) => validPointFeature(feature) && featureWithinHistory(feature),
      );
      updateHistoryStatus(historicalFeatures.length);
    } catch (error) {
      console.error("Unable to load 30-day threat history:", error);
      historyStatusElement.classList.add("unavailable");
      historyStatusElement.textContent =
        "30-day archive unavailable; showing current feed only";
    }

    const nextFeatures = mergeFeatureHistory(
      historicalFeatures,
      currentFeatures,
    );

    const newlyObserved = newlyObservedFeatures(currentFeatures);
    if (hasLoadedThreatData && watchRule) {
      announceWatchMatches(
        newlyObserved.filter((feature) =>
          featureMatchesWatchRule(feature, watchRule),
        ),
      );
    }
    features = nextFeatures;
    hasLoadedThreatData = true;

    configureTimeline();
    dataError.hidden = true;
    updateCounts();
    renderFeed();

    if (map.isStyleLoaded()) {
      if (map.getSource(THREAT_SOURCE_ID)) {
        map.getSource(THREAT_SOURCE_ID).setData(filterGeoJson());
      } else {
        setupCircleLayers();
        setupMapClicks();
        animatePulse();
      }
    }

  } catch (error) {
    console.error("Unable to load threat data:", error);
    dataError.hidden = false;
    if (initial && !generatedAt) updateFreshness(null);
    if (initial) {
      feedList.innerHTML =
        '<div class="feed-empty">Unable to load live threat data</div>';
    }
  }
}

function expandFeed() {
  feedPanel.classList.remove("collapsed");
  feedReopen.hidden = true;
  feedReopen.setAttribute("aria-expanded", "true");
}

function collapseFeed() {
  feedPanel.classList.add("collapsed");
  feedReopen.hidden = false;
  feedReopen.setAttribute("aria-expanded", "false");
}

function setControlPanelExpanded(expanded) {
  controlPanel.classList.toggle("expanded", expanded);
  controlToggle.setAttribute("aria-expanded", String(expanded));
}

function applyResponsivePanelDefaults(isMobile) {
  setControlPanelExpanded(!isMobile);
  if (isMobile) {
    collapseFeed();
  } else {
    expandFeed();
  }
}

applyResponsivePanelDefaults(MOBILE_LAYOUT.matches);
MOBILE_LAYOUT.addEventListener("change", (event) => {
  applyResponsivePanelDefaults(event.matches);
});

watchRule = readWatchRule();
updateWatchControls();
watchToggle.addEventListener("click", toggleWatch);

feedClose.addEventListener("click", collapseFeed);
feedReopen.addEventListener("click", expandFeed);
controlToggle.addEventListener("click", () => {
  setControlPanelExpanded(!controlPanel.classList.contains("expanded"));
});

for (const button of filterButtons) {
  button.setAttribute("aria-pressed", String(button.classList.contains("active")));
  button.addEventListener("click", () => {
    applyFilter(button.dataset.filter);
  });
}

threatSearch.addEventListener("input", () => {
  activeSearch = threatSearch.value.trim().toLowerCase();
  updateMapFilter();
  renderFeed();
});

regionFilter.addEventListener("change", () => {
  activeRegion = regionFilter.value;
  updateMapFilter();
  renderFeed();
});

for (const button of timeWindowButtons) {
  button.setAttribute(
    "aria-pressed",
    String(button.dataset.timeWindow === String(activeTimeWindow)),
  );
  button.addEventListener("click", () => {
    stopTimelinePlayback();
    activeTimeWindow =
      button.dataset.timeWindow === "all"
        ? "all"
        : Number(button.dataset.timeWindow);
    configureTimeline({ resetCursor: true });
    updateMapFilter();
    renderFeed();
  });
}

timelineSlider.addEventListener("input", () => {
  stopTimelinePlayback();
  timelineCursor = Number(timelineSlider.value);
  updateTimelineLabels();
  updateMapFilter();
  renderFeed();
});

timelinePlay.addEventListener("click", toggleTimelinePlayback);
exportGeoJsonButton.addEventListener("click", () =>
  exportVisibleFeatures("geojson"),
);
exportCsvButton.addEventListener("click", () => exportVisibleFeatures("csv"));
shareViewButton.addEventListener("click", copyShareUrl);
map.on("moveend", clearActionStatus);

map.on("load", () => {
  loadThreatData({ initial: true });
});

setInterval(() => {
  loadThreatData();
}, REFRESH_INTERVAL_MS);

setInterval(() => {
  updateFreshness(generatedAt);
}, FRESHNESS_UPDATE_INTERVAL_MS);
