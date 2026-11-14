CREATE TABLE IF NOT EXISTS analytics_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id TEXT NOT NULL CHECK (site_id IN ('godhand', 'missangel')),
  event_type TEXT NOT NULL CHECK (event_type IN ('page_view', 'scroll_depth')),
  session_id TEXT NOT NULL,
  page_path TEXT NOT NULL,
  referrer_host TEXT,
  device_type TEXT,
  browser_family TEXT,
  os_family TEXT,
  country_code TEXT,
  scroll_percent INTEGER,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_events_site_time
  ON analytics_events(site_id, created_at);

CREATE INDEX IF NOT EXISTS idx_events_session_time
  ON analytics_events(site_id, session_id, created_at);
