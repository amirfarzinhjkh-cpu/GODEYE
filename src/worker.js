const SITE_IDS = new Set(["godhand", "missangel"]);
const EVENT_TYPES = new Set(["page_view", "scroll_depth"]);
const MAX_BODY_BYTES = 4096;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers },
  });
}

function allowedOrigins(env) {
  return (env.ALLOWED_ORIGINS || "").split(",").map((v) => v.trim()).filter(Boolean);
}

function corsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  if (!origin || !allowedOrigins(env).includes(origin)) return {};
  return {
    "access-control-allow-origin": origin,
    "access-control-allow-methods": "POST, OPTIONS, GET",
    "access-control-allow-headers": "content-type, authorization",
    "vary": "Origin",
  };
}

function validText(value, max = 300) {
  return typeof value === "string" && value.length > 0 && value.length <= max;
}

function authorized(request, env) {
  const expected = env.DASHBOARD_KEY;
  const supplied = request.headers.get("Authorization") || "";
  return typeof expected === "string" && expected.length >= 32 &&
    supplied === `Bearer ${expected}`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const cors = corsHeaders(request, env);

    if (request.method === "OPTIONS") {
      if (!cors["access-control-allow-origin"]) return new Response(null, { status: 403 });
      return new Response(null, { headers: cors });
    }

    if (url.pathname === "/tracker.js" && request.method === "GET") {
      return env.ASSETS.fetch(request);
    }

    if (url.pathname === "/health" && request.method === "GET") {
      return json({ ok: true, service: "GODEYE" });
    }

    if (url.pathname === "/api/summary" && request.method === "GET") {
      if (!authorized(request, env)) return json({ error: "Unauthorized" }, 401, cors);
      if (!env.DB) return json({ error: "Database not configured" }, 503, cors);
      const site = url.searchParams.get("site") || "all";
      if (site !== "all" && !SITE_IDS.has(site)) return json({ error: "Invalid site" }, 400, cors);
      try {
        const filter = site === "all" ? "" : " AND site_id = ?";
        const bind = (sql) => site === "all" ? env.DB.prepare(sql) : env.DB.prepare(sql).bind(site);
        const totals = await bind(
          `SELECT COUNT(*) AS page_views,
             COUNT(DISTINCT session_id) AS sessions,
             SUM(CASE WHEN event_type = 'scroll_depth' THEN 1 ELSE 0 END) AS scroll_events
           FROM analytics_events
           WHERE created_at >= datetime('now', '-24 hours')${filter}`
        ).first();
        const pages = await bind(
          `SELECT page_path, COUNT(*) AS views
           FROM analytics_events
           WHERE event_type = 'page_view' AND created_at >= datetime('now', '-24 hours')${filter}
           GROUP BY page_path ORDER BY views DESC LIMIT 10`
        ).all();
        const recent = await bind(
          `SELECT site_id, event_type, page_path, device_type, browser_family, os_family, created_at
           FROM analytics_events
           WHERE created_at >= datetime('now', '-30 minutes')${filter}
           ORDER BY id DESC LIMIT 30`
        ).all();
        return json({ ok: true, site, period: "24h", totals, pages: pages.results || [], recent: recent.results || [] }, 200, cors);
      } catch {
        return json({ error: "Database query failed" }, 503, cors);
      }
    }

    if (url.pathname !== "/collect" || request.method !== "POST") {
      return json({ error: "Not found" }, 404, cors);
    }

    if (!cors["access-control-allow-origin"]) return json({ error: "Origin not allowed" }, 403);
    const contentLength = Number(request.headers.get("content-length") || 0);
    if (contentLength > MAX_BODY_BYTES) return json({ error: "Payload too large" }, 413, cors);

    let event;
    try {
      const raw = await request.text();
      if (raw.length > MAX_BODY_BYTES) return json({ error: "Payload too large" }, 413, cors);
      event = JSON.parse(raw);
    } catch {
      return json({ error: "Invalid JSON" }, 400, cors);
    }

    if (!event || !SITE_IDS.has(event.site_id) || !EVENT_TYPES.has(event.event_type)) {
      return json({ error: "Invalid event" }, 400, cors);
    }
    if (!validText(event.session_id, 80) || !validText(event.page_path, 500) ||
        !event.page_path.startsWith("/") || event.page_path.startsWith("//")) {
      return json({ error: "Invalid event fields" }, 400, cors);
    }

    const scroll = event.event_type === "scroll_depth" ? Number(event.scroll_percent) : null;
    if (scroll !== null && ![25, 50, 75, 100].includes(scroll)) {
      return json({ error: "Invalid scroll depth" }, 400, cors);
    }

    const stmt = env.DB.prepare(
      `INSERT INTO analytics_events
       (site_id, event_type, session_id, page_path, referrer_host,
        device_type, browser_family, os_family, scroll_percent)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
      event.site_id, event.event_type, event.session_id, event.page_path,
      validText(event.referrer_host, 200) ? event.referrer_host : null,
      validText(event.device_type, 20) ? event.device_type : null,
      validText(event.browser_family, 40) ? event.browser_family : null,
      validText(event.os_family, 40) ? event.os_family : null,
      scroll
    );

    try {
      await stmt.run();
      return json({ ok: true }, 202, cors);
    } catch {
      return json({ error: "Storage unavailable" }, 503, cors);
    }
  },
};
