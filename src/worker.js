const SITE_IDS = new Set(["godhand", "missangel"]);
const EVENT_TYPES = new Set(["page_view", "scroll_depth"]);
const MAX_BODY_BYTES = 4096;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...headers },
  });
}

function allowedOrigins(env) {
  return (env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean);
}

function corsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const allowed = allowedOrigins(env);
  if (!origin || !allowed.includes(origin)) return {};
  return {
    "access-control-allow-origin": origin,
    "access-control-allow-methods": "POST, OPTIONS, GET",
    "access-control-allow-headers": "content-type",
    "vary": "Origin",
  };
}

function validText(value, max = 300) {
  return typeof value === "string" && value.length > 0 && value.length <= max;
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

    if (url.pathname !== "/collect" || request.method !== "POST") {
      return json({ error: "Not found" }, 404, cors);
    }

    if (!cors["access-control-allow-origin"]) {
      return json({ error: "Origin not allowed" }, 403);
    }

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
    if (!validText(event.session_id, 80) || !validText(event.page_path, 500)) {
      return json({ error: "Invalid event fields" }, 400, cors);
    }

    const scroll = event.event_type === "scroll_depth" ? Number(event.scroll_percent) : null;
    if (scroll !== null && (![25, 50, 75, 100].includes(scroll))) {
      return json({ error: "Invalid scroll depth" }, 400, cors);
    }

    const stmt = env.DB.prepare(
      `INSERT INTO analytics_events
       (site_id, event_type, session_id, page_path, referrer_host,
        device_type, browser_family, os_family, scroll_percent)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
      event.site_id,
      event.event_type,
      event.session_id,
      event.page_path,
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
