/*
 * GODEYE browser tracker
 * Usage:
 * <script defer src="https://YOUR-WORKER.workers.dev/tracker.js"
 *   data-site="godhand"></script>
 *
 * Set data-site="missangel" on the other site.
 * This tracker never reads form fields, keystrokes, passwords, or page text.
 */
(() => {
  const script = document.currentScript;
  if (!script) return;

  const endpoint = new URL(script.src);
  endpoint.pathname = "/collect";
  endpoint.search = "";
  const siteId = script.dataset.site;
  if (!["godhand", "missangel"].includes(siteId)) return;

  const today = new Date().toISOString().slice(0, 10);
  const storageKey = "godeye_session_" + siteId + "_" + today;
  let sessionId;
  try {
    sessionId = sessionStorage.getItem(storageKey);
    if (!sessionId) {
      sessionId = crypto.randomUUID();
      sessionStorage.setItem(storageKey, sessionId);
    }
  } catch {
    return;
  }

  const ua = navigator.userAgent;
  const deviceType = /Mobi|Android/i.test(ua) ? "mobile" : "desktop";
  const browser = /Edg\//.test(ua) ? "Edge" :
    /Firefox\//.test(ua) ? "Firefox" :
    /Chrome\//.test(ua) ? "Chrome" :
    /Safari\//.test(ua) ? "Safari" : "other";
  const os = /Android/i.test(ua) ? "Android" :
    /iPhone|iPad|iPod/i.test(ua) ? "iOS" :
    /Windows/i.test(ua) ? "Windows" :
    /Mac OS/i.test(ua) ? "macOS" :
    /Linux/i.test(ua) ? "Linux" : "other";

  function send(eventType, extra = {}) {
    const payload = {
      site_id: siteId,
      event_type: eventType,
      session_id: sessionId,
      page_path: location.pathname.slice(0, 500),
      referrer_host: document.referrer ? new URL(document.referrer).hostname : "",
      device_type: deviceType,
      browser_family: browser,
      os_family: os,
      ...extra,
    };
    fetch(endpoint, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
      keepalive: true,
    }).catch(() => {});
  }

  send("page_view");

  const sent = new Set();
  function reportScroll() {
    const max = document.documentElement.scrollHeight - innerHeight;
    if (max <= 0) return;
    const percent = Math.min(100, Math.round((scrollY / max) * 100));
    for (const mark of [25, 50, 75, 100]) {
      if (percent >= mark && !sent.has(mark)) {
        sent.add(mark);
        send("scroll_depth", { scroll_percent: mark });
      }
    }
  }
  addEventListener("scroll", reportScroll, { passive: true });
})();
