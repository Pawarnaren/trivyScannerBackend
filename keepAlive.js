const DEFAULT_INTERVAL_MS = 1000;

function resolvePingUrl(port) {
  const configured =
    process.env.KEEP_ALIVE_URL?.trim() ||
    process.env.RENDER_EXTERNAL_URL?.trim() ||
    process.env.PUBLIC_URL?.trim();

  if (configured) {
    return `${configured.replace(/\/$/, "")}/api/health`;
  }

  return `http://127.0.0.1:${port}/api/health`;
}

function startKeepAlive({ port, log = console }) {
  if (process.env.KEEP_ALIVE_ENABLED === "false") {
    return null;
  }

  const intervalMs = Number(process.env.KEEP_ALIVE_INTERVAL_MS) || DEFAULT_INTERVAL_MS;
  const pingUrl = resolvePingUrl(port);

  log.info?.("Keep-alive ping started", { pingUrl, intervalMs });

  const timer = setInterval(async () => {
    try {
      const response = await fetch(pingUrl);
      if (!response.ok) {
        log.warn?.("Keep-alive ping failed", {
          pingUrl,
          status: response.status,
        });
      }
    } catch (error) {
      log.warn?.("Keep-alive ping error", {
        pingUrl,
        message: error.message,
      });
    }
  }, intervalMs);

  timer.unref?.();

  return timer;
}

module.exports = { startKeepAlive };
