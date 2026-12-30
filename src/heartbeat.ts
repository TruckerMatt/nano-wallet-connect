import type WebSocket from "ws";

export const DEFAULT_HEARTBEAT_MS = 30_000;

/** Terminates an open socket that misses a whole interval, so that a dead connection gets noticed. */
export function startHeartbeat(ws: WebSocket, intervalMs: number = DEFAULT_HEARTBEAT_MS): void {
  let alive = true;
  ws.on("pong", () => {
    alive = true;
  });
  const timer = setInterval(() => {
    if (!alive) {
      ws.terminate();
      return;
    }
    alive = false;
    try {
      ws.ping();
    } catch {
      // Closing; the close event ends the timer
    }
  }, intervalMs);
  timer.unref?.();
  ws.on("close", () => clearInterval(timer));
}
