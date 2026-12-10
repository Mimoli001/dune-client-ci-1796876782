import type { NativeConnectionSnapshot } from "./bridge";

export function elapsedSeconds(connection: NativeConnectionSnapshot, now = Date.now()): number {
  const active = connection.state === "connected"
    || connection.state === "reconnecting"
    || connection.state === "switching_server"
    || connection.state === "disconnecting";
  if (!active || !connection.connectedSince) return 0;
  const started = Date.parse(connection.connectedSince);
  return Number.isFinite(started) ? Math.max(0, Math.floor((now - started) / 1000)) : 0;
}

export function shouldApplyRevision(current: number, incoming: number): boolean {
  return Number.isSafeInteger(incoming) && incoming > current;
}

export function bytesPerSecondToMb(value: number): number {
  return Math.max(0, value) / 1_000_000;
}

export function formatPing(ping: number | null, n: (value: string | number) => string): string {
  return ping === null ? "—" : `${n(ping)} ms`;
}

export function subscriptionHost(value: string | undefined): string {
  if (!value) return "";
  try {
    return new URL(value).host;
  } catch {
    return "";
  }
}

export function maskSubscription(value: string): string {
  // String-based masking: URL serialization would percent-encode the bullets.
  const schemeEnd = value.indexOf("://");
  if (schemeEnd < 0) return "••••••••";
  const pathStart = value.indexOf("/", schemeEnd + 3);
  if (pathStart < 0) return "••••••••";
  const suffixCandidates = [value.indexOf("?", pathStart), value.indexOf("#", pathStart)]
    .filter((index) => index >= 0);
  const suffixStart = suffixCandidates.length ? Math.min(...suffixCandidates) : value.length;
  const head = value.slice(0, suffixStart);
  const tail = value.slice(suffixStart);
  const lastSlash = head.lastIndexOf("/");
  if (lastSlash < pathStart) return "••••••••";
  return `${head.slice(0, lastSlash + 1)}••••••••${tail}`;
}

export function clampPercent(value: number): number {
  return Math.min(100, Math.max(0, Number.isFinite(value) ? value : 0));
}
