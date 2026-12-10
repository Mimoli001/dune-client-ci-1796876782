import assert from "node:assert/strict";
import test from "node:test";
import { elapsedSeconds, formatPing, maskSubscription, shouldApplyRevision, subscriptionHost } from "../src/utils";

const connected = {
  state: "connected" as const,
  activeServerId: "server-id",
  connectedSince: "2026-12-08T10:00:00Z",
  nextRotationSeconds: 900,
  failure: null,
};

test("elapsed time uses the native timestamp without requiring an account", () => {
  const now = Date.parse("2026-12-08T10:01:05Z");
  assert.equal(elapsedSeconds(connected, now), 65);
});

test("elapsed time continues during a real server switch", () => {
  const now = Date.parse("2026-12-08T10:01:05Z");
  assert.equal(elapsedSeconds({ ...connected, state: "switching_server" }, now), 65);
  assert.equal(elapsedSeconds({ ...connected, state: "disconnecting" }, now), 65);
});

test("elapsed time is zero while offline or without a native timestamp", () => {
  assert.equal(elapsedSeconds({ ...connected, state: "disconnected" }), 0);
  assert.equal(elapsedSeconds({ ...connected, connectedSince: null }), 0);
});

test("stale native revisions cannot overwrite fresher state", () => {
  assert.equal(shouldApplyRevision(10, 11), true);
  assert.equal(shouldApplyRevision(10, 10), false);
  assert.equal(shouldApplyRevision(10, 9), false);
});

test("unknown ping remains unknown instead of becoming zero", () => {
  assert.equal(formatPing(null, String), "—");
  assert.equal(formatPing(0, String), "0 ms");
  assert.equal(formatPing(48, String), "48 ms");
});

test("subscription display helpers tolerate malformed values and hide tokens", () => {
  assert.equal(subscriptionHost("not a URL"), "");
  const masked = maskSubscription("https://sub.example.com/s/secret-token");
  assert.equal(masked.includes("secret-token"), false);
  assert.equal(masked.includes("sub.example.com"), true);
  assert.equal(masked, "https://sub.example.com/s/••••••••");
  assert.equal(maskSubscription("https://sub.example.com/s/secret?x=1"), "https://sub.example.com/s/••••••••?x=1");
  assert.equal(maskSubscription("not a URL"), "••••••••");
});
