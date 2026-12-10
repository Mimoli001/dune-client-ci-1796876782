import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { EmptyState, Segmented, SignalBars, ToggleRow } from "../src/components/common";
import App from "../src/App";
import { AppProvider } from "../src/state";

test("segmented controls expose a group name and pressed state", () => {
  const html = renderToStaticMarkup(<Segmented action="theme" label="Theme" value="dark" options={[{ value: "light", label: "Light" }, { value: "dark", label: "Dark" }]} onSelect={() => undefined} />);
  assert.match(html, /role="group"/);
  assert.match(html, /aria-label="Theme"/);
  assert.match(html, /aria-pressed="true"[^>]*>Dark/);
});

test("toggle rows use switch semantics and unknown ping has no active bars", () => {
  const toggle = renderToStaticMarkup(<ToggleRow setting="kill" label="Kill switch" description="Block traffic" value={true} onChange={() => undefined} />);
  assert.match(toggle, /role="switch"/);
  assert.match(toggle, /aria-checked="true"/);
  const bars = renderToStaticMarkup(<SignalBars ping={null} label="Ping Frankfurt" />);
  assert.match(bars, /aria-label="Ping Frankfurt: unknown"/);
  assert.doesNotMatch(bars, /class="a"/);
});

test("empty and bootstrap states have live status semantics without demo content", () => {
  const empty = renderToStaticMarkup(<EmptyState>No real records</EmptyState>);
  assert.match(empty, /role="status"/);
  const app = renderToStaticMarkup(<AppProvider><App /></AppProvider>);
  assert.match(app, /Loading native state/);
  assert.doesNotMatch(app, /Demo:/);
  assert.doesNotMatch(app, /Add test session/);
});
