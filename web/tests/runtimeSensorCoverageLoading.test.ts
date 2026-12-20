import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { JSDOM } from "jsdom";
import { act, createElement, type ComponentType } from "react";
import type { Root } from "react-dom/client";
import { createServer, type ViteDevServer } from "vite";
import type { RuntimeSensorCoverage } from "../src/RuntimeSensorCoverage.tsx";
import type { RuntimeSensorHealth } from "../src/api.ts";

let dom: JSDOM;
let server: ViteDevServer;
let createRoot: typeof import("react-dom/client").createRoot;
let Component: ComponentType<Parameters<typeof RuntimeSensorCoverage>[0]>;
let configureToken: typeof import("../src/api.ts").configureApiTokenProvider;
const globals = new Map<string, PropertyDescriptor | undefined>();

const emptyHealth: RuntimeSensorHealth = {
  as_of: "2026-12-20T01:00:00Z",
  summary: {
    expected: 0, enrolled: 0, pending_enrollment: 0, reporting: 0, fresh: 0,
    stale: 0, silent: 0, disabled: 0, deleted: 0, source_degraded: 0,
    pipeline_incomplete: 0, truncated: false,
    coverage: { complete: 0, partial: 0, unknown: 0, not_supported: 0, failed: 0 },
  },
  items: [], pending_enrollments: [],
  truncated: { sensors: false, pending_enrollments: false },
};

before(async () => {
  dom = new JSDOM("<!doctype html><body></body>", { url: "https://denali.test/sources" });
  for (const [key, value] of Object.entries({
    window: dom.window,
    document: dom.window.document,
    navigator: dom.window.navigator,
    HTMLElement: dom.window.HTMLElement,
    IS_REACT_ACT_ENVIRONMENT: true,
  })) {
    globals.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
    Object.defineProperty(globalThis, key, { configurable: true, writable: true, value });
  }
  ({ createRoot } = await import("react-dom/client"));
  server = await createServer({
    root: fileURLToPath(new URL("../", import.meta.url)), configFile: false, envDir: false,
    appType: "custom", server: { middlewareMode: true, ws: false, watch: null },
    optimizeDeps: { noDiscovery: true },
  });
  Component = (await server.ssrLoadModule("/src/RuntimeSensorCoverage.tsx")).RuntimeSensorCoverage;
  configureToken = (await server.ssrLoadModule("/src/api.ts")).configureApiTokenProvider;
});

after(async () => {
  configureToken?.(async () => null);
  await server?.close();
  dom.window.close();
  for (const [key, descriptor] of globals) {
    if (descriptor) Object.defineProperty(globalThis, key, descriptor);
    else Reflect.deleteProperty(globalThis, key);
  }
});

async function settle() {
  await new Promise((resolve) => setTimeout(resolve, 0));
  await new Promise((resolve) => setTimeout(resolve, 0));
}

test("a failed refresh retains the prior timestamped snapshot inside an isolated warning", async () => {
  const originalFetch = globalThis.fetch;
  const container = document.createElement("div");
  document.body.append(container);
  const root: Root = createRoot(container);
  let calls = 0;
  globalThis.fetch = async () => {
    calls += 1;
    if (calls === 1) return new Response(JSON.stringify(emptyHealth), { status: 200, headers: { "Content-Type": "application/json" } });
    return new Response(JSON.stringify({ detail: "sensor health unavailable" }), { status: 503, headers: { "Content-Type": "application/json" } });
  };
  configureToken(async () => "organization-session");

  try {
    await act(async () => { root.render(createElement(Component, { refreshVersion: 0, onViewDetections() {} })); await settle(); });
    assert.match(container.textContent ?? "", /Snapshot/);
    assert.match(container.textContent ?? "", /No runtime evidence coverage is established/);

    await act(async () => { root.render(createElement(Component, { refreshVersion: 1, onViewDetections() {} })); await settle(); });
    assert.equal(calls, 2);
    assert.match(container.querySelector(".runtime-refresh-error")?.textContent ?? "", /Latest refresh failed/);
    assert.match(container.querySelector(".runtime-refresh-error")?.textContent ?? "", /prior timestamped snapshot remains visible/i);
    assert.match(container.textContent ?? "", /No runtime evidence coverage is established/);
    assert.equal(container.querySelector(".runtime-sensor-load-error"), null);
  } finally {
    await act(async () => root.unmount());
    container.remove();
    configureToken(async () => null);
    globalThis.fetch = originalFetch;
  }
});
