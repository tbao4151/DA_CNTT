// Browser regression for monitor controls. All API requests are intercepted fixtures.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { chromium } from "playwright-core";

const browser = await chromium.launch({ channel: "chrome", executablePath: process.env.CHROME_PATH });
try {
  const page = await browser.newPage();
  const session = { session_id: "1".repeat(32), status: "running", events: [{ stage: "monitoring" }] };
  let reportAvailable = false;
  let stopCalls = 0;
  let emptyExportPages = 0;
  const records = Array.from({ length: 50 }, (_, i) => ({
    id: i + 1, uid: "fixture-" + i, score: 0.1, candidate: false, verdict: null,
    event_start: "fixture", inference_duration_ns: 1000, sha256: "1".repeat(64), source_sha256: "2".repeat(64),
  }));
  await page.route("**/api/v1/**", async route => {
    const url = new URL(route.request().url());
    const path = url.pathname;
    if (path === "/api/v1/vmware-monitor/current") return route.fulfill({ json: session });
    if (path === "/api/v1/vmware-monitor/sensor-health") {
      return route.fulfill({ json: { health_status: "degraded", blockers: [], warnings: ["test_warning"], clock_skew_s: 3 } });
    }
    if (path === "/api/v1/vmware-monitor/" + session.session_id + "/stop") {
      assert.equal(route.request().method(), "POST");
      stopCalls++;
      session.status = "stopped";
      session.events.push({ stage: "stopped" });
      reportAvailable = true;
      return route.fulfill({ json: session });
    }
    if (path === "/api/v1/vmware-monitor/" + session.session_id + "/report") {
      if (!reportAvailable) return route.fulfill({ status: 409, json: {} });
      const after = Number(url.searchParams.get("after_id") || 0);
      const rows = records.filter(r => r.id > after);
      if (after === 50) emptyExportPages++;
      return route.fulfill({ json: { session, scored: 50, candidates: 0, duplicates: 0, records: rows, model: null,
        latency_summary: { sample_count: rows.length, median_inference_ms: rows.length ? 0.001 : null,
          max_inference_ms: rows.length ? 0.001 : null, median_observed_to_issued_ms: null } } });
    }
    return route.fulfill({ json: null });
  });
  await page.goto("http://127.0.0.1:3000/vmware-session");
  const panel = page.getByRole("heading", { name: "Giám sát liên tục · Zeek conn.log" }).locator("xpath=ancestor::section[1]");
  await panel.getByText("FastAPI · HTTP 409", { exact: true }).waitFor();
  const stop = panel.getByRole("button", { name: "Dừng giám sát", exact: true });
  assert.equal(await stop.isEnabled(), true, "STOP must be available when only the evidence report fails");
  await stop.click();
  await panel.getByText("Đã dừng", { exact: true }).waitFor();
  const exportButton = panel.getByRole("button", { name: "Tải báo cáo giám sát" });
  await panel.getByText(/Flow đã chấm 50/).waitFor();
  assert.equal(stopCalls, 1);
  assert.equal(await panel.getByText("3. Sensor Health Check", { exact: true }).getAttribute("data-complete"), "false");
  assert.equal(await panel.getByText("7. Ứng viên vượt ngưỡng", { exact: true }).getAttribute("data-complete"), "false");
  const [download] = await Promise.all([page.waitForEvent("download"), exportButton.click()]);
  const exported = JSON.parse(await readFile(await download.path(), "utf8"));
  assert.deepEqual(exported.records, records);
  assert.equal(exported.latency_summary.sample_count, 50);
  assert.equal(emptyExportPages, 0);
  console.log("PASS: STOP despite report failure, degraded/zero-candidate indicators, full-page export");
} finally {
  await browser.close();
}
