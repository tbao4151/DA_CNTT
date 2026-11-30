// Browser regression for monitor controls. All API requests are intercepted fixtures.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { chromium } from "playwright-core";

const browser = await chromium.launch({ channel: "chrome", executablePath: process.env.CHROME_PATH });
const baseUrl = process.env.MONITOR_URL || "http://127.0.0.1:3000/vmware-session";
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
  await page.goto(baseUrl);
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
  assert.deepEqual(exported.page_summary_range, { after_id: 0, through_id: 50, count: 50 });
  assert.equal(emptyExportPages, 0);
  console.log("PASS: STOP despite report failure, degraded/zero-candidate indicators, full-page export");

  // Second test: multi-page export (55 records across 2 pages) aggregates latency session-wide, and correlation_group chips filter records.
  const page2 = await browser.newPage();
  const session2 = { session_id: "2".repeat(32), status: "stopped", events: [{ stage: "monitoring" }, { stage: "stopped" }] };
  const grpA = "aaaa1111" + "0".repeat(56);
  const grpB = "bbbb2222" + "0".repeat(56);
  const grpOutsidePage = "cccc3333" + "0".repeat(56);
  const records55 = Array.from({ length: 55 }, (_, i) => ({
    id: i + 1,
    uid: "multi-" + (i + 1),
    score: i >= 53 ? 0.85 : i === 52 || i === 0 ? 0.65 : 0.05,
    candidate: i >= 52 || i === 0,
    predicted_category: i >= 53 ? "Unknown/Unclassified" : i === 52 || i === 0 ? "Port Scan" : "Normal",
    conditional_category_score: i >= 53 ? 0.42 : null,
    verdict: null,
    event_start: "fixture",
    inference_duration_ns: i < 50 ? 10_000 : 500_000,
    inference_duration_ms: i < 50 ? 0.01 : 0.5,
    observed_to_issued_ms: i < 50 ? 10 : 40,
    correlation_group: i >= 53 ? grpA : i === 0 ? grpOutsidePage : grpB,
    sha256: "3".repeat(64),
    source_sha256: "4".repeat(64),
  }));
  let reviewedDuringExport = false;
  await page2.route("**/api/v1/**", async route => {
    const url = new URL(route.request().url());
    const path = url.pathname;
    if (path === "/api/v1/vmware-monitor/current") return route.fulfill({ json: session2 });
    if (path === "/api/v1/vmware-monitor/sensor-health") {
      return route.fulfill({ json: { health_status: "healthy", zeek_running: true, zeek_version: "8.0.11", reader_authorized: true, clock_skew_s: 0.1, ignore_checksums_enabled: true, tx_checksumming_on: false, blockers: [], warnings: [], ignore_checksums_tradeoff: "" } });
    }
    if (path === "/api/v1/vmware-monitor/" + session2.session_id + "/report") {
      if (url.searchParams.get("latest") === "true") {
        const latestRows = records55.slice(-50).reverse();
        return route.fulfill({
          json: {
            session: session2, scored: 55, candidates: 4, duplicates: 0,
            records: latestRows,
            model: null,
            latency_summary: { sample_count: 50, median_inference_ms: 0.01, max_inference_ms: 0.5, median_observed_to_issued_ms: 10, excludes_independent_attack_event_clock: true },
          },
        });
      }
      const after = Number(url.searchParams.get("after_id") || 0);
      const rows = records55.filter(r => r.id > after).slice(0, 50);
      const inf = rows.map(r => r.inference_duration_ms).sort((a, b) => a - b);
      const mid = Math.floor(inf.length / 2);
      const medInf = inf.length ? (inf.length % 2 ? inf[mid] : (inf[mid - 1] + inf[mid]) / 2) : null;
      return route.fulfill({
        json: {
          session: session2, scored: 55, candidates: 4, duplicates: 0, records: rows, model: null,
          reviewed_total: reviewedDuringExport && after === 50 ? 1 : 0,
          telemetry_health: { flow_count: rows.length, warnings: [] },
          latency_summary: {
            sample_count: rows.length,
            median_inference_ms: medInf,
            max_inference_ms: inf.length ? Math.max(...inf) : null,
            median_observed_to_issued_ms: rows.length ? rows[0].observed_to_issued_ms : null,
            excludes_independent_attack_event_clock: true,
          },
        },
      });
    }
    return route.fulfill({ json: null });
  });
  await page2.goto(baseUrl);
  const panel2 = page2.getByRole("heading", { name: "Giám sát liên tục · Zeek conn.log" }).locator("xpath=ancestor::section[1]");
  await panel2.getByText(/Flow đã chấm 55/).waitFor();
  assert.equal(await panel2.getByText(/Nhóm AI dự đoán Unknown\/Unclassified · Điểm phân nhóm 0\.4200/).count(), 2);
  await panel2.getByText(/Cụm trong 50 bản ghi mới nhất khớp truy vấn/).waitFor();
  assert.equal(await panel2.getByRole("button", { name: /cccc3333/ }).count(), 0);
  await panel2.getByRole("button", { name: /aaaa1111 · 2 · max 0\.85/ }).click();
  await panel2.getByText("multi-55 · fixture").waitFor();
  assert.equal(await panel2.getByText("multi-53 · fixture").count(), 0);
  const [download2] = await Promise.all([
    page2.waitForEvent("download"),
    panel2.getByRole("button", { name: "Tải báo cáo giám sát" }).click(),
  ]);
  const exported2 = JSON.parse(await readFile(await download2.path(), "utf8"));
  assert.deepEqual(exported2.records, records55);
  assert.deepEqual(exported2.summary_scope, { latency_summary: "all_exported_records", telemetry_health: "page_summary_range" });
  assert.deepEqual(exported2.page_summary_range, { after_id: 50, through_id: 55, count: 5 });
  assert.equal(exported2.telemetry_health.flow_count, 5);
  assert.equal(exported2.latency_summary.sample_count, 55);
  assert.equal(exported2.latency_summary.median_inference_ms, 0.01);
  assert.equal(exported2.latency_summary.max_inference_ms, 0.5);
  assert.equal(exported2.latency_summary.median_observed_to_issued_ms, 10);
  await panel2.getByRole("button", { name: "Tất cả cụm" }).click();
  await panel2.getByText("multi-53 · fixture").waitFor();
  reviewedDuringExport = true;
  await panel2.getByRole("button", { name: "Tải báo cáo giám sát" }).click();
  await panel2.getByText(/Triage đã thay đổi trong lúc xuất/).waitFor();
  console.log("PASS: export scopes, page-local group filter and concurrent triage");
} finally {
  await browser.close();
}
