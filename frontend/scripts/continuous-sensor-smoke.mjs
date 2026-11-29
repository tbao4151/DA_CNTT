// Run against a fresh private demo session directory after Host-only preflight.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { chromium } from "playwright-core";

const expectedModel = process.argv[2];
assert.match(expectedModel ?? "", /^[0-9a-f]{64}$/);
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH, channel: "chrome" });
const page = await browser.newPage();
const errors = [];
page.on("pageerror", error => errors.push(error.name));
const button = name => page.getByRole("button", { name, exact: true });
const stop = button("Dừng giám sát");
let started = false;
try {
  await page.goto("http://127.0.0.1:3000/vmware-session");
  await page.getByText("Chưa có phiên giám sát", { exact: true }).waitFor();
  await page.getByText("Sức khỏe cảm biến Zeek · HEALTHY", { exact: true }).waitFor();
  await button("Bắt đầu giám sát").click();
  started = true;
  await page.getByText("Đang theo dõi conn.log", { exact: true }).waitFor();
  // The fixed read-only SSH health probe produces ordinary sensor traffic.
  await button("Kiểm tra cảm biến").click();
  const scored = page.getByText(/Flow đã chấm [1-9]\d* ·/);
  await scored.waitFor({ timeout: 60000 });
  await page.reload();
  await scored.waitFor();
  await stop.click();
  await page.getByText("Đã dừng", { exact: true }).waitFor();
  started = false;
  const [download] = await Promise.all([
    page.waitForEvent("download"), button("Tải báo cáo giám sát").click(),
  ]);
  const report = JSON.parse(await readFile(await download.path(), "utf8"));
  assert.equal(report.session.status, "stopped");
  assert.equal(report.model.model_sha256, expectedModel);
  assert.ok(report.scored > 0);
  assert.equal(report.records.length, report.scored);
  assert.equal(new Set(report.records.map(r => r.uid)).size, report.scored);
  for (const row of report.records) {
    assert.match(row.sha256, /^[0-9a-f]{64}$/);
    assert.equal(row.candidate, row.score >= report.model.threshold);
  }
  assert.deepEqual(errors, []);
  console.log(JSON.stringify({
    source: "live_vmware_technical_smoke", model_sha256: expectedModel, health: "healthy",
    scored: report.scored, candidates: report.candidates, duplicates: report.duplicates,
    median_inference_ms: report.latency_summary.median_inference_ms,
    reload: true, stopped: true, verified_export: true, page_errors: errors.length,
    adjudication: "PENDING_STUDENT_EVIDENCE",
  }));
} finally {
  try {
    if (started && await stop.isEnabled()) {
      await stop.click();
      await page.getByText("Đã dừng", { exact: true }).waitFor();
    }
  } finally {
    await browser.close();
  }
}
