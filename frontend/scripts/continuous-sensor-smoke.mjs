// Run against a fresh private demo session directory after Host-only preflight.
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { readFile, realpath, writeFile } from "node:fs/promises";
import path from "node:path";
import { chromium } from "playwright-core";

const expectedModel = process.argv[2];
const stoppedOnly = process.argv[3] === "--verify-stopped";
assert.match(expectedModel ?? "", /^[0-9a-f]{64}$/);
const base = new URL(process.env.MONITOR_URL || "http://127.0.0.1:3000/vmware-session");
const api = new URL(process.env.SMOKE_API_ORIGIN || "http://127.0.0.1:8000");
for (const url of [base, api]) {
  assert.ok(url.protocol === "http:" && ["127.0.0.1", "localhost"].includes(url.hostname));
}
const output = process.env.SMOKE_EVIDENCE_DIR && await realpath(process.env.SMOKE_EVIDENCE_DIR);
for (let dir = output; dir; dir = path.dirname(dir)) {
  assert.ok(!existsSync(path.join(dir, ".git")), "Choose an evidence directory outside Git");
  if (dir === path.dirname(dir)) break;
}
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH, channel: "chrome" });
const page = await browser.newPage();
await page.route("**/*", route => [base.origin, api.origin].includes(new URL(route.request().url()).origin)
  ? route.continue() : route.abort());
const errors = [];
page.on("pageerror", error => errors.push(error.name));
const button = name => page.getByRole("button", { name, exact: true });
const stop = button("Dừng giám sát");
let started = false;
try {
  await page.goto(base.href);
  const scored = page.getByText(/Flow đã chấm [1-9]\d* ·/);
  if (!stoppedOnly) {
    await page.getByText("Chưa có phiên giám sát", { exact: true }).waitFor();
    await page.getByText("Sức khỏe cảm biến Zeek · HEALTHY", { exact: true }).waitFor();
    await button("Bắt đầu giám sát").click();
    started = true;
    await page.getByText("Đang theo dõi conn.log", { exact: true }).waitFor();
    await button("Kiểm tra cảm biến").click();
    await scored.waitFor({ timeout: 60000 });
  }
  await page.reload();
  await scored.waitFor();
  if (!stoppedOnly) await stop.click();
  await page.getByText("Đã dừng", { exact: true }).waitFor();
  started = false;
  const [download] = await Promise.all([
    page.waitForEvent("download"), button("Tải báo cáo giám sát").click(),
  ]);
  const bytes = await readFile(await download.path());
  const report = JSON.parse(bytes.toString("utf8"));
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
  if (output) {
    await writeFile(path.join(output, "browser-export.json"), bytes, { flag: "wx" });
    const counts = scored;
    const model = page.getByText(/^Model nghiên cứu /);
    await counts.scrollIntoViewIfNeeded();
    const first = await counts.boundingBox(), last = await model.boundingBox();
    if (first && last) {
      const scroll = await page.evaluate(() => ({ x: window.scrollX, y: window.scrollY }));
      await page.screenshot({ path: path.join(output, "soc-summary.png"),
        clip: { x: first.x + scroll.x, y: first.y + scroll.y, width: first.width, height: last.y + last.height - first.y } });
    }
  }
  console.log(JSON.stringify({
    source: stoppedOnly ? "stopped_session_recheck" : "live_vmware_technical_smoke",
    model_sha256: expectedModel, health: stoppedOnly ? null : "healthy",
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
