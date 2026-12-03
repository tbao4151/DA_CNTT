// Real Chromium E2E verification for V12 Mixed-Traffic AI Evaluation + V10 compatibility + UI figures.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { chromium } from "playwright-core";

function loopback(value) {
  const url = new URL(value);
  assert.ok(url.protocol === "http:" && ["127.0.0.1", "localhost"].includes(url.hostname));
  return url.origin;
}
const ORIGIN = loopback(process.env.SMOKE_WEB_ORIGIN || "http://127.0.0.1:3000");
const API_ORIGIN = loopback(process.env.SMOKE_API_ORIGIN || "http://127.0.0.1:8000");
const output = process.env.SMOKE_EVIDENCE_DIR;
if (output) await mkdir(output, { recursive: false });

const ROUTES = [
  "/",
  "/automated-lab",
  "/cyber-lab",
  "/new-log-review",
  "/red-team-lab",
  "/vmware-progress",
  "/vmware-session",
];

const routeStatuses = {};

const catRes = await fetch(API_ORIGIN + "/api/v1/mixed-ai-sessions/catalog");
assert.equal(catRes.status, 200);
const catalog = await catRes.json();
assert.ok(catalog.models.every((m) => m.available), "All V11-7 models must be available locally");
assert.ok(catalog.datasets.every((d) => d.available), "All registered V12 datasets must be available locally");

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH, channel: "chrome" });
const page = await browser.newPage({ viewport: { width: 1440, height: 960 } });
await page.route("**/*", (route) => {
  const origin = new URL(route.request().url()).origin;
  return [ORIGIN, API_ORIGIN].includes(origin) ? route.continue() : route.abort();
});
const pageErrors = [];
page.on("pageerror", (err) => pageErrors.push(err.message));
const consoleErrors = [];
const serverErrors = [];
page.on("console", msg => { if (msg.type() === "error") consoleErrors.push(msg.text()); });
page.on("response", res => { if (res.status() >= 500) serverErrors.push(new URL(res.url()).pathname); });

async function runMixedPass({ datasetId, modelId, strategy, rounds, doTriage, screenshotPath }) {
  await page.getByLabel("Nguồn replay").selectOption(datasetId);
  await page.getByLabel("Blue Team Model").selectOption(modelId);
  await page.getByLabel("Chiến lược Red Team").selectOption(strategy);
  await page.getByLabel("Số vòng Mixed AI").selectOption(String(rounds));

  await page.getByRole("button", { name: "Bắt đầu Mixed-Traffic AI" }).click();
  await page.getByText(`completed (${rounds}/${rounds})`, { exact: true }).waitFor({ timeout: 60000 });
  await page.getByText("Hậu kiểm Ground Truth sau phiên (Post-Hoc Evaluation)").waitFor({ timeout: 10000 });

  if (doTriage) {
    const reviewButtons = page.getByRole("button", { name: "Ghi triage Unclassified" });
    assert.ok((await reviewButtons.count()) >= 1, "Expected at least one candidate to triage");
    await reviewButtons.first().click();
    await page.getByText("Đã ghi triage thủ công · Unclassified").first().waitFor({ timeout: 10000 });
    await page.reload();
    await page.getByText("Đã ghi triage thủ công · Unclassified").first().waitFor();
  }
  if (screenshotPath) {
    await page.screenshot({ path: screenshotPath, fullPage: true });
  }

  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: "Xuất báo cáo & chứng cứ JSON" }).click(),
  ]);
  const bytes = await readFile(await download.path());
  const payload = JSON.parse(bytes.toString("utf8"));
  assert.equal(payload.status, "completed");
  assert.equal(payload.report_kind, "mixed_traffic_ai_offline_replay_v12");
  assert.equal(payload.provenance.not_live_attack_evidence, true);
  assert.equal(payload.provenance.network_flows_observed, 0);
  assert.equal(payload.provenance.red_team_label_isolated_from_blue, true);
  assert.equal(payload.operational_summary.journal_integrity, "PASS");
  assert.equal(typeof payload.operational_summary.max_batch_online_difference, "number");
  assert.ok(payload.operational_summary.max_batch_online_difference <= 1e-12);
  assert.equal(payload.operational_summary.total_flows, rounds * 3);
  assert.equal(payload.records.length, rounds * 3);
  for (const r of payload.records) {
    assert.match(r.sha256, /^[0-9a-f]{64}$/);
  }
  return {
    model_id: payload.model_id,
    dataset_id: payload.dataset_id,
    strategy: payload.strategy,
    rounds: payload.rounds,
    total_flows: payload.operational_summary.total_flows,
    normal_count: payload.operational_summary.normal_count,
    suspicious_count: payload.operational_summary.suspicious_count,
    candidate_count: payload.operational_summary.candidate_count,
    unknown_count: payload.operational_summary.unknown_count,
    reviewed_total: payload.operational_summary.reviewed_total,
    predicted_categories: payload.operational_summary.predicted_categories,
    median_inference_ms: payload.operational_summary.latency_summary?.median_inference_ms ?? null,
    journal_integrity: payload.operational_summary.journal_integrity,
    max_batch_online_difference: payload.operational_summary.max_batch_online_difference,
    post_hoc_evaluation: {
      benign_support: payload.post_hoc_evaluation.benign_support,
      benign_fp: payload.post_hoc_evaluation.benign_fp,
      benign_fpr: payload.post_hoc_evaluation.benign_fpr,
      attack_support: payload.post_hoc_evaluation.attack_support,
      attack_tp: payload.post_hoc_evaluation.attack_tp,
      attack_recall: payload.post_hoc_evaluation.attack_recall,
      macro_f1_present_classes: payload.post_hoc_evaluation.macro_f1_present_classes,
      weighted_f1: payload.post_hoc_evaluation.weighted_f1,
    },
    export_sha256: createHash("sha256").update(bytes).digest("hex"),
  };
}

let summary;
try {
  for (const route of ROUTES) {
    const response = await page.goto(ORIGIN + route, { waitUntil: "networkidle" });
    assert.equal(response.status(), 200);
    routeStatuses[route] = response.status();
  }
  await page.goto(ORIGIN + "/automated-lab", { waitUntil: "networkidle" });
  const mixedFigPath = output && path.join(output, "mixed-ai.png");

  const directRun = await runMixedPass({
    datasetId: "vmware_benign_plus_public_attack_v11_8",
    modelId: "v11_7_direct",
    strategy: "ucb1",
    rounds: 6,
    doTriage: true,
    screenshotPath: mixedFigPath,
  });
  assert.equal(directRun.post_hoc_evaluation.benign_fp, 0);
  assert.equal(directRun.reviewed_total, 1);

  const twoStageRun = await runMixedPass({
    datasetId: "public_iot23_mixed_v11_8",
    modelId: "v11_7_two_stage",
    strategy: "random",
    rounds: 4,
    doTriage: false,
    screenshotPath: null,
  });
  await page.getByLabel("Số vòng Mixed AI").selectOption("12");
  await page.getByRole("button", { name: "Bắt đầu Mixed-Traffic AI" }).click();
  await page.getByRole("button", { name: "Dừng phiên Mixed-AI" }).click();
  await page.getByText(/^stopped \(\d+\/12\)$/).waitFor();
  await page.reload();
  await page.getByText(/^stopped \(\d+\/12\)$/).waitFor();

  // Also verify Synthetic Replay V10 fallback still runs cleanly in the same browser session
  await page.getByRole("button", { name: "Synthetic Replay (V10)" }).click();
  await page.getByRole("button", { name: "Bắt đầu replay tự động" }).click();
  await page.getByText("Phiên replay tổng hợp hoàn thành.").waitFor({ timeout: 20000 });

  // Capture /vmware-session restored V10 demo view
  await page.goto(ORIGIN + "/vmware-session", { waitUntil: "networkidle" });
  await page.getByText("Sức khỏe cảm biến Zeek · HEALTHY").waitFor({ timeout: 20000 });
  await page.getByText(/Flow đã chấm [1-9]\d* ·/).waitFor({ timeout: 15000 });
  if (output) await page.screenshot({ path: path.join(output, "vmware.png"), fullPage: true });

  assert.equal(pageErrors.length, 0, "Uncaught browser errors: " + pageErrors.join("; "));
  assert.deepEqual(serverErrors, []);
  assert.deepEqual(consoleErrors, []);
  summary = {
    mode: "v12_web_mixed_traffic_chrome_e2e",
    route_statuses: routeStatuses,
    direct_vmware_plus_public_ucb1: directRun,
    two_stage_public_mixed_random: twoStageRun,
    synthetic_fallback_verified: true,
    vmware_session_restored_v10_verified: true,
    page_errors: pageErrors.length,
    console_errors: consoleErrors.length,
    http_5xx: serverErrors.length,
    mixed_stop_reload: true,
  };
  if (output) await writeFile(path.join(output, "verification.json"), JSON.stringify(summary, null, 2) + "\n", {flag: "wx"});
  console.log(JSON.stringify(summary, null, 2));
} finally {
  await browser.close();
}
