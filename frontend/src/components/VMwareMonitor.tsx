"use client";

import { useEffect, useState } from "react";
import { API_BASE_URL } from "@/lib/api";

type Session = {session_id: string; status: string; events: {stage: string}[]};
type Evidence = {
  id: number; uid: string; score: number; candidate: boolean; verdict: string | null;
  event_start: string; sha256: string; source_sha256: string; inference_duration_ns: number;
  inference_duration_ms?: number;
  event_start_to_observed_ms?: number;
  observed_to_issued_ms?: number;
  correlation_group?: string;
  predicted_binary_class?: string;
  predicted_category?: string;
  conditional_category_score?: number | null;
  unknown?: boolean;
};
type LatencySummary = {
  sample_count: number;
  median_inference_ms: number | null;
  max_inference_ms: number | null;
  median_observed_to_issued_ms: number | null;
  excludes_independent_attack_event_clock: boolean;
};
type WindowStateSummary = {
  tracked_hosts: number;
  buffered_flows: number;
  out_of_order_count: number;
  state_bytes: number;
};
type TelemetryHealth = {
  flow_count: number;
  bad_resp_checksum_flows: number;
  bad_orig_checksum_flows: number;
  tcp_zero_resp_pkts_flows: number;
  checksum_offload_suspected: boolean;
  missing_rates: {service: number; duration_s: number; orig_bytes: number; resp_bytes: number};
  degraded: boolean;
  warnings: string[];
};
type SensorHealth = {
  health_status: "healthy" | "degraded" | "unhealthy";
  zeek_running: boolean;
  zeek_version: string | null;
  reader_authorized: boolean;
  clock_skew_s: number | null;
  ignore_checksums_enabled: boolean | null;
  tx_checksumming_on: boolean | null;
  blockers: string[];
  warnings: string[];
  ignore_checksums_tradeoff: string;
  telemetry_health?: TelemetryHealth | null;
};
type Report = {
  session: Session; scored: number | null; candidates: number | null; duplicates: number;
  reviewed_total?: number | null;
  generation_changes_possible_loss: number; records: Evidence[];
  window_state_summary?: WindowStateSummary | null;
  telemetry_health?: TelemetryHealth | null;
  latency_summary?: LatencySummary;
  model: null | {
    origin: string; threshold: number; model_sha256: string;
    feature_version?: number; model_maturity?: string; model_version?: string;
    architecture?: string; feature_count?: number; selection_sha256?: string;
  };
};

const base = API_BASE_URL + "/vmware-monitor";
const button = "rounded border border-slate-600 px-3 py-1.5 text-sm disabled:opacity-40";
const stages: Record<string, string> = {
  start: "Đang kiểm tra cấu hình", monitoring: "Đang theo dõi conn.log",
  sensor_permission_denied: "Tài khoản cảm biến thiếu quyền đọc conn.log hiện hành.",
  source_missing: "Chờ Zeek tạo conn.log", waiting_header: "Chờ đủ schema Zeek",
  reconnecting: "Đang nối lại SSH", preflight_failed: "Kiểm tra mạng hoặc Zeek thất bại",
  source_or_evidence_refused: "Nguồn hoặc chứng cứ không hợp lệ. Đã giữ checkpoint.",
  storage_unavailable: "Lỗi lưu trữ. Kiểm tra dung lượng và chứng cứ.",
  interrupted: "Giám sát bị gián đoạn", stopped: "Đã dừng", stop_requested: "Đang dừng",
  missing_model: "Thiếu model hoặc manifest", schema_mismatch: "Sai schema",
  hash_mismatch: "Sai SHA-256", invalid_model: "Model không hợp lệ",
  scoring_refused: "Từ chối chấm điểm", library_error: "Thư viện suy luận không khả dụng",
};

function computeMedian(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

function summarizeExportLatency(records: Evidence[]): LatencySummary {
  const infVals = records
    .map(r => r.inference_duration_ms ?? r.inference_duration_ns / 1e6)
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v));
  const procVals = records
    .map(r => r.observed_to_issued_ms)
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v));
  const medInf = computeMedian(infVals);
  const medProc = computeMedian(procVals);
  return {
    sample_count: infVals.length,
    median_inference_ms: medInf === null ? null : Number(medInf.toFixed(4)),
    max_inference_ms: infVals.length === 0 ? null : Number(infVals.reduce((a, b) => Math.max(a, b)).toFixed(4)),
    median_observed_to_issued_ms: medProc === null ? null : Number(medProc.toFixed(3)),
    excludes_independent_attack_event_clock: true,
  };
}

async function request<T>(path: string, method = "GET"): Promise<T> {
  const res = await fetch(base + path, {method, cache: "no-store", signal: AbortSignal.timeout(10000),
    headers: method === "POST" ? {"X-DA005-Operator": "1"} : {}});
  if (!res.ok) throw new Error("FastAPI · HTTP " + res.status);
  return res.json();
}

export function VMwareMonitor() {
  const [session, setSession] = useState<Session | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [ready, setReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [sync, refresh] = useState(0);
  const [onlyCandidates, filter] = useState(false);
  const [uid, setUid] = useState("");
  const [search, setSearch] = useState("");
  const [groupFilter, setGroupFilter] = useState("");
  const [sensor, setSensor] = useState<SensorHealth | null>(null);
  const [sensorBusy, setSensorBusy] = useState(false);
  const [sensorError, setSensorError] = useState("");

  async function checkSensorHealth() {
    setSensorBusy(true);
    try {
      setSensor(await request<SensorHealth>("/sensor-health"));
      setSensorError("");
    } catch {
      setSensor(null);
      setSensorError("Không kiểm tra được cảm biến Zeek (mất kết nối FastAPI hoặc lỗi SSH).");
    } finally {
      setSensorBusy(false);
    }
  }

  useEffect(() => {
    void checkSensorHealth();
  }, []);
  useEffect(() => {
    let closed = false;
    let timer: ReturnType<typeof setTimeout>;
    async function load() {
      let currentRead = false;
      try {
        const session = await request<Session | null>("/current");
        if (closed) return;
        if (session && !/^[0-9a-f]{32}$/.test(session.session_id)) throw new Error("Mã phiên không hợp lệ.");
        currentRead = true;
        setSession(session);
        setReady(true);
        setReport(previous => previous?.session.session_id === session?.session_id ? previous : null);
        let next: Report | null = null;
        if (session) {
          const params = new URLSearchParams({candidates: String(onlyCandidates), latest: "true", uid: search});
          next = await request<Report>("/" + session.session_id + "/report?" + params);
          if (next.session.session_id !== session.session_id || !Array.isArray(next.records)) {
            throw new Error("Báo cáo không khớp phiên.");
          }
        }
        if (!closed) { setReport(next); setError(""); }
      } catch (e) {
        if (!closed) {
          setReport(null);
          setReady(currentRead);
          setError(e instanceof Error ? e.message : "Mất kết nối");
        }
      } finally {
        if (!closed) timer = setTimeout(load, 2500);
      }
    }
    void load();
    return () => { closed = true; clearTimeout(timer); };
  }, [sync, onlyCandidates, search]);

  const path = session ? "/" + session.session_id : "";
  const active = !!session && ["preflight", "starting", "running", "stopping"].includes(session.status);
  const stage = session?.events.at(-1)?.stage;
  const stageList = session?.events.map(e => e.stage) ?? [];
  const demoSteps = [
    {n: 1, label: "START", done: !!session},
    {n: 2, label: "Preflight môi trường", done: stageList.includes("monitoring")},
    {n: 3, label: "Sensor Health Check", done: sensor?.health_status === "healthy"},
    {n: 4, label: "Continuous Monitoring", done: stage === "monitoring" || stageList.includes("monitoring")},
    {n: 5, label: "Lưu lượng thực tế", done: (report?.scored ?? 0) > 0},
    {n: 6, label: "Blue AI suy luận", done: (report?.scored ?? 0) > 0},
    {n: 7, label: "Ứng viên vượt ngưỡng", done: (report?.candidates ?? 0) > 0},
    {n: 8, label: "STOP", done: session?.status === "stopped"},
    {n: 9, label: "Sẵn sàng xuất", done: session?.status === "stopped" && !!report},
  ];
  const groupMap = new Map<string, {group: string; count: number; maxScore: number}>();
  const categories = new Map<string, number>();
  for (const r of report?.records ?? []) {
    if (r.predicted_category) {
      categories.set(r.predicted_category, (categories.get(r.predicted_category) ?? 0) + 1);
    }
    if (!r.candidate || !r.correlation_group) continue;
    const cur = groupMap.get(r.correlation_group);
    if (cur) {
      cur.count += 1;
      cur.maxScore = Math.max(cur.maxScore, r.score);
    } else {
      groupMap.set(r.correlation_group, {group: r.correlation_group, count: 1, maxScore: r.score});
    }
  }
  const correlationGroups = [...groupMap.values()].sort(
    (a, b) => b.count - a.count || b.maxScore - a.maxScore || a.group.localeCompare(b.group)
  );
  const activeGroupFilter = groupMap.has(groupFilter) ? groupFilter : "";
  const visibleRecords = activeGroupFilter
    ? (report?.records ?? []).filter(r => r.correlation_group === activeGroupFilter)
    : (report?.records ?? []);
  const sensorTone = sensor?.health_status === "healthy"
    ? "border-emerald-700/60 bg-emerald-950/30 text-emerald-200"
    : sensor?.health_status === "degraded"
      ? "border-amber-700/60 bg-amber-950/30 text-amber-200"
      : "border-red-700/60 bg-red-950/30 text-red-200";
  async function action(endpoint: string) {
    setBusy(true);
    try { await request(endpoint, "POST"); refresh(n => n + 1); }
    catch (e) { setError(e instanceof Error ? e.message : "Lệnh thất bại"); }
    finally { setBusy(false); }
  }
  async function download() {
    if (!session || !report || active) return;
    setBusy(true);
    try {
      let index = 0;
      const records: Evidence[] = [];
      let page: Report;
      const expected = report.scored ?? 0;
      let pageAfter: number;
      do {
        pageAfter = index;
        page = await request<Report>(path + "/report?after_id=" + index);
        if (page.session.session_id !== session.session_id || page.session.status !== session.status ||
            page.scored !== report.scored || page.records.some((r, i, rows) => r.id <= (i ? rows[i - 1].id : index))) {
          throw new Error("Phân trang chứng cứ không hợp lệ.");
        }
        records.push(...page.records);
        index = records.at(-1)?.id ?? 0;
      } while (page.records.length > 0 && records.length < expected);
      if (records.length !== expected) throw new Error("Số bản ghi không khớp báo cáo.");
      if (page.reviewed_total != null && records.filter(r => r.verdict === "Unclassified").length !== page.reviewed_total) {
        throw new Error("Triage đã thay đổi trong lúc xuất. Vui lòng tải lại báo cáo.");
      }
      const latency_summary = summarizeExportLatency(records);
      const page_summary_range = {after_id: pageAfter, through_id: index, count: page.records.length};
      const summary_scope = {latency_summary: "all_exported_records", telemetry_health: "page_summary_range"};
      const url = URL.createObjectURL(new Blob([JSON.stringify({...page, latency_summary, records, page_summary_range, summary_scope}, null, 2)], {type: "application/json"}));
      const link = document.createElement("a");
      link.href = url; link.download = "zeek-monitor-" + session?.session_id + ".json"; link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) { setError(e instanceof Error ? e.message : "Không xuất được báo cáo"); }
    finally { setBusy(false); }
  }

  return <section className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/70 p-5">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h2 className="text-lg font-semibold">Giám sát liên tục · Zeek conn.log</h2>
      <span className="rounded border border-emerald-700/60 bg-emerald-950/40 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
        LIVE CONTINUOUS · ZEEK CONN.LOG
      </span>
    </div>
    <p role="status">{stage ? (ready ? "" : "Trạng thái gần nhất · ") + (stages[stage] ?? stage) : ready ? "Chưa có phiên giám sát" : "Đang kết nối FastAPI…"}</p>
    <div className="flex flex-wrap gap-2">
      <button className={button} disabled={!ready || busy || active} onClick={() => void action("")}>Bắt đầu giám sát</button>
      <button className={button} disabled={!active || busy} onClick={() => void action(path + "/stop")}>Dừng giám sát</button>
      <button className={button} disabled={sensorBusy} onClick={() => void checkSensorHealth()}>{sensorBusy ? "Đang kiểm tra cảm biến…" : "Kiểm tra cảm biến"}</button>
      {session?.status === "failed" && <button className={button} disabled={busy} onClick={() => void action(path + "/resume")}>Tiếp tục từ checkpoint</button>}
      {session && !active && <button className={button} disabled={busy || !report} onClick={() => void download()}>Tải báo cáo giám sát</button>}
    </div>
    <div className="grid grid-cols-3 gap-1.5 text-[11px] sm:grid-cols-5 lg:grid-cols-9">
      {demoSteps.map(step => (
        <div key={step.n} data-complete={step.done} className={`rounded border px-2 py-1 ${step.done ? "border-emerald-700/60 bg-emerald-950/30 text-emerald-200" : "border-slate-800 bg-slate-950/60 text-slate-400"}`}>
          {step.n}. {step.label}
        </div>
      ))}
    </div>
    {sensor && (
      <div className={`rounded-lg border p-2.5 text-xs ${sensorTone}`}>
        <div className="flex flex-wrap items-center justify-between gap-2 font-semibold">
          <span>Sức khỏe cảm biến Zeek · {sensor.health_status.toUpperCase()}</span>
          <span className="font-mono">
            Zeek {sensor.zeek_version ?? "—"} · Reader {sensor.reader_authorized ? "OK" : "NO"} · Skew {sensor.clock_skew_s !== null ? `${sensor.clock_skew_s}s` : "—"} · ignore_checksums {sensor.ignore_checksums_enabled === true ? "T" : sensor.ignore_checksums_enabled === false ? "F" : "?"}
          </span>
        </div>
        {(sensor.blockers.length > 0 || sensor.warnings.length > 0) && (
          <p className="mt-1 font-mono">Cảnh báo cảm biến: {[...sensor.blockers, ...sensor.warnings].join(", ")}</p>
        )}
      </div>
    )}
    {sensorError && (
      <p role="alert" className="rounded border border-amber-700/60 bg-amber-950/30 px-2.5 py-1.5 text-xs text-amber-200">
        {sensorError}
      </p>
    )}
    {error && <p role="alert" className="text-amber-300">{error}</p>}
    {report && <div className="space-y-3 text-sm">
      <p>
        Flow đã chấm {report.scored ?? "—"} · Ứng viên {report.candidates ?? "—"} · Đã triage Unclassified {report.reviewed_total ?? "—"} · Dòng trùng {report.duplicates}
      </p>
      {report.telemetry_health && report.telemetry_health.warnings.length > 0 && (
        <p className="rounded border border-amber-700/60 bg-amber-950/30 px-2.5 py-1 text-xs text-amber-200">
          Chất lượng telemetry trên trang hiện tại · {report.telemetry_health.warnings.join(", ")} (bad_resp_checksum={report.telemetry_health.bad_resp_checksum_flows})
        </p>
      )}
      {categories.size > 0 && <p className="text-xs text-slate-300">
        Nhóm dự đoán trên trang hiện tại · {[...categories].map(([label, count]) => `${label} (${count})`).join(" · ")}
      </p>}
      {report.window_state_summary && (
        <p className="font-mono text-xs text-cyan-300">
          Causal Window v2 · Hosts {report.window_state_summary.tracked_hosts} · Buffered {report.window_state_summary.buffered_flows} · Out-of-order {report.window_state_summary.out_of_order_count} · State {report.window_state_summary.state_bytes} B
        </p>
      )}
      {report.latency_summary && report.latency_summary.median_inference_ms !== null && (
        <p className="text-xs text-slate-300">
          Trung vị suy luận AI trên trang hiện tại · {report.latency_summary.median_inference_ms.toFixed(3)} ms (tối đa {report.latency_summary.max_inference_ms?.toFixed(3) ?? "—"} ms)
          {report.latency_summary.median_observed_to_issued_ms !== null && ` · Reader tới kết quả AI: ${report.latency_summary.median_observed_to_issued_ms.toFixed(1)} ms`}
          {" · Chỉ là độ trễ xử lý phần mềm sau khi Zeek ghi bản ghi."}
        </p>
      )}
      {report.generation_changes_possible_loss > 0 && <p className="text-amber-300">Đã đổi hoặc cắt log {report.generation_changes_possible_loss} lần. Cần kiểm tra mất bản ghi.</p>}
      {report.model && <p className="break-all">Model nghiên cứu {report.model.model_version ?? (report.model.feature_version === 2 ? "(v2 Experimental Causal Window)" : "(v1 Fallback)")}
        {report.model.architecture && ` · Kiến trúc ${report.model.architecture}`}
        {typeof report.model.feature_count === "number" && ` · ${report.model.feature_count} đặc trưng`}
        {" · Ngưỡng "}{report.model.threshold}{" · SHA-256 "}{report.model.model_sha256}
        {report.model.origin === "public_corpus_research_domain_shift" && " · IoT-23 có phân bố khác VMware (chỉ dùng nghiên cứu)."}</p>}
      <form className="flex flex-wrap items-center gap-2" onSubmit={e => { e.preventDefault(); setSearch(uid.trim()); }}>
        <label>UID <input value={uid} maxLength={256} onChange={e => setUid(e.target.value)} className="rounded bg-slate-950 px-2 py-1"/></label>
        <button className={button}>Tìm UID</button>
        <label><input type="checkbox" checked={onlyCandidates} onChange={e => filter(e.target.checked)}/> Chỉ ứng viên</label>
      </form>
      {correlationGroups.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 text-xs" role="group" aria-label="Lọc theo cụm tương quan">
          <span className="text-slate-400">Cụm trong {report.records.length} bản ghi mới nhất khớp truy vấn (tối đa 50) · số ứng viên và điểm cao nhất</span>
          {correlationGroups.map(g => {
            const selected = activeGroupFilter === g.group;
            return (
              <button
                key={g.group}
                type="button"
                aria-pressed={selected}
                onClick={() => setGroupFilter(cur => (cur === g.group ? "" : g.group))}
                className={`rounded border px-2 py-0.5 font-mono ${selected ? "border-cyan-500 bg-cyan-950/60 text-cyan-200" : "border-slate-700 bg-slate-950/60 text-slate-300"}`}
              >
                {g.group.slice(0, 8)} · {g.count} · max {g.maxScore.toFixed(2)}
              </button>
            );
          })}
          {activeGroupFilter && (
            <button
              type="button"
              onClick={() => setGroupFilter("")}
              className="rounded border border-slate-700 px-2 py-0.5 text-slate-300"
            >
              Tất cả cụm
            </button>
          )}
        </div>
      )}
      {visibleRecords.map(r => {
        const infMs = r.inference_duration_ms ?? (r.inference_duration_ns / 1e6);
        return <div key={r.id} className="space-y-1 border-t border-slate-800 pt-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className={`rounded px-1.5 py-0.5 text-[11px] font-semibold ${r.candidate ? "bg-amber-900/60 text-amber-200" : "bg-slate-800 text-slate-300"}`}>
              {r.candidate ? "Ứng viên" : "Dưới ngưỡng"}
            </span>
            {r.predicted_binary_class && (
              <span className={`rounded border px-1.5 py-0.5 font-mono text-[11px] ${r.predicted_binary_class === "Suspicious" ? "border-amber-700/70 bg-amber-950/50 text-amber-200" : "border-emerald-800/70 bg-emerald-950/40 text-emerald-200"}`}>
                {r.predicted_binary_class}
              </span>
            )}
            {r.unknown && (
              <span className="rounded border border-fuchsia-700/70 bg-fuchsia-950/40 px-1.5 py-0.5 font-mono text-[11px] text-fuchsia-200">
                Unknown/Unclassified
              </span>
            )}
            <p className="break-all">
              {r.uid} · {r.event_start} · Điểm {r.score.toFixed(4)} · Suy luận {infMs.toFixed(3)} ms
              {r.observed_to_issued_ms !== undefined && ` · Xử lý/cảnh báo ${r.observed_to_issued_ms.toFixed(1)} ms`}
              {r.event_start_to_observed_ms !== undefined && ` · Zeek/luồng ${r.event_start_to_observed_ms.toFixed(0)} ms`}
            </p>
          </div>
          <p className="break-all text-xs text-slate-400">
            {r.predicted_category && <>Nhóm AI dự đoán {r.predicted_category}
              {typeof r.conditional_category_score === "number" && ` · Điểm phân nhóm ${r.conditional_category_score.toFixed(4)}`}
              {" · "}</>}
            SHA-256 chứng cứ {r.sha256}
            {r.correlation_group ? ` · Nhóm tương quan ${r.correlation_group.slice(0, 8)}` : ""}
          </p>
          {r.candidate && (r.verdict ? <span className="text-xs text-emerald-300">Đã ghi triage thủ công · {r.verdict}</span> :
            <button className={button} disabled={busy} onClick={() => void action(path + "/candidates/" + r.id + "/review")}>Ghi triage Unclassified</button>)}
        </div>;
      })}
    </div>}
  </section>;
}
