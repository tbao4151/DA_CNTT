"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { VMwareTriage } from "@/components/VMwareTriage";
import { VMwareMonitor } from "@/components/VMwareMonitor";
import {
  ACTIVE, BASE, MODEL_STATUS, request, sessionFrom, STAGE, STATUS, type Session,
} from "@/lib/vmwareSession";

const button = "rounded-md border border-slate-600 px-4 py-2 text-sm font-semibold disabled:opacity-40 hover:enabled:border-slate-300";
const card = "min-w-0 rounded-xl border border-slate-800 bg-slate-900/70 p-5";
const stageState: Record<string, string> = {running: "Đang chạy", completed: "Hoàn thành", skipped: "Bỏ qua"};
const message = (e: unknown) => e instanceof Error ? e.message : "Không kết nối được FastAPI.";

function metricValue(session: Session | null, active: boolean, key: "snapshot" | "linked" | "scored" | "candidates" | "confirmed"): string {
  if (!session) return "Chưa chạy";
  const ev = session.evidence;
  if (key === "snapshot") {
    if (ev) return String(ev.snapshot_flows);
    return active ? "Đang thu…" : "Không có";
  }
  if (key === "linked") {
    if (ev) return String(ev.linked_flows);
    return active ? "Đang đối chiếu…" : "Không có";
  }
  if (session.model_status === "research_only") {
    if (key === "scored") return String(session.scored);
    if (key === "candidates") return String(session.research_candidates);
    return String(session.analyst_confirmed);
  }
  if (active || session.model_status === "not_run") return "Chưa chạy";
  return "Chưa chấm điểm";
}

export default function VMwareSessionPage() {
  const [session, setSession] = useState<Session | null>(null);
  const [selected, select] = useState<string | null>(null);
  const [ready, setReady] = useState(false);
  const [note, setNote] = useState("Đang kiểm tra FastAPI…");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [retry, setRetry] = useState(0);
  const [reportJson, setReportJson] = useState<string | null>(null);

  const apply = useCallback((raw: unknown, id?: string) => {
    const value = sessionFrom(raw, id);
    select(value.session_id);
    setSession(prev => prev?.session_id === value.session_id && prev.events.length > value.events.length ? prev : value);
  }, []);

  useEffect(() => {
    let cancelled = false;
    setReady(false);
    async function restore() {
      try {
        const status = await request("/readiness") as {configured: boolean; reason: string};
        if (cancelled) return;
        setNote(status.reason);
        if (status.configured !== true) return;
        const current = await request("/current");
        if (cancelled) return;
        if (current) apply(current);
        setReady(true);
        setError("");
      } catch (e) { if (!cancelled) setError(message(e)); }
    }
    void restore();
    return () => { cancelled = true; };
  }, [apply, retry]);

  const active = !!selected && (!session || ACTIVE.has(session.status));
  useEffect(() => {
    if (!selected || !active) return;
    let closed = false;
    const id = selected;
    const stream = new EventSource(BASE + "/" + id + "/events");
    function accept(raw: unknown) {
      if (closed) return;
      try { apply(raw, id); setError(""); }
      catch (e) { setSession(null); setError(message(e)); }
    }
    stream.addEventListener("snapshot", e => {
      try { accept(JSON.parse((e as MessageEvent).data)); }
      catch { accept(null); }
    });
    let timer: ReturnType<typeof setTimeout>;
    async function sync() {
      try { accept(await request("/" + id)); }
      catch { if (!closed) setError("Mất kết nối. Đang thử lại. Thời điểm cuối có trong timeline."); }
      if (!closed) timer = setTimeout(sync, 3000);
    }
    timer = setTimeout(sync, 3000);
    return () => { closed = true; stream.close(); clearTimeout(timer); };
  }, [active, selected, apply]);

  async function control(start: boolean) {
    setBusy(true); setError("");
    if (start) { setSession(null); select(null); setReportJson(null); }
    try {
      apply(await request(start ? "" : "/" + selected + "/stop", "POST"), start ? undefined : selected!);
    } catch (e) {
      setError(message(e));
      try { const current = await request("/current"); if (current) apply(current); } catch { /* Keep control available during disconnect. */ }
    } finally { setBusy(false); }
  }

  async function fetchVerifiedReport(): Promise<Session | null> {
    if (!selected) return null;
    try {
      const report = sessionFrom(await request("/" + selected + "/report"), selected);
      setSession(report);
      setError("");
      return report;
    } catch (e) {
      setError(message(e));
      return null;
    }
  }

  async function inspectReport() {
    if (reportJson !== null) { setReportJson(null); return; }
    const report = await fetchVerifiedReport();
    if (report) setReportJson(JSON.stringify(report, null, 2));
  }

  async function download() {
    const report = await fetchVerifiedReport();
    if (!report || !selected) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], {type: "application/json"}));
    const link = document.createElement("a");
    link.href = url; link.download = "DA005-session-" + selected + ".json"; link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const evidence = session?.evidence;
  const attempted = session?.events.find(e => e.details.attempted_probes !== undefined)?.details.attempted_probes;
  const plan = session?.events.find(e => e.stage === "guest")?.details.offline_plan;
  const metrics = [
    {label: "Tổng flow snapshot", value: metricValue(session, active, "snapshot")},
    {label: "Flow khớp UID", value: metricValue(session, active, "linked")},
    {label: "Flow đã chấm điểm", value: metricValue(session, active, "scored")},
    {label: "Ứng viên nghiên cứu", value: metricValue(session, active, "candidates")},
    {label: "Analyst xác nhận", value: metricValue(session, active, "confirmed")},
    {label: "Trạng thái model", value: session ? MODEL_STATUS[session.model_status] : "Chưa kiểm tra"},
  ];

  return <AppShell title="Phiên thu thập Zeek" breadcrumb="Sentinel Lab / VMware" provenanceTag={evidence ? "VMWARE · GUEST SNAPSHOT" : "VMWARE · HOST-ONLY"}>
    <div className="space-y-4">
      <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-3 text-xs text-slate-300">
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          <div><strong className="text-slate-100">Dataset Mode (/):</strong> UNSW-NB15 &amp; benchmark tĩnh.</div>
          <div><strong className="text-slate-100">Synthetic Replay (/automated-lab, /red-team-lab):</strong> Mô phỏng offline, Red Team EXECUTION OFF.</div>
          <div><strong className="text-slate-100">Snapshot Mode (bên dưới):</strong> Xuất snapshot conn.log sau phiên kiểm tra.</div>
          <div><strong className="text-emerald-300">Live Continuous Mode:</strong> Đọc tăng dần conn.log trực tiếp, không nạp nhãn Red Team.</div>
        </div>
        <p className="mt-2 border-t border-slate-800/80 pt-2 text-[11px] text-slate-400">
          Luồng nghiên cứu đầy đủ:{" "}
          <Link href="/red-team-lab" className="text-slate-200 underline hover:text-white">Red Team Policy (/red-team-lab · EXECUTION OFF)</Link>
          {" → "}
          <Link href="/automated-lab" className="text-slate-200 underline hover:text-white">Mixed Replay (/automated-lab)</Link>
          {" → Live Zeek → Blue Team AI → Multiclass Classification → SOC Triage & Export (V10 v1 mặc định; V2/V11 opt-in)."}
        </p>
      </section>
      <VMwareMonitor />
      <section className={card}>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-lg font-semibold">{session ? STATUS[session.status] : "Chưa có phiên hiển thị"}</h2>
              <span className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                {session ? session.source : "vmware_session"}
              </span>
            </div>
            <p className="mt-1 max-w-2xl text-sm text-slate-300">{note}</p>
            <p className="mt-1 text-xs text-slate-400">
              Cơ chế thu thập theo phiên (snapshot `conn.log` trên Ubuntu guest sau lượt kiểm tra), tách biệt với dữ liệu mẫu `SYNTHETIC REPLAY` tại Dual-AI Live Monitor.
            </p>
            {session && <p className="mt-2 break-all font-mono text-xs text-slate-400">ID {session.session_id}</p>}
          </div>
          <div className="flex flex-wrap gap-2">
            <button className={button + " bg-blue-700 text-white"} disabled={!ready || busy || active} onClick={() => void control(true)}>Bắt đầu phiên</button>
            <button className={button} disabled={!active || busy || session?.status === "stopping"} onClick={() => void control(false)}>Dừng phiên</button>
            <button className={button} disabled={!session || active} onClick={() => void inspectReport()}>{reportJson !== null ? "Ẩn báo cáo JSON" : "Xem báo cáo JSON"}</button>
            <button className={button} disabled={!session || active} onClick={() => void download()}>Tải báo cáo JSON</button>
            {!ready && <button className={button} onClick={() => setRetry(n => n + 1)}>Kiểm tra lại</button>}
          </div>
        </div>
        {error && <p role="alert" className="mt-3 text-sm text-amber-300">{error}</p>}
      </section>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 lg:grid-cols-6">
        {metrics.map(item =>
          <div className={card} key={item.label}>
            <p className="text-xs text-slate-400">{item.label}</p>
            <p className="mt-1 text-base font-semibold tabular-nums text-slate-100">{item.value}</p>
          </div>
        )}
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <section className={card}>
          <h2 className="font-semibold">Kịch bản kiểm thử · Không tự thực thi tấn công</h2>
          <p className="mt-2 text-sm text-slate-300">Hồ sơ vận hành chọn kết nối TCP benign tới dịch vụ SSH của Ubuntu trong Host-only. Tối đa hai lượt mỗi phiên.</p>
          {plan && <p className="mt-2 text-sm text-slate-400">UCB1 đề xuất ngoại tuyến: {plan.selected} (seed {plan.seed}, không tự thực thi).</p>}
          <p className="mt-2 text-sm text-slate-400">Lượt đã thực hiện · {attempted ?? (active ? "Đang chạy…" : "Chưa chạy")}</p>
        </section>
        <section className={card}>
          <h2 className="font-semibold">Blue Team · Zeek</h2>
          {evidence?.research ? (
            <div className="mt-2 space-y-1 text-sm">
              <p className="text-emerald-300">Suy luận nghiên cứu · Ngưỡng validation {evidence.research.threshold}</p>
              <p className="text-slate-300">Đã chấm {evidence.research.scored} flow khớp UID · {evidence.research.candidates.length} ứng viên vượt ngưỡng.</p>
              {evidence.research.model_origin === "public_corpus_research_domain_shift" && (
                <p className="rounded border border-amber-700/60 bg-amber-950/30 px-2.5 py-1.5 text-xs text-amber-200">
                  Nguồn model: Corpus công khai Zeek (khác miền với lab VMware — chỉ dùng suy luận nghiên cứu, không khẳng định độ chính xác phát hiện tấn công trên lab).
                </p>
              )}
              {evidence.research.model_origin === "pinned_lab_manifest" && (
                <p className="text-xs text-slate-300">Nguồn model: Manifest lab riêng tư đã ghim SHA-256.</p>
              )}
              {(evidence.zeek_flush_wait_s !== undefined || evidence.research.inference_ms !== undefined || evidence.session_duration_ms !== undefined) && (
                <p className="text-xs text-slate-300">
                  {evidence.zeek_flush_wait_s !== undefined ? `Chờ Zeek flush chuẩn: ${evidence.zeek_flush_wait_s} s` : ""}
                  {evidence.research.inference_ms !== undefined ? ` · Kiểm tra phân hoạch, chấm điểm và xác minh bundle: ${evidence.research.inference_ms} ms` : ""}
                  {evidence.session_duration_ms !== undefined ? ` · Tổng thời gian phiên: ${(evidence.session_duration_ms / 1000).toFixed(1)} s` : ""}
                  {" (không phải độ trễ phát hiện gói tin thời gian thực)"}
                </p>
              )}
              <p className="break-all font-mono text-xs text-slate-400">Model SHA-256 {evidence.research.model_sha256}</p>
              <p className="break-all font-mono text-xs text-slate-400">Report SHA-256 {evidence.research.report_sha256}</p>
            </div>
          ) : (
            <div className="mt-2 space-y-1 text-sm">
              <p className="text-amber-300">{session ? MODEL_STATUS[session.model_status] : "Chưa kiểm tra model Zeek"}</p>
              <p className="text-slate-300">{session?.model_reason ?? "Chưa chấm điểm AI — không đồng nghĩa lưu lượng an toàn."}</p>
              <p className="text-xs text-slate-400">Không dùng mô hình UNSW-NB15 hay ngưỡng giả cho dữ liệu Zeek.</p>
            </div>
          )}
          <p className="mt-2 text-sm text-slate-400">
            {evidence ? evidence.features_per_flow + " đặc trưng Zeek v1 cho mỗi flow khớp UID." : "Chờ snapshot và đối chiếu UID trước khi trích xuất đặc trưng."}
          </p>
        </section>
      </div>

      {session && <VMwareTriage key={session.session_id} session={session} onUpdate={setSession}/>}

      {reportJson !== null && (
        <section className={card}>
          <h2 className="font-semibold">Báo cáo JSON phiên đã xác minh SHA-256</h2>
          <pre className="mt-3 max-h-96 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-200">{reportJson}</pre>
        </section>
      )}

      <section className={card}><h2 className="font-semibold">Nhật ký phiên · UTC</h2>
        {session ? <ol className="mt-3 divide-y divide-slate-800">{session.events.map(e =>
          <li key={e.seq} className="flex flex-wrap gap-x-5 gap-y-1 py-2 text-sm">
            <time className="font-mono text-slate-400" dateTime={e.utc}>{e.utc.slice(0, 19).replace("T", " ")}</time>
            <span>{STAGE[e.stage]}</span>
            <span className="text-slate-400">{e.details.reason ?? stageState[e.details.stage_status ?? ""]}</span>
          </li>)}</ol> : <p className="mt-2 text-sm text-slate-400">Sự kiện xuất hiện khi FastAPI tiếp nhận phiên.</p>}
      </section>

      {evidence && <section className={card}><h2 className="font-semibold">Chứng cứ · {evidence.source} · Zeek {evidence.zeek_version}</h2>
        <p className="my-2 break-all text-sm">{evidence.file} · {evidence.bytes} byte · {evidence.snapshot_flows} flow trong toàn bộ snapshot · {evidence.linked_flows} flow khớp UID</p>
        <p className="break-all font-mono text-xs text-slate-400">SHA-256 {evidence.sha256}</p>
      </section>}
    </div>
  </AppShell>;
}
