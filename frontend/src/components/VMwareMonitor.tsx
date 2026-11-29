"use client";

import { useEffect, useState } from "react";
import { API_BASE_URL } from "@/lib/api";

type Session = {session_id: string; status: string; events: {stage: string}[]};
type Evidence = {
  id: number; uid: string; score: number; candidate: boolean; verdict: string | null;
  event_start: string; sha256: string; source_sha256: string; inference_duration_ns: number;
};
type Report = {
  session: Session; scored: number | null; candidates: number | null; duplicates: number;
  generation_changes_possible_loss: number; records: Evidence[];
  model: null | {origin: string; threshold: number; model_sha256: string};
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

async function request<T>(path: string, method = "GET"): Promise<T> {
  const res = await fetch(base + path, {method, cache: "no-store", signal: AbortSignal.timeout(10000),
    headers: method === "POST" ? {"X-DA005-Operator": "1"} : {}});
  if (!res.ok) throw new Error("FastAPI · HTTP " + res.status);
  return res.json();
}

export function VMwareMonitor() {
  const [report, setReport] = useState<Report | null>(null);
  const [ready, setReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [sync, refresh] = useState(0);
  const [onlyCandidates, filter] = useState(false);
  const [uid, setUid] = useState("");
  const [search, setSearch] = useState("");
  useEffect(() => {
    let closed = false;
    let timer: ReturnType<typeof setTimeout>;
    async function load() {
      try {
        const session = await request<Session | null>("/current");
        let next: Report | null = null;
        if (session) {
          if (!/^[0-9a-f]{32}$/.test(session.session_id)) throw new Error("Mã phiên không hợp lệ.");
          const params = new URLSearchParams({candidates: String(onlyCandidates), latest: "true", uid: search});
          next = await request<Report>("/" + session.session_id + "/report?" + params);
          if (next.session.session_id !== session.session_id || !Array.isArray(next.records)) {
            throw new Error("Báo cáo không khớp phiên.");
          }
        }
        if (!closed) { setReport(next); setReady(true); setError(""); }
      } catch (e) {
        if (!closed) { setError(e instanceof Error ? e.message : "Mất kết nối"); setReady(false); }
      } finally {
        if (!closed) timer = setTimeout(load, 2500);
      }
    }
    void load();
    return () => { closed = true; clearTimeout(timer); };
  }, [sync, onlyCandidates, search]);

  const session = report?.session;
  const path = session ? "/" + session.session_id : "";
  const active = !!session && ["preflight", "starting", "running", "stopping"].includes(session.status);
  const stage = session?.events.at(-1)?.stage;
  async function action(endpoint: string) {
    setBusy(true);
    try { await request(endpoint, "POST"); refresh(n => n + 1); }
    catch (e) { setError(e instanceof Error ? e.message : "Lệnh thất bại"); }
    finally { setBusy(false); }
  }
  async function download() {
    setBusy(true);
    try {
      let index = 0;
      const records: Evidence[] = [];
      let page: Report;
      do {
        page = await request<Report>(path + "/report?after_id=" + index);
        if (page.session.session_id !== session?.session_id || page.records.some(r => r.id <= index)) {
          throw new Error("Phân trang chứng cứ không hợp lệ.");
        }
        records.push(...page.records);
        index = records.at(-1)?.id ?? 0;
      } while (page.records.length === 50);
      if (records.length !== (page.scored ?? 0)) throw new Error("Báo cáo thiếu bản ghi.");
      const url = URL.createObjectURL(new Blob([JSON.stringify({...page, records}, null, 2)], {type: "application/json"}));
      const link = document.createElement("a");
      link.href = url; link.download = "zeek-monitor-" + session?.session_id + ".json"; link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) { setError(e instanceof Error ? e.message : "Không xuất được báo cáo"); }
    finally { setBusy(false); }
  }

  return <section className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/70 p-5">
    <h2 className="text-lg font-semibold">Giám sát liên tục · Zeek conn.log</h2>
    <p role="status">{stage ? stages[stage] ?? stage : ready ? "Chưa có phiên giám sát" : "Đang kết nối FastAPI…"}</p>
    <div className="flex flex-wrap gap-2">
      <button className={button} disabled={!ready || busy || active} onClick={() => void action("")}>Bắt đầu giám sát</button>
      <button className={button} disabled={!active || busy} onClick={() => void action(path + "/stop")}>Dừng giám sát</button>
      {session?.status === "failed" && <button className={button} disabled={busy} onClick={() => void action(path + "/resume")}>Tiếp tục từ checkpoint</button>}
      {session && !active && <button className={button} disabled={busy} onClick={() => void download()}>Tải báo cáo giám sát</button>}
    </div>
    {error && <p role="alert" className="text-amber-300">{error}</p>}
    {report && <div className="space-y-3 text-sm">
      <p>Flow đã chấm {report.scored ?? "—"} · Ứng viên {report.candidates ?? "—"} · Dòng trùng {report.duplicates}</p>
      {report.generation_changes_possible_loss > 0 && <p className="text-amber-300">Đã đổi hoặc cắt log {report.generation_changes_possible_loss} lần. Cần kiểm tra mất bản ghi.</p>}
      {report.model && <p className="break-all">Model nghiên cứu · Ngưỡng {report.model.threshold} · SHA-256 {report.model.model_sha256}
        {report.model.origin === "public_corpus_research_domain_shift" && " · IoT-23 có phân bố khác VMware."}</p>}
      <form className="flex flex-wrap items-center gap-2" onSubmit={e => { e.preventDefault(); setSearch(uid.trim()); }}>
        <label>UID <input value={uid} maxLength={256} onChange={e => setUid(e.target.value)} className="rounded bg-slate-950 px-2 py-1"/></label>
        <button className={button}>Tìm UID</button>
        <label><input type="checkbox" checked={onlyCandidates} onChange={e => filter(e.target.checked)}/> Chỉ ứng viên</label>
      </form>
      {report.records.map(r => <div key={r.id} className="space-y-1 border-t border-slate-800 pt-2">
        <p className="break-all">{r.uid} · {r.event_start} · Điểm {r.score.toFixed(4)} · Suy luận {(r.inference_duration_ns / 1e6).toFixed(3)} ms</p>
        <p className="break-all text-xs">SHA-256 chứng cứ {r.source_sha256}</p>
        {r.candidate && (r.verdict ? <span>Đã ghi triage · {r.verdict}</span> :
          <button className={button} disabled={busy} onClick={() => void action(path + "/candidates/" + r.id + "/review")}>Ghi triage Unclassified</button>)}
      </div>)}
    </div>}
  </section>;
}
