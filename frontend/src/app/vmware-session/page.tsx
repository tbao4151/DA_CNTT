"use client";

import { useCallback, useEffect, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { VMwareTriage } from "@/components/VMwareTriage";
import { ACTIVE, BASE, request, sessionFrom, STAGE, STATUS, type Session } from "@/lib/vmwareSession";

const button = "rounded-md border border-slate-600 px-4 py-2 text-sm font-semibold disabled:opacity-40 hover:enabled:border-slate-300";
const card = "min-w-0 rounded-xl border border-slate-800 bg-slate-900/70 p-5";
const stageState: Record<string, string> = {running: "Đang chạy", completed: "Hoàn thành", skipped: "Bỏ qua"};
const message = (e: unknown) => e instanceof Error ? e.message : "Không kết nối được FastAPI.";

export default function VMwareSessionPage() {
  const [session, setSession] = useState<Session | null>(null);
  const [selected, select] = useState<string | null>(null);
  const [ready, setReady] = useState(false);
  const [note, setNote] = useState("Đang kiểm tra FastAPI…");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [retry, setRetry] = useState(0);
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
    if (start) { setSession(null); select(null); }
    try {
      apply(await request(start ? "" : "/" + selected + "/stop", "POST"), start ? undefined : selected!);
    } catch (e) {
      setError(message(e));
      try { const current = await request("/current"); if (current) apply(current); } catch { /* Keep control available during disconnect. */ }
    } finally { setBusy(false); }
  }
  async function download() {
    if (!selected) return;
    try {
      const report = sessionFrom(await request("/" + selected + "/report"), selected);
      const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], {type: "application/json"}));
      const link = document.createElement("a");
      link.href = url; link.download = "DA005-session-" + selected + ".json"; link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) { setError(message(e)); }
  }
  const evidence = session?.evidence;
  const attempted = session?.events.find(e => e.details.attempted_probes !== undefined)?.details.attempted_probes;
  const plan = session?.events.find(e => e.stage === "guest")?.details.offline_plan;
  return <AppShell title="Phiên thu thập Zeek" breadcrumb="Sentinel Lab / VMware" provenanceTag={evidence ? "LIVE CAPTURE · SNAPSHOT" : "VMWARE · HOST-ONLY"}>
    <div className="space-y-4">
      <section className={card}>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div><h2 className="text-lg font-semibold">{session ? STATUS[session.status] : "Chưa có phiên hiển thị"}</h2>
            <p className="mt-1 max-w-2xl text-sm text-slate-300">{note}</p>
            {session && <p className="mt-2 break-all font-mono text-xs text-slate-400">ID {session.session_id}</p>}</div>
          <div className="flex flex-wrap gap-2">
            <button className={button + " bg-blue-700 text-white"} disabled={!ready || busy || active} onClick={() => void control(true)}>Bắt đầu phiên</button>
            <button className={button} disabled={!active || busy || session?.status === "stopping"} onClick={() => void control(false)}>Dừng phiên</button>
            <button className={button} disabled={!session || active} onClick={() => void download()}>Tải báo cáo JSON</button>
            {!ready && <button className={button} onClick={() => setRetry(n => n + 1)}>Kiểm tra lại</button>}
          </div>
        </div>
        {error && <p role="alert" className="mt-3 text-sm text-amber-300">{error}</p>}
      </section>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {Object.entries({"Flow khớp UID": evidence?.linked_flows, "Flow đã chấm điểm": session?.scored,
          "Ứng viên nghiên cứu": session?.research_candidates, "Analyst xác nhận": session?.analyst_confirmed}).map(([label, value]) =>
          <div className={card} key={label}><p className="text-xs text-slate-400">{label}</p><p className="mt-1 text-2xl font-semibold tabular-nums">{value ?? "—"}</p></div>)}
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <section className={card}><h2 className="font-semibold">Kịch bản kiểm thử</h2>
          <p className="mt-2 text-sm text-slate-300">Hồ sơ vận hành chọn kết nối TCP tới dịch vụ SSH của Ubuntu. Tối đa hai lượt mỗi phiên.</p>
          {plan && <p className="mt-2 text-sm text-slate-400">UCB1 đề xuất ngoại tuyến {plan.selected}. Seed {plan.seed}, chưa có phản hồi.</p>}
          <p className="mt-2 text-sm text-slate-400">Lượt đã thực hiện · {attempted ?? "—"}</p></section>
        <section className={card}><h2 className="font-semibold">Blue Team · Zeek</h2>
          <p className="mt-2 text-sm text-amber-300">{evidence?.research ? "Research candidate · Ngưỡng validation " + evidence.research.threshold : "Chưa có model Zeek được xác thực."}</p>
          <p className="mt-2 text-sm text-slate-400">{evidence ? evidence.features_per_flow + " đặc trưng cho mỗi flow khớp UID." : "Chờ snapshot và đối chiếu UID trước khi trích xuất đặc trưng."}</p></section>
      </div>
      {session && <VMwareTriage key={session.session_id} session={session} onUpdate={setSession}/>}
      <section className={card}><h2 className="font-semibold">Nhật ký phiên · UTC</h2>
        {session ? <ol className="mt-3 divide-y divide-slate-800">{session.events.map(e =>
          <li key={e.seq} className="flex flex-wrap gap-x-5 gap-y-1 py-2 text-sm">
            <time className="font-mono text-slate-400" dateTime={e.utc}>{e.utc.slice(0,19).replace("T", " ")}</time>
            <span>{STAGE[e.stage]}</span><span className="text-slate-400">{e.details.reason ?? stageState[e.details.stage_status ?? ""]}</span>
          </li>)}</ol> : <p className="mt-2 text-sm text-slate-400">Sự kiện xuất hiện khi FastAPI tiếp nhận phiên.</p>}
      </section>
      {evidence && <section className={card}><h2 className="font-semibold">Chứng cứ · Zeek {evidence.zeek_version}</h2>
        <p className="my-2 break-all text-sm">{evidence.file} · {evidence.bytes} byte · {evidence.snapshot_flows} flow trong toàn bộ snapshot</p>
        <p className="break-all font-mono text-xs text-slate-400">SHA-256 {evidence.sha256}</p></section>}
    </div>
  </AppShell>;
}
