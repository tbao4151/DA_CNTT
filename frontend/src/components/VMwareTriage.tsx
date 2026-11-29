"use client";

import { useState } from "react";
import { request, sessionFrom, type Session } from "@/lib/vmwareSession";

export function VMwareTriage({session, onUpdate}: {session: Session; onUpdate: (s: Session) => void}) {
  const [checks, setChecks] = useState([false, false, false]);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const research = session.evidence?.research;
  if (!research?.candidates.length) return null;
  const labels = ["Tôi đã kiểm tra nguồn thu được phép.", "Đây là capture mới ngoài các tập huấn luyện và đánh giá.",
    "Tôi yêu cầu mở hồ sơ Unclassified để điều tra."];
  async function openCase(index: number) {
    setSaving(true); setError("");
    try {
      const result = await request("/" + session.session_id + "/candidates/" + index + "/case", "POST",
        {authorized: checks[0], new_capture: checks[1], analyst_confirmed: checks[2]});
      onUpdate(sessionFrom(result, session.session_id)); setChecks([false, false, false]);
    } catch (e) { setError(e instanceof Error ? e.message : "Không lưu được hồ sơ."); }
    finally { setSaving(false); }
  }
  return <section className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/70 p-5">
    <h2 className="font-semibold">Triage ứng viên nghiên cứu</h2>
    <fieldset className="space-y-2"><legend className="mb-2 text-sm text-slate-400">Xác nhận của analyst</legend>
      {labels.map((label, i) => <label key={label} className="flex items-start gap-2 text-sm">
        <input type="checkbox" checked={checks[i]} onChange={e => setChecks(prev => prev.map((v,j) => j === i ? e.target.checked : v))}/>{label}</label>)}
    </fieldset>
    {research.candidates.map(c => {
      const existing = session.events.find(e => e.stage === "triage" && e.details.index === c.index);
      return <div key={c.uid} className="flex flex-wrap items-center gap-3 border-t border-slate-800 pt-3 text-sm">
        <span className="break-all font-mono">{c.uid}</span><span>Điểm {c.probability.toFixed(3)}</span>
        {existing ? <span>Hồ sơ #{existing.details.case_id} · Unclassified</span> :
          c.index >= 500 ? <span>Vượt giới hạn 500 dòng của công cụ triage.</span> :
          <button disabled={saving || !checks.every(Boolean)} className="rounded border px-3 py-1 disabled:opacity-40"
            onClick={() => void openCase(c.index)}>Mở hồ sơ</button>}
      </div>;
    })}
    {error && <p role="alert" className="text-amber-300">{error}</p>}
  </section>;
}
