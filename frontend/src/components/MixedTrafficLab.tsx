"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import { API_BASE_URL } from "@/lib/api";

type Strategy = "ucb1" | "random";
type ModelId = "v11_7_direct" | "v11_7_two_stage";
type DatasetId =
  | "vmware_benign_plus_public_attack_v11_8"
  | "public_iot23_mixed_v11_8"
  | "vmware_benign_only_v11_8";

type CatalogModel = {
  model_id: ModelId;
  arch: string;
  label: string;
  description: string;
  schema: string;
  feature_count: number;
  selection_locked_winner: boolean;
  artifact_sha256: string | null;
  available: boolean;
  status_reason: string;
};

type CatalogDataset = {
  dataset_id: DatasetId;
  label: string;
  provenance: string;
  supports_post_hoc: boolean;
  not_live_attack_evidence: boolean;
  available: boolean;
  status_reason: string;
};

type Catalog = {
  selection_lock_sha256: string | null;
  corpus_manifest_sha256: string;
  models: CatalogModel[];
  datasets: CatalogDataset[];
};

type MixedEvent = {
  seq: number;
  time: string;
  stage: "red" | "zeek" | "blue" | "soc" | "system";
  message: string;
  details: Record<string, unknown>;
  source: "mixed_traffic_ai_replay";
};

type MixedRecord = {
  id: number;
  uid: string;
  event_start: string;
  score: number;
  candidate: boolean;
  predicted_binary_class?: string;
  predicted_category?: string;
  conditional_category_score?: number | null;
  unknown?: boolean;
  correlation_group?: string;
  inference_duration_ms?: number;
  sha256: string;
  source_sha256: string;
  verdict: string | null;
};

type CorrelationGroup = {
  group: string;
  count: number;
  max_score: number;
};

type PostHocClassRow = {
  precision: number;
  recall: number;
  f1: number;
  support: number;
};

type MixedSession = {
  session_id: string;
  status: "running" | "completed" | "stopped" | "failed";
  mode: "mixed_traffic_ai_replay";
  model_id: ModelId;
  dataset_id: DatasetId;
  strategy: Strategy;
  seed: number;
  rounds: number;
  current_round: number;
  started_at: string;
  finished_at: string | null;
  event_count: number;
  events: MixedEvent[];
  provenance: {
    mode_label: string;
    dataset_label: string;
    dataset_provenance: string;
    not_live_attack_evidence: boolean;
    network_flows_observed: number;
    red_team_label_isolated_from_blue: boolean;
    real_model_inference: boolean;
    model_version: string;
    selection_lock_sha256: string;
  };
  operational_summary: {
    total_flows: number;
    normal_count: number;
    suspicious_count: number;
    candidate_count: number;
    unknown_count: number;
    reviewed_total: number;
    duplicates: number;
    predicted_categories: Record<string, number>;
    correlation_groups: CorrelationGroup[];
    latency_summary: {
      sample_count: number;
      median_inference_ms: number | null;
      max_inference_ms: number | null;
      median_observed_to_issued_ms: number | null;
      excludes_independent_attack_event_clock: boolean;
    } | null;
    model: {
      model_sha256: string;
      model_version?: string;
      threshold: number;
      architecture?: string;
      feature_count?: number;
      selection_sha256?: string;
    } | null;
    model_label: string;
    selection_lock_sha256: string | null;
    journal_integrity: string;
    max_batch_online_difference: number | null;
  };
  records: MixedRecord[];
  post_hoc_evaluation: {
    provenance_warning: string;
    total: number;
    benign_support: number;
    attack_support: number;
    benign_fp: number;
    benign_fpr: number | null;
    attack_tp: number;
    attack_recall: number | null;
    macro_f1_present_classes: number | null;
    weighted_f1: number | null;
    per_class: Record<string, PostHocClassRow>;
    true_counts: Record<string, number>;
    pred_counts: Record<string, number>;
  } | null;
};

async function mixedApi<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(API_BASE_URL + path, { cache: "no-store", ...init });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(typeof body.detail === "string" ? body.detail : `HTTP ${response.status}`);
  }
  return (await response.json()) as T;
}

const STAGE_LABELS: Record<MixedEvent["stage"], { label: string; color: string }> = {
  red: { label: "Red Team · Policy", color: "text-rose-300" },
  zeek: { label: "Zeek · Clean Reader", color: "text-amber-300" },
  blue: { label: "Blue Team · V11-7 AI", color: "text-blue-300" },
  soc: { label: "SOC · SQLite Journal", color: "text-emerald-300" },
  system: { label: "System", color: "text-slate-300" },
};

function fmtTime(value: string): string {
  const dt = new Date(value);
  return Number.isNaN(dt.getTime()) ? value : dt.toLocaleTimeString("vi-VN");
}

export function MixedTrafficLab({ onSwitchToSynthetic }: { onSwitchToSynthetic: () => void }) {
  const [catalog, setCatalog] = useState<Catalog | null>(null);
  const [catalogError, setCatalogError] = useState<string | null>(null);
  const [modelId, setModelId] = useState<ModelId>("v11_7_direct");
  const [datasetId, setDatasetId] = useState<DatasetId>("vmware_benign_plus_public_attack_v11_8");
  const [strategy, setStrategy] = useState<Strategy>("ucb1");
  const [seed, setSeed] = useState<number>(42);
  const [rounds, setRounds] = useState<number>(6);

  const [session, setSession] = useState<MixedSession | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [onlyCandidates, setOnlyCandidates] = useState(false);
  const [groupFilter, setGroupFilter] = useState("");
  const [restoring, setRestoring] = useState(true);

  useEffect(() => {
    const controller = new AbortController();
    const restore = async () => {
      try {
        const sid = window.sessionStorage.getItem("da005.mixedSession");
        if (sid && /^[a-f0-9]{32}$/.test(sid)) {
          const saved = await mixedApi<MixedSession>("/mixed-ai-sessions/" + sid, { signal: controller.signal });
          if (!controller.signal.aborted) setSession(saved);
        }
      } catch (err) {
        if (!controller.signal.aborted) setError(err instanceof Error ? err.message : "Không thể khôi phục phiên.");
      } finally {
        if (!controller.signal.aborted) setRestoring(false);
      }
    };
    void restore();
    return () => controller.abort();
  }, []);

  useEffect(() => {
    mixedApi<Catalog>("/mixed-ai-sessions/catalog")
      .then((data) => {
        setCatalog(data);
        const firstReadyModel = data.models.find((m) => m.available)?.model_id;
        const firstReadyDataset = data.datasets.find((d) => d.available)?.dataset_id;
        if (firstReadyModel) setModelId(firstReadyModel);
        if (firstReadyDataset) setDatasetId(firstReadyDataset);
      })
      .catch((err) => setCatalogError(err instanceof Error ? err.message : "Không tải được catalog V11-7"));
  }, []);

  const refresh = useCallback(async (sid: string) => {
    const next = await mixedApi<MixedSession>("/mixed-ai-sessions/" + encodeURIComponent(sid));
    setSession(current => current?.session_id === sid && current.status === "running" ? next : current);
  }, []);

  useEffect(() => {
    if (!session?.session_id || session.status !== "running") return;
    const sid = session.session_id;
    let active = true;
    const source = new EventSource(API_BASE_URL + "/mixed-ai-sessions/" + encodeURIComponent(sid) + "/events");
    source.addEventListener("progress", () => {
      if (active) void refresh(sid).catch(() => undefined);
    });
    source.addEventListener("complete", () => {
      source.close();
      if (active) void refresh(sid).catch((e) => setError(e instanceof Error ? e.message : "Lỗi cập nhật"));
    });
    const timer = window.setInterval(() => {
      if (active) void refresh(sid).catch((e) => setError(e instanceof Error ? e.message : "Mất kết nối phiên"));
    }, 900);
    return () => {
      active = false;
      source.close();
      window.clearInterval(timer);
    };
  }, [session?.session_id, session?.status, refresh]);

  const selectedModel = catalog?.models.find((m) => m.model_id === modelId);
  const selectedDataset = catalog?.datasets.find((d) => d.dataset_id === datasetId);
  const canStart = Boolean(selectedModel?.available && selectedDataset?.available) && session?.status !== "running" && !busy && !restoring;

  const start = async () => {
    setBusy(true);
    setError(null);
    setGroupFilter("");
    try {
      const started = await mixedApi<MixedSession>("/mixed-ai-sessions", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: "mixed_traffic_ai_replay",
          model_id: modelId,
          dataset_id: datasetId,
          strategy,
          seed: Math.max(0, Math.min(100000, seed)),
          rounds,
        }),
      });
      setSession(started);
      try {
        window.sessionStorage.setItem("da005.mixedSession", started.session_id);
      } catch {
        setError("Trình duyệt không cho lưu mã phiên để khôi phục sau khi tải lại.");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Không thể khởi chạy Mixed-Traffic AI.");
    } finally {
      setBusy(false);
    }
  };

  const stop = async () => {
    if (!session) return;
    setBusy(true);
    try {
      setSession(await mixedApi<MixedSession>(`/mixed-ai-sessions/${encodeURIComponent(session.session_id)}/stop`, { method: "POST" }));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Không thể dừng phiên.");
    } finally {
      setBusy(false);
    }
  };

  const triage = async (recordId: number) => {
    if (!session) return;
    setBusy(true);
    setError(null);
    try {
      setSession(
        await mixedApi<MixedSession>(
          `/mixed-ai-sessions/${encodeURIComponent(session.session_id)}/records/${recordId}/review`,
          { method: "POST" }
        )
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Không thể ghi triage Unclassified.");
    } finally {
      setBusy(false);
    }
  };

  const downloadReport = async () => {
    if (!session) return;
    setBusy(true);
    setError(null);
    try {
      const report = await mixedApi<MixedSession & { report_kind: string }>(
        `/mixed-ai-sessions/${encodeURIComponent(session.session_id)}/report`
      );
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `DA005_mixed_ai_${session.model_id}_${session.session_id.slice(0, 8)}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Không thể xuất báo cáo JSON.");
    } finally {
      setBusy(false);
    }
  };

  const summary = session?.operational_summary;
  const visibleRecords = useMemo(() => {
    const rows = session?.records ?? [];
    return rows.filter((r) => {
      if (onlyCandidates && !r.candidate) return false;
      if (groupFilter && r.correlation_group !== groupFilter) return false;
      return true;
    });
  }, [session?.records, onlyCandidates, groupFilter]);

  const latestRed = [...(session?.events ?? [])].reverse().find((e) => e.stage === "red");

  return (
    <div className="space-y-5">
      <section className="rounded-xl border border-cyan-700/60 bg-cyan-950/30 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-sm font-semibold text-cyan-200">
            V12 MIXED-TRAFFIC AI EVALUATION · SUY LUẬN MODEL V11-7 THẬT TRÊN REPLAY CÓ PROVENANCE
          </p>
          <span className="rounded border border-cyan-700/70 bg-slate-950/70 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
            OFFLINE REPLAY · NOT LIVE ATTACK
          </span>
        </div>
        <p className="mt-2 text-xs leading-6 text-slate-200">
          Red Team chọn kịch bản vô hại bằng UCB1 hoặc Seeded Random và chỉ ghi dòng Zeek conn.log sạch (không gửi nhãn sang Blue Team).
          Blue Team nạp artifact V11-7 (.skops) đã ghim SHA-256, chạy suy luận đa lớp thật vào SQLite Journal và xuất chứng cứ SOC.
          Để giám sát lưu lượng thật VMware Host-only, mở <span className="font-mono text-emerald-300">/vmware-session</span>.
        </p>
      </section>

      {catalogError && (
        <div role="alert" className="rounded-lg border border-amber-700 bg-amber-950/40 p-3 text-xs text-amber-200">
          Không tải được cấu hình V11-7 ({catalogError}). Có thể chuyển sang chế độ Synthetic Replay dự phòng.
        </div>
      )}

      {catalog && (!catalog.models.some((m) => m.available) || !catalog.datasets.some((d) => d.available)) && (
        <div role="alert" className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-700 bg-amber-950/40 p-3 text-xs text-amber-200">
          <span>Thiếu artifact hoặc dữ liệu replay V11-7 ngoài Git (chế độ clean source fail-closed). Dùng Synthetic Replay V10 làm dự phòng.</span>
          <button
            type="button"
            onClick={onSwitchToSynthetic}
            className="rounded border border-amber-500 px-3 py-1 font-semibold text-amber-100 hover:bg-amber-900/50"
          >
            Mở Synthetic Replay dự phòng
          </button>
        </div>
      )}

      <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-5">
          <label className="block text-xs text-slate-300 lg:col-span-2">
            Nguồn replay có provenance
            <select
              aria-label="Nguồn replay"
              value={datasetId}
              onChange={(e) => setDatasetId(e.target.value as DatasetId)}
              disabled={session?.status === "running"}
              className="mt-1 block w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            >
              {(catalog?.datasets ?? []).map((ds) => (
                <option key={ds.dataset_id} value={ds.dataset_id} disabled={!ds.available}>
                  {ds.label} {!ds.available ? "(Unavailable)" : ""}
                </option>
              ))}
            </select>
          </label>

          <label className="block text-xs text-slate-300 lg:col-span-2">
            Blue Team Model (V11-7 opt-in)
            <select
              aria-label="Blue Team Model"
              value={modelId}
              onChange={(e) => setModelId(e.target.value as ModelId)}
              disabled={session?.status === "running"}
              className="mt-1 block w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            >
              {(catalog?.models ?? []).map((m) => (
                <option key={m.model_id} value={m.model_id} disabled={!m.available}>
                  {m.label} {!m.available ? "(Unavailable)" : ""}
                </option>
              ))}
            </select>
          </label>

          <label className="block text-xs text-slate-300">
            Chiến lược Red Team
            <select
              aria-label="Chiến lược Red Team"
              value={strategy}
              onChange={(e) => setStrategy(e.target.value as Strategy)}
              disabled={session?.status === "running"}
              className="mt-1 block w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            >
              <option value="ucb1">UCB1 (Adaptive Policy)</option>
              <option value="random">Seeded Random</option>
            </select>
          </label>
        </div>

        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="flex flex-wrap items-end gap-3">
            <label className="block text-xs text-slate-300">
              Seed
              <input
                type="number"
                min={0}
                max={100000}
                value={seed}
                onChange={(e) => setSeed(Number(e.target.value))}
                disabled={session?.status === "running"}
                className="mt-1 block w-28 rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-sm text-white"
              />
            </label>
            <label className="block text-xs text-slate-300">
              Số vòng (1–12)
              <select
                aria-label="Số vòng Mixed AI"
                value={rounds}
                onChange={(e) => setRounds(Number(e.target.value))}
                disabled={session?.status === "running"}
                className="mt-1 block w-24 rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-sm text-white"
              >
                {[2, 4, 6, 8, 10, 12].map((v) => (
                  <option key={v} value={v}>{v}</option>
                ))}
              </select>
            </label>
          </div>

          <div className="flex flex-wrap gap-2">
            {session?.status === "running" ? (
              <button
                type="button"
                onClick={() => void stop()}
                disabled={busy}
                className="rounded-lg bg-red-700 px-4 py-2 text-sm font-semibold text-white hover:bg-red-600 disabled:opacity-50"
              >
                Dừng phiên Mixed-AI
              </button>
            ) : (
              <button
                type="button"
                onClick={() => void start()}
                disabled={!canStart}
                className="rounded-lg bg-cyan-600 px-4 py-2 text-sm font-semibold text-white hover:bg-cyan-500 disabled:opacity-40"
              >
                {busy ? "Đang khởi tạo..." : "Bắt đầu Mixed-Traffic AI"}
              </button>
            )}
            {session && (
              <button
                type="button"
                onClick={() => void downloadReport()}
                disabled={busy}
                className="rounded-lg border border-slate-600 px-4 py-2 text-sm font-semibold text-slate-100 hover:bg-slate-800 disabled:opacity-50"
              >
                Xuất báo cáo & chứng cứ JSON
              </button>
            )}
          </div>
        </div>

        {selectedModel && (
          <p className="font-mono text-[11px] text-slate-400">
            Model pin: {selectedModel.label} · SHA {selectedModel.artifact_sha256?.slice(0, 12) ?? "—"} · Lock {catalog?.selection_lock_sha256?.slice(0, 12) ?? "—"} · {selectedModel.status_reason}
          </p>
        )}
      </section>

      {error && <div role="alert" className="rounded-lg border border-red-700 bg-red-950/40 p-3 text-sm text-red-200">{error}</div>}

      {session && summary && (
        <>
          <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-6">
            {[
              ["Trạng thái", `${session.status} (${session.current_round}/${session.rounds})`],
              ["Tổng flow đã chấm", String(summary.total_flows)],
              ["Normal / Suspicious", `${summary.normal_count} / ${summary.suspicious_count}`],
              ["Ứng viên / Unknown", `${summary.candidate_count} / ${summary.unknown_count}`],
              ["Độ trễ trung vị AI", summary.latency_summary?.median_inference_ms != null ? `${summary.latency_summary.median_inference_ms.toFixed(3)} ms` : "—"],
              ["Toàn vẹn / Parity", `${summary.journal_integrity} · diff ${summary.max_batch_online_difference != null ? summary.max_batch_online_difference.toFixed(1) : "—"}`],
            ].map(([label, val]) => (
              <div key={label} className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
                <p className="text-[11px] text-slate-400">{label}</p>
                <p className="mt-1.5 break-all font-mono text-sm font-semibold text-slate-100">{val}</p>
              </div>
            ))}
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <section className="rounded-xl border border-rose-800/60 bg-rose-950/20 p-4">
              <h3 className="text-xs font-bold uppercase tracking-wide text-rose-300">Red Team Policy ({session.strategy.toUpperCase()})</h3>
              <p className="mt-1 text-xs text-slate-400">Chỉ phản hồi nhị phân true/false từ cảnh báo Blue Team; không chèn nhãn vào log.</p>
              <p className="mt-3 text-sm text-slate-100">{String(latestRed?.details.scenario_title ?? "Đang chờ chọn kịch bản...")}</p>
              <p className="mt-1 text-xs text-slate-400">{String(latestRed?.details.rationale ?? "")}</p>
            </section>

            <section className="rounded-xl border border-blue-800/60 bg-blue-950/20 p-4">
              <h3 className="text-xs font-bold uppercase tracking-wide text-blue-300">Blue Team V11-7 · Phân bố nhóm dự đoán</h3>
              <p className="mt-1 font-mono text-[11px] text-slate-400">
                {summary.model?.model_version ?? "DA005-V11.7"} · Kiến trúc {summary.model?.architecture ?? selectedModel?.arch} · {summary.model?.feature_count ?? selectedModel?.feature_count} đặc trưng · Ngưỡng {summary.model?.threshold ?? "—"}
              </p>
              <div className="mt-3 flex flex-wrap gap-2">
                {Object.entries(summary.predicted_categories).map(([cat, count]) => (
                  <span key={cat} className="rounded border border-slate-700 bg-slate-950/70 px-2.5 py-1 font-mono text-xs text-slate-200">
                    {cat}: {count}
                  </span>
                ))}
              </div>
            </section>
          </div>

          <section className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-100">SOC Alert Investigation & Triage (SQLite Journal thật)</h3>
              <div className="flex flex-wrap items-center gap-3 text-xs">
                <span className="text-slate-400">Đã triage thủ công: <strong className="text-emerald-300">{summary.reviewed_total}</strong></span>
                <label className="flex items-center gap-1.5 text-slate-300">
                  <input type="checkbox" checked={onlyCandidates} onChange={(e) => setOnlyCandidates(e.target.checked)} />
                  Chỉ ứng viên
                </label>
              </div>
            </div>

            {summary.correlation_groups.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                <span className="text-slate-400">Cụm tương quan:</span>
                {summary.correlation_groups.map((g) => (
                  <button
                    key={g.group}
                    type="button"
                    onClick={() => setGroupFilter((cur) => (cur === g.group ? "" : g.group))}
                    className={`rounded border px-2 py-0.5 font-mono ${groupFilter === g.group ? "border-cyan-500 bg-cyan-950 text-cyan-200" : "border-slate-700 bg-slate-950 text-slate-300"}`}
                  >
                    {g.group.slice(0, 8)} · {g.count} · max {g.max_score.toFixed(2)}
                  </button>
                ))}
              </div>
            )}

            <div className="max-h-96 space-y-2 overflow-y-auto">
              {visibleRecords.map((r) => (
                <div key={r.id} className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`rounded px-1.5 py-0.5 font-semibold ${r.candidate ? "bg-amber-900/60 text-amber-200" : "bg-slate-800 text-slate-300"}`}>
                        {r.candidate ? "Ứng viên" : "Dưới ngưỡng"}
                      </span>
                      <span className={`rounded border px-1.5 py-0.5 font-mono ${r.predicted_binary_class === "Suspicious" ? "border-amber-700 text-amber-200" : "border-emerald-800 text-emerald-300"}`}>
                        {r.predicted_binary_class ?? (r.candidate ? "Suspicious" : "Normal")}
                      </span>
                      {r.unknown && (
                        <span className="rounded border border-fuchsia-700 bg-fuchsia-950/40 px-1.5 py-0.5 font-mono text-fuchsia-200">
                          Unknown/Unclassified
                        </span>
                      )}
                      <span className="font-mono text-slate-200">{r.uid}</span>
                      <span className="text-slate-400">Điểm {r.score.toFixed(4)}</span>
                      {typeof r.conditional_category_score === "number" && (
                        <span className="text-slate-400">Phân nhóm {r.conditional_category_score.toFixed(4)}</span>
                      )}
                    </div>
                    {r.candidate && (
                      r.verdict ? (
                        <span className="text-emerald-300">Đã ghi triage thủ công · {r.verdict}</span>
                      ) : (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void triage(r.id)}
                          className="rounded border border-slate-600 px-2.5 py-1 text-slate-200 hover:border-slate-300 disabled:opacity-40"
                        >
                          Ghi triage Unclassified
                        </button>
                      )
                    )}
                  </div>
                  <p className="mt-1.5 break-all font-mono text-[11px] text-slate-400">
                    Dự đoán: <strong className="text-slate-200">{r.predicted_category}</strong> · Cụm {r.correlation_group?.slice(0, 8)} · Suy luận {r.inference_duration_ms?.toFixed(3)} ms · SHA {r.sha256.slice(0, 16)}…
                  </p>
                </div>
              ))}
            </div>
          </section>

          {session.post_hoc_evaluation && (
            <section className="space-y-3 rounded-xl border border-emerald-800/60 bg-emerald-950/20 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-emerald-200">Hậu kiểm Ground Truth sau phiên (Post-Hoc Evaluation)</h3>
                <span className="rounded border border-amber-700/70 bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-amber-200">
                  {session.post_hoc_evaluation.provenance_warning}
                </span>
              </div>
              <div className="grid gap-2 sm:grid-cols-5 font-mono text-xs">
                <div className="rounded bg-slate-950/60 p-2.5">Benign Support/FP: {session.post_hoc_evaluation.benign_support} / {session.post_hoc_evaluation.benign_fp}</div>
                <div className="rounded bg-slate-950/60 p-2.5">Benign FPR: {session.post_hoc_evaluation.benign_fpr != null ? session.post_hoc_evaluation.benign_fpr.toFixed(4) : "—"}</div>
                <div className="rounded bg-slate-950/60 p-2.5">Attack Recall: {session.post_hoc_evaluation.attack_recall != null ? session.post_hoc_evaluation.attack_recall.toFixed(4) : "—"}</div>
                <div className="rounded bg-slate-950/60 p-2.5">Macro F1 (lớp có mẫu): {session.post_hoc_evaluation.macro_f1_present_classes != null ? session.post_hoc_evaluation.macro_f1_present_classes.toFixed(4) : "—"}</div>
                <div className="rounded bg-slate-950/60 p-2.5">Weighted F1: {session.post_hoc_evaluation.weighted_f1 != null ? session.post_hoc_evaluation.weighted_f1.toFixed(4) : "—"}</div>
              </div>
              <div className="overflow-x-auto rounded-lg border border-slate-800">
                <table className="w-full border-collapse text-left text-xs">
                  <thead className="bg-slate-950 text-[11px] uppercase text-slate-400">
                    <tr>
                      <th className="px-3 py-2">Lớp</th>
                      <th className="px-3 py-2">Precision</th>
                      <th className="px-3 py-2">Recall</th>
                      <th className="px-3 py-2">F1</th>
                      <th className="px-3 py-2">Support</th>
                    </tr>
                  </thead>
                  <tbody>
                    {Object.entries(session.post_hoc_evaluation.per_class).map(([cls, m]) => (
                      <tr key={cls} className="border-t border-slate-800/80 font-mono text-slate-200">
                        <td className="px-3 py-1.5">{cls}</td>
                        <td className="px-3 py-1.5">{m.precision.toFixed(4)}</td>
                        <td className="px-3 py-1.5">{m.recall.toFixed(4)}</td>
                        <td className="px-3 py-1.5">{m.f1.toFixed(4)}</td>
                        <td className="px-3 py-1.5">{m.support}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <h3 className="text-sm font-semibold text-slate-100">Timeline sự kiện Red Team → Zeek → Blue Team → SOC</h3>
            <div className="mt-3 max-h-64 space-y-2 overflow-y-auto">
              {session.events.map((ev) => {
                const st = STAGE_LABELS[ev.stage];
                return (
                  <article key={ev.seq} className="grid gap-2 rounded-lg border border-slate-800 bg-slate-950/50 p-2.5 text-xs sm:grid-cols-[84px_165px_1fr]">
                    <time className="font-mono text-slate-400">{fmtTime(ev.time)}</time>
                    <span className={`font-semibold ${st.color}`}>{st.label}</span>
                    <p className="text-slate-200">{ev.message}</p>
                  </article>
                );
              })}
            </div>
          </section>
        </>
      )}
    </div>
  );
}
