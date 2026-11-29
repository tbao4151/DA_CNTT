import { API_BASE_URL } from "./api";

export const STATUS = {
  preflight: "Đang kiểm tra", starting: "Đang khởi động", running: "Đang thu thập",
  stopping: "Đang dừng", completed: "Đã hoàn thành", stopped: "Đã dừng", failed: "Thất bại",
} as const;
export type SessionStatus = keyof typeof STATUS;
export const ACTIVE = new Set<SessionStatus>(["preflight", "starting", "running", "stopping"]);

export const MODEL_STATUS = {
  not_run: "Chưa chạy",
  unvalidated: "Chưa có model Zeek xác thực",
  missing_model: "Thiếu model hoặc manifest",
  hash_mismatch: "Sai SHA-256 model/manifest",
  schema_mismatch: "Sai schema Zeek v1",
  invalid_model: "Artifact model không hợp lệ",
  library_error: "Lỗi nạp thư viện suy luận",
  scoring_refused: "Từ chối chấm điểm",
  research_only: "Suy luận nghiên cứu (chưa xác nhận)",
} as const;
export type ModelStatus = keyof typeof MODEL_STATUS;

export const STAGE = {
  start: "Bắt đầu kiểm tra", guest: "Đã xác minh SSH và Zeek", preflight: "Kiểm tra điều kiện",
  red: "Kết nối TCP thử nghiệm", zeek: "Snapshot Zeek", blue: "Chấm điểm mô hình",
  audit: "Đối chiếu UID", soc: "Hồ sơ SOC", stop_requested: "Đã nhận lệnh dừng",
  stopped: "Đã dừng", completed: "Hoàn thành phiên", failed: "Phiên thất bại", interrupted: "Backend bị gián đoạn",
  research: "Suy luận nghiên cứu", triage: "Đã mở hồ sơ SOC",
} as const;

type Event = {
  session_id: string; source: string; seq: number; utc: string; stage: keyof typeof STAGE;
  details: {
    reason?: string; stage_status?: string; attempted_probes?: number; snapshot_flow_count?: number;
    scored_flows?: number; research_candidate_count?: number; candidate_matches?: number;
    unmatched_attempts?: number; case_id?: number; index?: number; uid?: string; verdict?: string;
    offline_plan?: {selected: string; seed: number};
  };
};
type Research = {
  model_sha256: string; manifest_sha256: string; report_sha256: string; bundle_sha256?: string;
  threshold: number; scored: number; snapshot_scored?: number;
  inference_ms?: number;
  model_origin?: "public_corpus_research_domain_shift" | "pinned_lab_manifest";
  candidates: {index: number; uid: string; probability: number; alert_ref?: string | null}[];
};
export type Session = {
  session_id: string; source: "vmware_session"; status: SessionStatus; events: Event[];
  model_status: ModelStatus; model_reason?: string | null;
  scored: number; research_candidates: number; analyst_confirmed: number;
  started_at: string; finished_at: string | null;
  evidence: null | {
    source: "guest_zeek_snapshot"; sha256: string; file: string; bytes: number;
    snapshot_flows: number; linked_flows: number; features_per_flow: number; zeek_version: string;
    zeek_flush_wait_s?: number; session_duration_ms?: number;
    model_status?: ModelStatus; model_reason?: string | null; research?: Research | null;
  };
};

export const BASE = API_BASE_URL + "/vmware-sessions";
export async function request(path: string, method = "GET", body?: object): Promise<unknown> {
  const res = await fetch(BASE + path, {
    method, cache: "no-store", signal: AbortSignal.timeout(10000),
    body: body ? JSON.stringify(body) : undefined,
    headers: method === "POST" ? {"X-DA005-Operator": "1", "Content-Type": "application/json"} : {},
  });
  if (!res.ok) {
    const errBody = await res.json().catch(() => null);
    throw new Error(typeof errBody?.detail === "string" ? errBody.detail : "FastAPI trả về HTTP " + res.status);
  }
  return res.json();
}

const date = (x: unknown) => typeof x === "string" && /(?:Z|\+00:00)$/.test(x) && Number.isFinite(Date.parse(x));
const count = (x: unknown) => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
const hex64 = (x: unknown) => typeof x === "string" && /^[a-f0-9]{64}$/.test(x);
function record(x: unknown): x is Record<string, unknown> {
  return typeof x === "object" && x !== null && !Array.isArray(x);
}

export function sessionFrom(value: unknown, id?: string): Session {
  const bad = () => new Error("Dữ liệu không khớp phiên VMware. Đã ẩn bản ghi.");
  if (!record(value) || value.source !== "vmware_session" || typeof value.session_id !== "string"
      || !/^[a-f0-9]{32}$/.test(value.session_id) || (id && value.session_id !== id)
      || typeof value.status !== "string" || !Object.hasOwn(STATUS, value.status) || !date(value.started_at)
      || (ACTIVE.has(value.status as SessionStatus) ? value.finished_at !== null : !date(value.finished_at))
      || typeof value.model_status !== "string" || !Object.hasOwn(MODEL_STATUS, value.model_status)
      || (value.model_reason !== undefined && value.model_reason !== null && typeof value.model_reason !== "string")
      || !count(value.scored) || !count(value.research_candidates) || !count(value.analyst_confirmed)
      || !Array.isArray(value.events) || !value.events.length || value.events.length > 64) {
    throw bad();
  }
  let triageCount = 0;
  for (const [index, e] of value.events.entries()) {
    if (!record(e) || e.source !== value.source || e.session_id !== value.session_id || e.seq !== index + 1
        || !date(e.utc) || typeof e.stage !== "string" || !Object.hasOwn(STAGE, e.stage) || !record(e.details)
        || (e.details.reason !== undefined && typeof e.details.reason !== "string")
        || (e.details.stage_status !== undefined && !["running", "completed", "skipped"].includes(String(e.details.stage_status)))
        || (e.details.attempted_probes !== undefined && !count(e.details.attempted_probes))
        || (e.details.snapshot_flow_count !== undefined && !count(e.details.snapshot_flow_count))
        || (e.details.scored_flows !== undefined && !count(e.details.scored_flows))
        || (e.details.research_candidate_count !== undefined && !count(e.details.research_candidate_count))
        || (e.details.candidate_matches !== undefined && !count(e.details.candidate_matches))
        || (e.details.unmatched_attempts !== undefined && !count(e.details.unmatched_attempts))
        || (e.stage === "triage" && (!count(e.details.case_id) || !count(e.details.index) || e.details.verdict !== "Unclassified"
          || (e.details.uid !== undefined && typeof e.details.uid !== "string")))
        || (e.details.offline_plan !== undefined && (!record(e.details.offline_plan)
          || typeof e.details.offline_plan.selected !== "string" || !count(e.details.offline_plan.seed)))) {
      throw bad();
    }
    if (e.stage === "triage") triageCount += 1;
  }
  const ev = value.evidence;
  if (value.status === "completed") {
    if (!record(ev) || ev.source !== "guest_zeek_snapshot" || !hex64(ev.sha256)
        || !count(ev.bytes) || !count(ev.linked_flows) || !count(ev.snapshot_flows)
        || Number(ev.linked_flows) > Number(ev.snapshot_flows) || !ev.linked_flows
        || ev.features_per_flow !== 9 || typeof ev.file !== "string"
        || typeof ev.zeek_version !== "string"
        || (ev.zeek_flush_wait_s !== undefined && !count(ev.zeek_flush_wait_s))
        || (ev.session_duration_ms !== undefined && (typeof ev.session_duration_ms !== "number" || !Number.isFinite(ev.session_duration_ms) || ev.session_duration_ms < 0))) {
      throw bad();
    }
  } else if (ev !== null) {
    throw bad();
  }
  const research = record(ev) && ev.research;
  if (value.model_status === "research_only") {
    if (!record(ev) || !record(research) || research.scored !== ev.linked_flows || research.scored !== value.scored
        || !hex64(research.model_sha256) || !hex64(research.manifest_sha256) || !hex64(research.report_sha256)
        || (research.bundle_sha256 !== undefined && !hex64(research.bundle_sha256))
        || (research.inference_ms !== undefined && (typeof research.inference_ms !== "number" || !Number.isFinite(research.inference_ms) || research.inference_ms < 0))
        || (research.model_origin !== undefined && research.model_origin !== "public_corpus_research_domain_shift" && research.model_origin !== "pinned_lab_manifest")
        || typeof research.threshold !== "number" || !(research.threshold > 0 && research.threshold < 1)
        || !Array.isArray(research.candidates) || research.candidates.length !== value.research_candidates
        || research.candidates.length > Number(value.scored)
        || Number(value.analyst_confirmed) !== triageCount
        || Number(value.analyst_confirmed) > research.candidates.length
        || research.candidates.some(c => !record(c) || !count(c.index) || typeof c.uid !== "string"
          || typeof c.probability !== "number" || !(c.probability >= Number(research.threshold) && c.probability <= 1)
          || (c.alert_ref !== undefined && c.alert_ref !== null && !hex64(c.alert_ref)))) {
      throw bad();
    }
  } else if (research || value.scored !== 0 || value.research_candidates !== 0 || value.analyst_confirmed !== 0 || triageCount !== 0) {
    throw bad();
  }
  return value as unknown as Session;
}
