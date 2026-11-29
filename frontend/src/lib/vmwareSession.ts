import { API_BASE_URL } from "./api";

export const STATUS = {
  preflight: "Đang kiểm tra", starting: "Đang khởi động", running: "Đang thu thập",
  stopping: "Đang dừng", completed: "Đã hoàn thành", stopped: "Đã dừng", failed: "Thất bại",
} as const;
export type SessionStatus = keyof typeof STATUS;
export const ACTIVE = new Set<SessionStatus>(["preflight", "starting", "running", "stopping"]);
export const STAGE = {
  start: "Bắt đầu kiểm tra", guest: "Đã xác minh SSH và Zeek", preflight: "Kiểm tra điều kiện",
  red: "Kết nối TCP thử nghiệm", zeek: "Snapshot Zeek", blue: "Chấm điểm mô hình",
  audit: "Đối chiếu UID", soc: "Hồ sơ SOC", stop_requested: "Đã nhận lệnh dừng",
  stopped: "Đã dừng", completed: "Hoàn thành phiên", failed: "Phiên thất bại", interrupted: "Backend bị gián đoạn",
  research: "Suy luận nghiên cứu", triage: "Đã mở hồ sơ SOC",
} as const;
type Event = { session_id: string; source: string; seq: number; utc: string; stage: keyof typeof STAGE;
  details: {reason?: string; stage_status?: string; attempted_probes?: number; snapshot_flow_count?: number;
    case_id?: number; index?: number; offline_plan?: {selected: string; seed: number}} };
type Research = {model_sha256: string; manifest_sha256: string; report_sha256: string; threshold: number;
  scored: number; candidates: {index: number; uid: string; probability: number}[]};
export type Session = {
  session_id: string; source: "vmware_session"; status: SessionStatus; events: Event[];
  model_status: "unvalidated" | "research_only"; scored: number; research_candidates: number; analyst_confirmed: number;
  started_at: string; finished_at: string | null;
  evidence: null | {source: "guest_zeek_snapshot"; sha256: string; file: string; bytes: number;
    snapshot_flows: number; linked_flows: number; features_per_flow: number; zeek_version: string; research?: Research | null};
};
export const BASE = API_BASE_URL + "/vmware-sessions";
export async function request(path: string, method = "GET", body?: object): Promise<unknown> {
  const res = await fetch(BASE + path, {method, cache: "no-store", signal: AbortSignal.timeout(10000),
    body: body ? JSON.stringify(body) : undefined,
    headers: method === "POST" ? {"X-DA005-Operator": "1", "Content-Type": "application/json"} : {}});
  if (!res.ok) {
    const body = await res.json().catch(() => null);
    throw new Error(typeof body?.detail === "string" ? body.detail : "FastAPI trả về HTTP " + res.status);
  }
  return res.json();
}
const date = (x: unknown) => typeof x === "string" && /(?:Z|\+00:00)$/.test(x) && Number.isFinite(Date.parse(x));
const count = (x: unknown) => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
function record(x: unknown): x is Record<string, unknown> {
  return typeof x === "object" && x !== null && !Array.isArray(x);
}
export function sessionFrom(value: unknown, id?: string): Session {
  const bad = () => new Error("Dữ liệu không khớp phiên VMware. Đã ẩn bản ghi.");
  if (!record(value) || value.source !== "vmware_session" || typeof value.session_id !== "string"
      || !/^[a-f0-9]{32}$/.test(value.session_id) || (id && value.session_id !== id)
      || typeof value.status !== "string" || !Object.hasOwn(STATUS, value.status) || !date(value.started_at)
      || (ACTIVE.has(value.status as SessionStatus) ? value.finished_at !== null : !date(value.finished_at))
      || !["unvalidated", "research_only"].includes(String(value.model_status))
      || !count(value.scored) || !count(value.research_candidates)
      || value.analyst_confirmed !== 0 || !Array.isArray(value.events) || !value.events.length
      || value.events.length > 64) throw bad();
  for (const [index, e] of value.events.entries()) {
    if (!record(e) || e.source !== value.source || e.session_id !== value.session_id || e.seq !== index + 1
        || !date(e.utc) || typeof e.stage !== "string" || !Object.hasOwn(STAGE, e.stage) || !record(e.details)
        || (e.details.reason !== undefined && typeof e.details.reason !== "string")
        || (e.details.stage_status !== undefined && !["running","completed","skipped"].includes(String(e.details.stage_status)))
        || (e.details.attempted_probes !== undefined && !count(e.details.attempted_probes))
        || (e.details.snapshot_flow_count !== undefined && !count(e.details.snapshot_flow_count))
        || (e.stage === "triage" && (!count(e.details.case_id) || !count(e.details.index) || e.details.verdict !== "Unclassified"))
        || (e.details.offline_plan !== undefined && (!record(e.details.offline_plan) ||
          typeof e.details.offline_plan.selected !== "string" || !count(e.details.offline_plan.seed)))) throw bad();
  }
  const ev = value.evidence;
  if (value.status === "completed") {
    if (!record(ev) || ev.source !== "guest_zeek_snapshot" || typeof ev.sha256 !== "string"
        || !/^[a-f0-9]{64}$/.test(ev.sha256) || !count(ev.bytes) || !count(ev.linked_flows)
        || !count(ev.snapshot_flows) || Number(ev.linked_flows) > Number(ev.snapshot_flows)
        || !ev.linked_flows || ev.features_per_flow !== 9 || typeof ev.file !== "string"
        || typeof ev.zeek_version !== "string") throw bad();
  } else if (ev !== null) throw bad();
  const research = record(ev) && ev.research;
  if (value.model_status === "research_only") {
    if (!record(ev) || !record(research) || research.scored !== ev.linked_flows || research.scored !== value.scored
        || ![research.model_sha256, research.manifest_sha256, research.report_sha256].every(x => typeof x === "string" && /^[a-f0-9]{64}$/.test(x))
        || typeof research.threshold !== "number" || !(research.threshold >= 0 && research.threshold <= 1)
        || !Array.isArray(research.candidates) || research.candidates.length !== value.research_candidates
        || research.candidates.length > Number(value.scored)
        || research.candidates.some(c => !record(c) || !count(c.index) || typeof c.uid !== "string"
          || typeof c.probability !== "number" || !(c.probability >= Number(research.threshold) && c.probability <= 1))) throw bad();
  } else if (research || value.scored !== 0 || value.research_candidates !== 0) throw bad();
  return value as unknown as Session;
}
