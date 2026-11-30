"""Build the verified DA005 V12 GVHD delivery bundle without mutating V10 artifacts."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor


DEFAULT_REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_V10_DOCX = Path(
    r"C:\Users\tbao4\Downloads\DA005_V10_GVHD\Bao-cao\DA005_Bao_cao_V9-3_GVHD.docx"
)
DEFAULT_V10_ZIP = Path(r"C:\Users\tbao4\Downloads\DA005_V10_GVHD.zip")
DEFAULT_STAGING_DIR = Path(r"E:\DA005_Private\v12-delivery\DA005_V12_GVHD")
DEFAULT_ZIP_OUT = Path(r"C:\Users\tbao4\Downloads\DA005_V12_GVHD.zip")
DEFAULT_CHROME_EXE = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")

EXCLUDED_RAW_PATHS = {
    "data/raw/unsw_nb15/UNSW_NB15_training-set.csv",
    "data/raw/unsw_nb15/UNSW_NB15_testing-set.csv",
    "data/raw/ctu13_scenario_07/capture20110816-2.binetflow",
}

FORBIDDEN_ARCHIVE_PATTERNS = (
    ".venv/",
    "node_modules/",
    ".next/",
    ".sqlite3",
    ".skops",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def fmt_num(val: Any, digits: int = 4) -> str:
    if val is None:
        return "--"
    if isinstance(val, int):
        return f"{val:,}".replace(",", ".")
    if isinstance(val, float):
        return f"{val:.{digits}f}".replace(".", ",")
    return str(val)


def fmt_int(val: Any) -> str:
    return f"{int(val):,}".replace(",", ".")


def _set_cell_shading(cell: Any, fill_hex: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill_hex)
    tc_pr.append(shd)


def _add_styled_table(
    doc: Document, headers: list[str], rows: list[list[str]], font_size: int = 9
) -> None:
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.style = "Table Grid"
    hdr_cells = table.rows[0].cells
    for idx, text in enumerate(headers):
        cell = hdr_cells[idx]
        cell.text = ""
        run = cell.paragraphs[0].add_run(text)
        run.bold = True
        run.font.size = Pt(font_size)
        run.font.color.rgb = RGBColor(255, 255, 255)
        _set_cell_shading(cell, "1E3A5F")
    for r_idx, row in enumerate(rows):
        cells = table.rows[r_idx + 1].cells
        bg = "F8FAFC" if r_idx % 2 == 1 else "FFFFFF"
        for c_idx, val in enumerate(row):
            cell = cells[c_idx]
            cell.text = ""
            run = cell.paragraphs[0].add_run(val)
            run.font.size = Pt(font_size)
            _set_cell_shading(cell, bg)
    doc.add_paragraph("")


def append_appendix_d_to_docx(
    v10_docx: Path,
    out_docx: Path,
    repo_root: Path,
    head_sha: str,
    branch: str,
) -> None:
    """Copy V10 Word report read-only and append Ph? l?c D for V11-V12."""
    manifest = load_json(repo_root / "reports" / "v11_6_iot23_manifest.json")
    lock = load_json(repo_root / "reports" / "v11_7_selection_lock.json")
    v11_7 = load_json(repo_root / "reports" / "v11_7_heldout_evaluation.json")
    v11_8_mixed = load_json(repo_root / "reports" / "v11_8_mixed_traffic_evaluation.json")
    v11_8_dos = load_json(repo_root / "reports" / "v11_8_dos_root_cause_analysis.json")
    v11_8_live = load_json(repo_root / "reports" / "v11_8_live_benign_vmware.json")
    v12_web = load_json(repo_root / "reports" / "v12_web_mixed_demo_verification.json")

    doc = Document(str(v10_docx))
    doc.add_page_break()

    doc.add_heading(
        "PHỤ LỤC D. CẬP NHẬT NGHIÊN CỨU ĐA LỚP, THÍCH ỨNG MIỀN VÀ SẢN PHẨM WEB (V11–V12)",
        level=1,
    )
    intro = doc.add_paragraph(
        f"Phụ lục D bổ sung đầy đủ kết quả nghiên cứu và tích hợp sản phẩm sau bản V10 tại nhánh "
        f"{branch}, checkpoint mã nguồn {head_sha} (Master Plan v1.4, ngày 30/11/2026). "
        "Toàn bộ chương 1–5 và Phụ lục A–C của bản V10 được giữ nguyên để đối chứng; "
        "hai cấu hình V10 (v1 ngưỡng 0,40 mặc định và v2 ngưỡng 0,15 opt-in) vẫn là bản ổn định."
    )
    intro.paragraph_format.space_after = Pt(6)

    # D.1 Corpus & Provenance
    doc.add_heading(
        "D.1. Mở rộng corpus Zeek (V11-6) và đính chính truy xuất nguồn gốc (V11-7a)",
        level=2,
    )
    doc.add_paragraph(
        f"Corpus DA005-IoT23-V11.6 tổng hợp {fmt_int(manifest['rows_clean'])} flow hợp lệ "
        "từ 22 capture và 14 địa chỉ chủ thể tách biệt hoàn toàn giữa TRAIN, VALIDATION và TEST "
        "(0 giao cắt UID, 5-tuple hay subject IP). Theo taxonomy mô hình iot23-behavior-v2-train-min25, "
        "lớp Malicious File Download có dưới 25 mẫu TRAIN (3 mẫu) được gộp vào Other Attack khi huấn luyện."
    )
    sup = manifest["support"]
    rbs = manifest["rows_by_split"]
    _add_styled_table(
        doc,
        ["Nhóm hành vi", "TRAIN", "VALIDATION", "TEST (4 capture)"],
        [
            [
                "Normal",
                fmt_int(sup["train"].get("Normal", 0)),
                fmt_int(sup["validation"].get("Normal", 0)),
                fmt_int(sup["test"].get("Normal", 0)),
            ],
            [
                "Port Scan",
                fmt_int(sup["train"].get("Port Scan", 0)),
                fmt_int(sup["validation"].get("Port Scan", 0)),
                fmt_int(sup["test"].get("Port Scan", 0)),
            ],
            [
                "DoS/DDoS",
                fmt_int(sup["train"].get("DoS/DDoS", 0)),
                fmt_int(sup["validation"].get("DoS/DDoS", 0)),
                fmt_int(sup["test"].get("DoS/DDoS", 0)),
            ],
            [
                "C&C",
                fmt_int(sup["train"].get("C&C", 0)),
                fmt_int(sup["validation"].get("C&C", 0)),
                fmt_int(sup["test"].get("C&C", 0)),
            ],
            [
                "Other Attack (gồm FileDownload <25 ở TRAIN)",
                fmt_int(sup["train"].get("Other Attack", 0) + sup["train"].get("Malicious File Download", 0)),
                fmt_int(sup["validation"].get("Other Attack", 0)),
                fmt_int(sup["test"].get("Malicious File Download", 0)),
            ],
            [
                "Tổng flow sạch",
                fmt_int(rbs["train"]),
                fmt_int(rbs["validation"]),
                fmt_int(rbs["test"]),
            ],
        ],
    )
    doc.add_paragraph(
        "Đính chính provenance (V11-7a): Kiểm kê chéo mã băm nguồn cho thấy trong 4 capture TEST của V11-6 "
        "(đều nằm ngoài TRAIN V11-6), honeypot-5-1 (1.374 flow) từng thuộc tập TEST của V3 và malware-44-1 "
        "(237 flow, gồm 1 mẫu DoS duy nhất trên TEST) từng thuộc tập TRAIN V3 của Frozen v1/v2. "
        "Chỉ hai capture malware-39-1 (21.257 flow) và malware-49-1 (19.935 flow) — tổng 41.192 flow — "
        "là hoàn toàn chưa từng xuất hiện trong toàn lịch sử dự án trước V11-6."
    )

    # D.2 Model Comparison & VMware Domain Adaptation
    doc.add_heading(
        "D.2. So sánh mô hình (Nhị phân vs Đa lớp) và thích ứng miền VMware (V11-7)",
        level=2,
    )
    doc.add_paragraph(
        "Tại commit khóa trước đánh giá edb1c6de75ef965ed5e9534cb9872d31eaa13c0f, nhóm bổ sung "
        f"{fmt_int(lock['target_calibration_flows'])} flow hiệu chuẩn vô hại VMware vào TRAIN "
        "(không chạm 28 flow vô hại giữ kín và live) và khảo sát 48 tổ hợp. "
        "Lựa chọn khóa trước TEST (LOCK_SHA256 = 16dd9c3b...): v11_7_direct (winner VALIDATION, 9 cột flow_v1) "
        "và v11_7_two_stage (ứng viên đối chứng 15 cột flow_behavioral_v4). Bảng dưới phân tách rạch ròi "
        "Macro F1 nhị phân và Macro F1 đa lớp để tránh nhầm lẫn với Weighted F1."
    )

    test_all_raw = v11_7["iot23_v11_6_test_all_exploratory"]["results"]
    unseen_2_raw = v11_7["iot23_39_1_and_49_1_exploratory"]["results"]
    test_all = {k: v.get("overall", v) if isinstance(v, dict) else v for k, v in test_all_raw.items()}
    unseen_2 = {k: v.get("overall", v) if isinstance(v, dict) else v for k, v in unseen_2_raw.items()}
    vmw_ds = v11_7["vmware_benign_domain_shift"]

    def vmw_fp_sum(key: str) -> str:
        total_fp = (
            vmw_ds["vmware_benign_heldout_03_exploratory"][key]["fp"]
            + vmw_ds["vmware_benign_live_v11_exploratory"][key]["fp"]
            + vmw_ds["vmware_benign_prior_sessions_untrained"][key]["fp"]
        )
        return f"{total_fp}/28"

    comp_rows = [
        ("v1", "Frozen v1 (V3)", "Nhị phân", "6/16", vmw_fp_sum("frozen_v1")),
        ("v2", "Frozen v2 (V5, opt-in)", "Nhị phân", "0/16", vmw_fp_sum("frozen_v2")),
        ("v11_6_binary", "V11-6 Binary HGB", "Nhị phân", "8/16", vmw_fp_sum("v11_6_binary")),
        ("binary", "V11-7 Binary HGB", "Nhị phân", "0/16", vmw_fp_sum("v11_7_binary")),
        ("v11_2_direct", "V11-2 Direct HGB", "Đa lớp", "11/16", vmw_fp_sum("v11_2_direct")),
        ("v11_6_direct", "V11-6 Direct HGB", "Đa lớp", "11/16", vmw_fp_sum("v11_6_direct")),
        ("v11_6_two_stage", "V11-6 Two-Stage HGB", "Đa lớp", "8/16", vmw_fp_sum("v11_6_two_stage")),
        ("direct", "V11-7 Direct HGB (VAL winner)", "Đa lớp", "0/16", vmw_fp_sum("v11_7_direct")),
        ("two_stage", "V11-7 Two-Stage HGB (v4)", "Đa lớp", "0/16", vmw_fp_sum("v11_7_two_stage")),
    ]
    model_table_rows = []
    for key, label, task_kind, _, vmw_fp in comp_rows:
        m_all = test_all[key].get("overall", test_all[key])
        m_unseen = unseen_2[key].get("overall", unseen_2[key])
        model_table_rows.append(
            [
                label,
                task_kind,
                fmt_num(m_all["macro_f1"]),
                fmt_num(m_all["weighted_f1"]),
                fmt_num(m_all["attack_recall"]),
                fmt_num(m_all["benign_fpr"]),
                fmt_num(m_unseen["macro_f1"]),
                vmw_fp,
            ]
        )
    _add_styled_table(
        doc,
        [
            "Mô hình",
            "Tác vụ",
            "Macro F1 (42.803)",
            "Weighted F1 (42.803)",
            "Attack Recall",
            "IoT-23 Benign FPR",
            "Macro F1 (39-1+49-1)",
            "VMware Benign FP (ngoài TRAIN)",
        ],
        model_table_rows,
        font_size=8,
    )

    # Per-class table for V11-7 direct vs two_stage
    pc_rows = []
    direct_pc = test_all["direct"].get("overall", test_all["direct"])["per_class"]
    two_stage_pc = test_all["two_stage"].get("overall", test_all["two_stage"])["per_class"]
    for cls_name in ["Normal", "C&C", "DoS/DDoS", "Other Attack", "Port Scan"]:
        d_c = direct_pc[cls_name]
        t_c = two_stage_pc[cls_name]
        pc_rows.append(
            [
                cls_name,
                fmt_int(d_c["support"]),
                f"{fmt_num(d_c['precision'])} / {fmt_num(d_c['recall'])} / {fmt_num(d_c['f1'])}",
                f"{fmt_num(t_c['precision'])} / {fmt_num(t_c['recall'])} / {fmt_num(t_c['f1'])}",
            ]
        )
    _add_styled_table(
        doc,
        [
            "Lớp (TEST-all 42.803)",
            "Support",
            "V11-7 Direct (P / R / F1)",
            "V11-7 Two-Stage (P / R / F1)",
        ],
        pc_rows,
    )
    doc.add_paragraph(
        "Lưu ý bắt buộc: Tỷ lệ 0/28 cảnh báo giả trên 3 tập VMware ngoài TRAIN (0/16 heldout-03, "
        "0/1 live_v11, 0/11 các phiên trước) chứng minh hiệu quả giảm nhiễu miền trên nền lưu lượng "
        "bình thường; kết quả này không thay thế đo Attack Recall trên lưu lượng tấn công VMware trực tiếp (G6)."
    )

    # D.3 Mixed 4-track & DoS root cause
    doc.add_heading(
        "D.3. Tích hợp Runtime, Đánh giá hỗn hợp 4 luồng và Gốc rễ DoS/DDoS (V11-8)",
        level=2,
    )
    dos_val = v11_8_dos["malware_17_1_validation_dos_predictions"]
    tb = v11_8_mixed["track_b_public_provenance_mixed_replay"]["runs"]
    tc = v11_8_mixed["track_c_vmware_domain_shift_replay"]
    td = v11_8_live["models"]
    doc.add_paragraph(
        "V11-8 kiểm chứng bốn luồng độc lập: "
        "(A) Luồng synthetic FixtureService giải thích hiện tượng 8/8 request HTTP port 80 bị phân loại DoS/DDoS "
        "vì TRAIN có 14.402 flow DoS ở dst_port=80 trong khi 29 flow calibration VMware chỉ có ssh/dns (0 flow HTTP/80). "
        f"(B) Luồng hỗn hợp công khai ngoài TRAIN (36 flow/chính sách): two_stage ucb1 đạt Benign FPR = "
        f"{fmt_num(tb['two_stage']['ucb1']['benign_fpr'], 2)}, Attack Recall = {fmt_num(tb['two_stage']['ucb1']['attack_recall'], 2)}; "
        f"random đạt Benign FPR = {fmt_num(tb['two_stage']['random']['benign_fpr'], 2)}. "
        "(C) Luồng ngoại tuyến pha trộn 28 flow vô hại VMware + 14 flow tấn công 39-1/49-1 (gắn nhãn rõ "
        "not_live_attack_evidence): direct bắt 14/14 và two_stage bắt 13/14 với 0/28 FP, sai lệch offline-online = 0,0. "
        f"(D) Luồng live VMware Zeek 8.0.11 tách biệt kho V10: cả direct ({td['direct']['candidates']}/{td['direct']['scored']} ứng viên, "
        f"trung vị {fmt_num(td['direct']['median_inference_ms'])} ms) và two_stage ({td['two_stage']['candidates']}/{td['two_stage']['scored']} ứng viên, "
        f"trung vị {fmt_num(td['two_stage']['median_inference_ms'])} ms) đều đạt 0/2 FP bình thường, delta = 0,0."
    )
    doc.add_paragraph(
        f"Phân tích gốc rễ DoS/DDoS trên capture validation 17-1 (7.040 flow DoS): cả V11-7 direct và two_stage "
        f"đều bắt được {fmt_int(dos_val['direct']['binary_attack_detected'])}/7.040 (100%) ở tầng phát hiện tấn công "
        "(0 mẫu bị bỏ sót thành Normal). Tuy nhiên DoS 17-1 trải qua 7.039 IP đích trên port 52869 giống hệt "
        "cấu trúc Port Scan/Okiru ở mức đơn flow (khác DoS 34-1/60-1 trong TRAIN vốn chỉ có 3–15 IP đích và 99,9% khuyết byte), "
        "nên cả hai đều cho DoS/DDoS F1 = 0,0 khi gán nhãn chi tiết. Nhóm giữ nguyên quyết định không retrain/tune rò rỉ trên 17-1."
    )

    # D.4 Unified Web Product V12
    doc.add_heading(
        "D.4. Sản phẩm Web thống nhất V12 và Kết quả Chrome E2E",
        level=2,
    )
    d_web = v12_web["direct_vmware_plus_public_ucb1"]
    t_web = v12_web["two_stage_public_mixed_random"]
    doc.add_paragraph(
        "Phiên bản V12 tích hợp quy trình đánh giá hỗn hợp AI đa lớp trực tiếp trên trang web "
        "/automated-lab qua router /api/v1/mixed-ai-sessions (song song và giữ nguyên V10 Synthetic Replay làm fallback "
        "khi máy không có artifact riêng). Red Team (ucb1 hoặc random) chỉ chọn nguồn phát sinh Zeek conn.log, "
        "tuyệt đối không truyền ground truth cho Blue Team AI; tầng hậu kiểm chỉ tổng hợp sau khi journal đã ghi và kiểm SHA-256."
    )
    _add_styled_table(
        doc,
        ["Phiên Chrome E2E V12", "Model & Dataset", "Số flow / Phán đoán", "Benign FP / Attack TP", "Triage & Toàn vẹn", "Độ trễ suy luận (trung vị)"],
        [
            [
                "Phiên 1 (UCB1)",
                f"{d_web['model_id']} / vmware_benign_plus_public_attack",
                f"{d_web['total_flows']} (Normal: {d_web['normal_count']}, C&C: 1, Port Scan: 1)",
                f"{d_web['post_hoc_evaluation']['benign_fp']}/{d_web['post_hoc_evaluation']['benign_support']} (0,0) / {d_web['post_hoc_evaluation']['attack_tp']}/{d_web['post_hoc_evaluation']['attack_support']}",
                f"reviewed={d_web['reviewed_total']}, {d_web['journal_integrity']}, delta={d_web['max_batch_online_difference']}",
                f"{fmt_num(d_web['median_inference_ms'])} ms",
            ],
            [
                "Phiên 2 (Random)",
                f"{t_web['model_id']} / public_iot23_mixed",
                f"{t_web['total_flows']} (Normal: {t_web['normal_count']}, C&C: 1, Port Scan: 1)",
                f"{t_web['post_hoc_evaluation']['benign_fp']}/{t_web['post_hoc_evaluation']['benign_support']} (0,0) / {t_web['post_hoc_evaluation']['attack_tp']}/{t_web['post_hoc_evaluation']['attack_support']}",
                f"reviewed={t_web['reviewed_total']}, {t_web['journal_integrity']}, delta={t_web['max_batch_online_difference']}",
                f"{fmt_num(t_web['median_inference_ms'])} ms",
            ],
        ],
        font_size=8,
    )
    doc.add_paragraph(
        f"Toàn bộ 7 tuyến giao diện Next.js trả HTTP 200 với {v12_web['page_errors']} lỗi trang; "
        "V10 Synthetic Replay fallback và trang /vmware-session (V10 v93-demo: 2 flow / 2 ứng viên, Zeek 8.0.11 HEALTHY) "
        "hoạt động ổn định kèm script kiểm thử hồi quy giao diện PASS."
    )

    fig1 = repo_root / "docs" / "figures" / "v12-mixed-ai-demo.png"
    fig2 = repo_root / "docs" / "figures" / "v12-vmware-session.png"
    for fig_path, caption in [
        (
            fig1,
            "Hình D.1: Giao diện V12 Đánh giá Hỗn hợp AI Đa lớp trên /automated-lab sau phiên Chrome E2E v11_7_direct + UCB1 (0/16 FP, 2/2 TP, Journal PASS).",
        ),
        (
            fig2,
            "Hình D.2: Giao diện /vmware-session bảo toàn cấu hình V10 (Zeek 8.0.11 HEALTHY, v93-demo 2 flow / 2 ứng viên).",
        ),
    ]:
        if fig_path.exists():
            p_img = doc.add_paragraph()
            p_img.add_run().add_picture(str(fig_path), width=Inches(6.2))
            p_cap = doc.add_paragraph(caption)
            p_cap.runs[0].italic = True
            p_cap.runs[0].font.size = Pt(9)

    # D.5 Gates & Limitations
    doc.add_heading(
        "D.5. Trạng thái cổng nghiệm thu G0–G7 và giới hạn bắt buộc công bố",
        level=2,
    )
    _add_styled_table(
        doc,
        ["Cổng", "Nội dung", "Trạng thái chính thức", "Minh chứng & điều kiện còn lại"],
        [
            ["G0", "Nghiên cứu lý thuyết SIEM/SOC & phạm vi", "PARTIAL", "Master Plan v1.4, kiến trúc & runbook; chờ ký xác nhận cuối của nhóm và GVHD."],
            ["G1", "Dữ liệu conn.log, schema, provenance, split", "PARTIAL", "Corpus V11.6 (395.773 flow) + đính chính V11-7a; chờ bộ dữ liệu tấn công lab có 2 người gán nhãn (G6)."],
            ["G2", "Baseline & cải thiện mô hình AI", "PARTIAL", "Khóa V11-7 (0/28 VMware benign FP ngoài TRAIN); chờ đo Attack Recall trên tấn công lab VMware thực tế."],
            ["G3", "Live ingestion liên tục, rotation, dedup, health", "PASS", "Helper tối thiểu quyền đọc trực tiếp Zeek 8.0.11 conn.log, HEALTHY, kiểm chứng rotation/restart."],
            ["G4", "Live inference & cảnh báo liên kết chứng cứ", "PASS", "SQLite Journal + SHA-256 + parity 0,0 trên V10 và V11-7 opt-in."],
            ["G5", "Quy trình SOC Dashboard & xuất báo cáo", "PASS", "/vmware-session & /automated-lab V12 hoạt động đầy đủ triage Unclassified, STOP và JSON SHA-256."],
            ["G6", "Đánh giá thực nghiệm lab độc lập", "PENDING_STUDENT_EVIDENCE", "Đã có toolkit & live benign 0/2 FP; chờ phiên tấn công có phép + 2 phiếu mù độc lập."],
            ["G7", "Nghiệm thu hệ thống, kiểm thử, tài liệu, demo", "PARTIAL", "Regression, Next.js build 11/11, Chrome E2E 7/7, CI & gói V12 hoàn chỉnh; chờ G6 và bảo vệ cuối."],
        ],
        font_size=8,
    )
    doc.add_paragraph(
        "Ba giới hạn bắt buộc công bố khi báo cáo trước hội đồng: "
        "(1) Chưa chứng minh được Attack Recall trực tiếp trên máy chủ VMware thật (cổng G6 giữ PENDING_STUDENT_EVIDENCE); "
        "(2) Phân loại subtype DoS/DDoS xuyên capture ở mức đơn flow bị giới hạn khi mẫu kiểm thử có cấu trúc fanout giống Port Scan; "
        "(3) Tập hiệu chuẩn VMware Host-only hiện mới phủ ssh/dns và chưa có lưu lượng HTTP/80 bình thường."
    )

    out_docx.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(out_docx))


def build_two_page_pdf(repo_root: Path, out_pdf: Path, head_sha: str, chrome_exe: Path) -> int:
    """Render concise 2-page PDF summary via local Chrome headless and return verified page count."""
    v11_7 = load_json(repo_root / "reports" / "v11_7_heldout_evaluation.json")
    v12_web = load_json(repo_root / "reports" / "v12_web_mixed_demo_verification.json")
    test_all_raw = v11_7["iot23_v11_6_test_all_exploratory"]["results"]
    unseen_2_raw = v11_7["iot23_39_1_and_49_1_exploratory"]["results"]
    test_all = {k: v.get("overall", v) if isinstance(v, dict) else v for k, v in test_all_raw.items()}
    unseen_2 = {k: v.get("overall", v) if isinstance(v, dict) else v for k, v in unseen_2_raw.items()}
    d_web = v12_web["direct_vmware_plus_public_ucb1"]
    t_web = v12_web["two_stage_public_mixed_random"]

    fig1_b64 = base64.b64encode(
        (repo_root / "docs" / "figures" / "v12-mixed-ai-demo.png").read_bytes()
    ).decode("ascii")
    fig2_b64 = base64.b64encode(
        (repo_root / "docs" / "figures" / "v12-vmware-session.png").read_bytes()
    ).decode("ascii")

    html = f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8" />
<style>
  @page {{ size: A4 portrait; margin: 8mm 10mm; }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: 'Segoe UI', Arial, sans-serif; color: #0f172a; font-size: 8.4pt; line-height: 1.28; margin: 0; }}
  .page-break {{ page-break-before: always; }}
  .hdr {{ background: #1e3a5f; color: #ffffff; padding: 7px 10px; border-radius: 5px; margin-bottom: 6px; }}
  .hdr h1 {{ font-size: 12pt; margin: 0 0 2px 0; }}
  .hdr p {{ margin: 0; font-size: 7.9pt; color: #dbeafe; }}
  h2 {{ font-size: 9.6pt; color: #1e3a5f; border-bottom: 1.5px solid #cbd5e1; padding-bottom: 2px; margin: 6px 0 3px 0; }}
  p {{ margin: 0 0 4px 0; }}
  table {{ width: 100%; border-collapse: collapse; margin: 3px 0 5px 0; font-size: 7.7pt; }}
  th {{ background: #1e3a5f; color: #ffffff; text-align: left; padding: 3px 4px; border: 1px solid #cbd5e1; }}
  td {{ padding: 2.5px 4px; border: 1px solid #cbd5e1; }}
  tr:nth-child(even) td {{ background: #f8fafc; }}
  .kpi-row {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 5px; margin: 4px 0; }}
  .kpi {{ border: 1px solid #cbd5e1; border-radius: 4px; padding: 4px 6px; background: #f8fafc; }}
  .kpi .lbl {{ font-size: 7pt; color: #475569; text-transform: uppercase; }}
  .kpi .val {{ font-size: 9.8pt; font-weight: 700; color: #0f172a; }}
  .figs {{ display: grid; grid-template-columns: 1fr 1fr; gap: 6px; margin: 4px 0; }}
  .fig-card {{ border: 1px solid #cbd5e1; border-radius: 4px; padding: 4px; background: #ffffff; }}
  .fig-card img {{ width: 100%; max-height: 58mm; object-fit: contain; display: block; border-radius: 3px; }}
  .fig-cap {{ font-size: 7.3pt; color: #334155; margin-top: 2px; }}
  .note {{ background: #f1f5f9; border-left: 3px solid #1e3a5f; padding: 4px 7px; font-size: 7.8pt; margin: 3px 0; }}
</style>
</head>
<body>
  <div class="hdr">
    <h1>DA005 — SENTINEL LAB: TÓM TẮT KẾT QUẢ BÀN GIAO V12</h1>
    <p>Master Plan v1.4 · Ngày 30/11/2026 · Checkpoint {head_sha[:12]} · SV: Nguyễn Văn Thiên Bảo (52300179) &amp; Đặng Triệu Vỹ (52300274) · GVHD: Trương Đình Tú</p>
  </div>

  <div class="kpi-row">
    <div class="kpi"><div class="lbl">Corpus V11.6 (14 host)</div><div class="val">395.773 flow</div></div>
    <div class="kpi"><div class="lbl">Binary Macro F1</div><div class="val">{fmt_num(test_all['binary']['macro_f1'])}</div></div>
    <div class="kpi"><div class="lbl">Multiclass Macro F1</div><div class="val">{fmt_num(test_all['two_stage']['macro_f1'])}</div></div>
    <div class="kpi"><div class="lbl">VMware Benign FP</div><div class="val">0/28 · 0/2 live</div></div>
  </div>

  <h2>1. Corpus DA005-IoT23-V11.6 và Đính chính Truy xuất nguồn gốc (V11-7a)</h2>
  <p>Corpus gồm 22 capture / 14 địa chỉ chủ thể tách biệt hoàn toàn giữa <strong>TRAIN (287.767)</strong>, <strong>VALIDATION (65.203)</strong> và <strong>TEST (42.803)</strong> với 5 lớp theo taxonomy <code>iot23-behavior-v2-train-min25</code> (0 trùng UID/5-tuple/IP). Đính chính V11-7a: trong 4 capture TEST ngoài TRAIN V11-6, <code>honeypot-5-1</code> (1.374) từng thuộc V3 TEST và <code>malware-44-1</code> (237) từng thuộc V3 TRAIN; hai capture <code>39-1 + 49-1</code> (<strong>41.192 flow</strong>) chưa từng quan sát trong dự án trước V11-6.</p>

  <h2>2. So sánh Mô hình V11-7 (Phân tách Nhị phân vs Đa lớp)</h2>
  <table>
    <thead>
      <tr><th>Mô hình</th><th>Tác vụ</th><th>Macro F1 (42.803)</th><th>Weighted F1</th><th>Attack Recall</th><th>IoT-23 Benign FPR</th><th>Macro F1 (39-1+49-1)</th><th>VMware FP</th></tr>
    </thead>
    <tbody>
      <tr><td>Frozen v1 (V3)</td><td>Nhị phân</td><td>{fmt_num(test_all['v1']['macro_f1'])}</td><td>{fmt_num(test_all['v1']['weighted_f1'])}</td><td>{fmt_num(test_all['v1']['attack_recall'])}</td><td>{fmt_num(test_all['v1']['benign_fpr'])}</td><td>{fmt_num(unseen_2['v1']['macro_f1'])}</td><td>16/28</td></tr>
      <tr><td>Frozen v2 (V5 opt-in)</td><td>Nhị phân</td><td>{fmt_num(test_all['v2']['macro_f1'])}</td><td>{fmt_num(test_all['v2']['weighted_f1'])}</td><td>{fmt_num(test_all['v2']['attack_recall'])}</td><td>{fmt_num(test_all['v2']['benign_fpr'])}</td><td>{fmt_num(unseen_2['v2']['macro_f1'])}</td><td>0/28</td></tr>
      <tr><td>V11-6 Two-Stage HGB</td><td>Đa lớp</td><td>{fmt_num(test_all['v11_6_two_stage']['macro_f1'])}</td><td>{fmt_num(test_all['v11_6_two_stage']['weighted_f1'])}</td><td>{fmt_num(test_all['v11_6_two_stage']['attack_recall'])}</td><td>{fmt_num(test_all['v11_6_two_stage']['benign_fpr'])}</td><td>{fmt_num(unseen_2['v11_6_two_stage']['macro_f1'])}</td><td>18/28</td></tr>
      <tr><td>V11-7 Binary HGB</td><td>Nhị phân</td><td><strong>{fmt_num(test_all['binary']['macro_f1'])}</strong></td><td>{fmt_num(test_all['binary']['weighted_f1'])}</td><td>{fmt_num(test_all['binary']['attack_recall'])}</td><td>{fmt_num(test_all['binary']['benign_fpr'])}</td><td>{fmt_num(unseen_2['binary']['macro_f1'])}</td><td><strong>0/28</strong></td></tr>
      <tr><td>V11-7 Direct (VAL winner)</td><td>Đa lớp</td><td>{fmt_num(test_all['direct']['macro_f1'])}</td><td>{fmt_num(test_all['direct']['weighted_f1'])}</td><td>{fmt_num(test_all['direct']['attack_recall'])}</td><td>{fmt_num(test_all['direct']['benign_fpr'])}</td><td>{fmt_num(unseen_2['direct']['macro_f1'])}</td><td><strong>0/28</strong></td></tr>
      <tr><td>V11-7 Two-Stage (v4)</td><td>Đa lớp</td><td><strong>{fmt_num(test_all['two_stage']['macro_f1'])}</strong></td><td>{fmt_num(test_all['two_stage']['weighted_f1'])}</td><td>{fmt_num(test_all['two_stage']['attack_recall'])}</td><td><strong>{fmt_num(test_all['two_stage']['benign_fpr'])}</strong></td><td><strong>{fmt_num(unseen_2['two_stage']['macro_f1'])}</strong></td><td><strong>0/28</strong></td></tr>
    </tbody>
  </table>

  <h2>3. Đánh giá Hỗn hợp V11-8/V12 và Phân tích gốc rễ DoS/DDoS (17-1)</h2>
  <p><strong>Web V12 (/automated-lab Chrome E2E):</strong> Cả <code>v11_7_direct + UCB1</code> ({d_web['total_flows']} flow: {d_web['normal_count']} Normal, 1 C&amp;C, 1 Port Scan; FP {d_web['post_hoc_evaluation']['benign_fp']}/{d_web['post_hoc_evaluation']['benign_support']}; TP {d_web['post_hoc_evaluation']['attack_tp']}/{d_web['post_hoc_evaluation']['attack_support']}; {fmt_num(d_web['median_inference_ms'])} ms) và <code>v11_7_two_stage + Random</code> ({t_web['total_flows']} flow; FP {t_web['post_hoc_evaluation']['benign_fp']}/{t_web['post_hoc_evaluation']['benign_support']}; TP {t_web['post_hoc_evaluation']['attack_tp']}/{t_web['post_hoc_evaluation']['attack_support']}; {fmt_num(t_web['median_inference_ms'])} ms) đều đạt <code>Journal PASS</code>, sai lệch offline-online = <code>0,0</code>, và bảo toàn fallback V10 Synthetic Replay.</p>
  <p><strong>Gốc rễ DoS 17-1:</strong> Cả hai mô hình bắt đúng <strong>7.040/7.040</strong> flow ở tầng nhị phân (0 bỏ sót thành Normal), nhưng DoS 17-1 trải qua 7.039 IP đích trên port 52869 giống Port Scan ở cấp đơn flow (khác DoS 34-1/60-1 trong TRAIN), dẫn tới DoS F1 = 0,0. Nhóm giữ nguyên quy trình khóa trước TEST, không retrain rò rỉ.</p>

  <div class="page-break"></div>

  <h2>4. Ảnh minh họa Sản phẩm Web V12 (đã lọc dữ liệu nhạy cảm)</h2>
  <div class="figs">
    <div class="fig-card">
      <img src="data:image/png;base64,{fig1_b64}" alt="V12 Mixed AI Demo" />
      <div class="fig-cap"><strong>Hình 1:</strong> Giao diện <code>/automated-lab</code> chạy <code>v11_7_direct</code> + Red Team <code>UCB1</code> (0/16 FP, 2/2 TP, triage <code>Unclassified</code>, xác minh SHA-256).</div>
    </div>
    <div class="fig-card">
      <img src="data:image/png;base64,{fig2_b64}" alt="V12 VMware Session" />
      <div class="fig-cap"><strong>Hình 2:</strong> Giao diện <code>/vmware-session</code> bảo toàn cấu hình ổn định V10 (<code>Zeek 8.0.11 HEALTHY</code>, v93-demo 2 flow / 2 ứng viên).</div>
    </div>
  </div>

  <h2>5. Ma trận Cổng Nghiệm thu Chính thức G0–G7 (Master Plan v1.4)</h2>
  <table>
    <thead>
      <tr><th>Cổng</th><th>Nội dung</th><th>Trạng thái</th><th>Minh chứng trực tiếp &amp; Điều kiện đóng cổng</th></tr>
    </thead>
    <tbody>
      <tr><td><strong>G0</strong></td><td>Nghiên cứu SIEM/SOC &amp; phạm vi</td><td><strong>PARTIAL</strong></td><td>Master Plan v1.4, kiến trúc &amp; runbook; chờ ký xác nhận cuối của nhóm và GVHD.</td></tr>
      <tr><td><strong>G1</strong></td><td>Dữ liệu conn.log, schema, provenance</td><td><strong>PARTIAL</strong></td><td>Corpus V11.6 (395.773 flow) + đính chính V11-7a; chờ bộ dữ liệu tấn công lab có 2 người gán nhãn.</td></tr>
      <tr><td><strong>G2</strong></td><td>Baseline &amp; cải thiện mô hình AI</td><td><strong>PARTIAL</strong></td><td>Khóa V11-7 (0/28 VMware benign FP); chờ đo Attack Recall trên tấn công live VMware.</td></tr>
      <tr><td><strong>G3</strong></td><td>Live ingestion liên tục &amp; health</td><td><strong>PASS</strong></td><td>Helper tối thiểu quyền Zeek 8.0.11, HEALTHY, rotation/restart/dedup tự động.</td></tr>
      <tr><td><strong>G4</strong></td><td>Live inference &amp; cảnh báo chứng cứ</td><td><strong>PASS</strong></td><td>SQLite Journal + SHA-256 + parity 0,0 trên V10 mặc định và V11-7 opt-in.</td></tr>
      <tr><td><strong>G5</strong></td><td>Quy trình SOC &amp; xuất báo cáo</td><td><strong>PASS</strong></td><td>/vmware-session &amp; /automated-lab V12 đầy đủ tìm kiếm, triage Unclassified, STOP, export SHA-256.</td></tr>
      <tr><td><strong>G6</strong></td><td>Đánh giá thực nghiệm lab độc lập</td><td><strong>PENDING_STUDENT_EVIDENCE</strong></td><td>Đã có toolkit &amp; live benign 0/2 FP; cần phiên tấn công có phép + 2 phiếu mù độc lập.</td></tr>
      <tr><td><strong>G7</strong></td><td>Nghiệm thu hệ thống, tài liệu, demo</td><td><strong>PARTIAL</strong></td><td>Pytest, Next.js build 11/11, Chrome E2E 7/7, CI &amp; gói V12 hoàn chỉnh; chờ G6 &amp; bảo vệ cuối.</td></tr>
    </tbody>
  </table>

  <h2>6. Giới hạn bắt buộc công bố &amp; Hướng dẫn mở nhanh</h2>
  <div class="note">
    <strong>Giới hạn:</strong> (1) 0/28 và 0/2 trên VMware là tỷ lệ cảnh báo giả bình thường, chưa có Attack Recall live VMware (G6); (2) Phân loại DoS/DDoS xuyên capture bị giới hạn ở đặc trưng đơn flow; (3) Tập hiệu chuẩn VMware chưa có lưu lượng HTTP/80 bình thường.
  </div>
  <p><strong>Chạy nhanh không cần VMware (xem chi tiết tại <code>readme.txt</code>):</strong> Trong <code>San-pham/</code> cài Python 3.12 + <code>requirements-app.txt</code> + <code>numpy==2.5.4</code> và <code>frontend/</code> (<code>npm.cmd ci &amp;&amp; npm.cmd run build</code>), chạy Uvicorn (<code>8000</code>) và Next.js (<code>3000</code>) để dùng ngay chế độ dự phòng <strong>V10 Synthetic Replay</strong> trên <code>/automated-lab</code>. Chế độ V12 Mixed-Traffic AI kích hoạt khi máy có artifact V11-7 khóa kèm <code>requirements-v11-research.txt</code>.</p>
</body>
</html>
"""
    node_exe = shutil.which("node")
    if not node_exe:
        raise RuntimeError("node executable not found on PATH for Playwright PDF generation")
    if not chrome_exe.exists():
        raise FileNotFoundError(f"Chrome executable not found: {chrome_exe}")

    with tempfile.TemporaryDirectory(prefix="da005_v12_pdf_") as td:
        td_path = Path(td)
        html_path = td_path / "summary_v12.html"
        js_path = td_path / "render_pdf.mjs"
        html_path.write_text(html, encoding="utf-8")
        out_pdf.parent.mkdir(parents=True, exist_ok=True)
        js_code = (
            "import { chromium } from "
            + json.dumps((repo_root / "frontend" / "node_modules" / "playwright-core" / "index.mjs").as_uri())
            + ";\n"
            + "const browser = await chromium.launch({ executablePath: "
            + json.dumps(str(chrome_exe))
            + ", headless: true });\n"
            + "const page = await browser.newPage();\n"
            + "await page.goto("
            + json.dumps(html_path.as_uri())
            + ", { waitUntil: 'load' });\n"
            + "await page.pdf({ path: "
            + json.dumps(str(out_pdf))
            + ", format: 'A4', printBackground: true, preferCSSPageSize: true });\n"
            + "await browser.close();\n"
        )
        js_path.write_text(js_code, encoding="utf-8")
        proc = subprocess.run([node_exe, str(js_path)], capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"Playwright PDF generation failed:\n{proc.stderr}\n{proc.stdout}")

    pdf_bytes = out_pdf.read_bytes()
    pages = len(re.findall(rb"/Type\s*/Page(?!s)\b", pdf_bytes))
    if pages != 2:
        raise RuntimeError(f"Expected 2 pages in {out_pdf}, found {pages}")
    return pages


def export_clean_repo_snapshot(repo_root: Path, san_pham_dir: Path, head_sha: str) -> None:
    """Export tracked source tree at HEAD via git archive and exclude oversized raw files."""
    with tempfile.TemporaryDirectory(prefix="da005_git_archive_") as td:
        tmp_zip = Path(td) / "head_archive.zip"
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "archive", "--format=zip", "-o", str(tmp_zip), head_sha],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git archive failed: {proc.stderr}")

        san_pham_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(tmp_zip, "r") as zf:
            for member in zf.infolist():
                norm = member.filename.replace("\\", "/")
                if norm in EXCLUDED_RAW_PATHS or member.is_dir():
                    continue
                if any(pat in norm for pat in FORBIDDEN_ARCHIVE_PATTERNS):
                    raise RuntimeError(f"Forbidden artifact path inside git archive: {norm}")
                dest = san_pham_dir / norm
                dest.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(member, "r") as src, dest.open("wb") as dst:
                    shutil.copyfileobj(src, dst)


def write_and_verify_sha256sums(staging_dir: Path) -> int:
    entries: list[str] = []
    for path in sorted(staging_dir.rglob("*"), key=lambda p: p.relative_to(staging_dir).as_posix()):
        if path.is_file():
            rel = path.relative_to(staging_dir).as_posix()
            if rel == "SHA256SUMS.txt":
                continue
            entries.append(f"{sha256_file(path).upper()}  {rel}")
    sums_path = staging_dir / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(entries) + "\n", encoding="utf-8")

    # Independent verification matching readme.txt PowerShell check
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected_sha, rel = line.split("  ", 1)
        actual_sha = sha256_file(staging_dir / rel).upper()
        if actual_sha != expected_sha:
            raise RuntimeError(f"SHA256SUMS mismatch for {rel}: {actual_sha} != {expected_sha}")
    return len(entries)


def create_zip_from_staging(staging_dir: Path, zip_out: Path) -> None:
    zip_out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for path in sorted(staging_dir.rglob("*"), key=lambda p: p.relative_to(staging_dir).as_posix()):
            if path.is_file():
                zf.write(path, arcname=path.relative_to(staging_dir).as_posix())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build DA005 V12 GVHD delivery package.")
    parser.add_argument("--repo-root", type=Path, default=DEFAULT_REPO_ROOT)
    parser.add_argument("--v10-docx", type=Path, default=DEFAULT_V10_DOCX)
    parser.add_argument("--v10-zip", type=Path, default=DEFAULT_V10_ZIP)
    parser.add_argument("--staging-dir", type=Path, default=DEFAULT_STAGING_DIR)
    parser.add_argument("--zip-out", type=Path, default=DEFAULT_ZIP_OUT)
    parser.add_argument("--chrome-exe", type=Path, default=DEFAULT_CHROME_EXE)
    args = parser.parse_args(argv)

    v10_docx_sha_before = sha256_file(args.v10_docx)
    v10_zip_sha_before = sha256_file(args.v10_zip) if args.v10_zip.exists() else None

    head_sha = subprocess.check_output(
        ["git", "-C", str(args.repo_root), "rev-parse", "HEAD"], text=True
    ).strip()
    branch = subprocess.check_output(
        ["git", "-C", str(args.repo_root), "rev-parse", "--abbrev-ref", "HEAD"], text=True
    ).strip()

    if args.staging_dir.exists():
        shutil.rmtree(args.staging_dir)
    bao_cao_dir = args.staging_dir / "Bao-cao"
    san_pham_dir = args.staging_dir / "San-pham"
    bao_cao_dir.mkdir(parents=True, exist_ok=True)

    out_docx = bao_cao_dir / "DA005_Bao_cao_V12_GVHD.docx"
    out_pdf = bao_cao_dir / "DA005_Tom_tat_V12_GVHD.pdf"
    out_outline = bao_cao_dir / "DA005_SLIDE_AND_POSTER_OUTLINE_V12.md"

    append_appendix_d_to_docx(args.v10_docx, out_docx, args.repo_root, head_sha, branch)
    pdf_pages = build_two_page_pdf(args.repo_root, out_pdf, head_sha, args.chrome_exe)
    shutil.copy2(args.repo_root / "docs" / "DA005_SLIDE_AND_POSTER_OUTLINE_V12.md", out_outline)
    export_clean_repo_snapshot(args.repo_root, san_pham_dir, head_sha)
    shutil.copy2(args.repo_root / "readme.txt", args.staging_dir / "readme.txt")

    word_sha = sha256_file(out_docx)
    pdf_sha = sha256_file(out_pdf)
    outline_sha = sha256_file(out_outline)

    version_text = (
        "DA005 — SENTINEL LAB (V12 GVHD DELIVERY)\n"
        f"Master-Plan: v1.4\n"
        f"Date: 2026-11-30\n"
        f"Branch: {branch}\n"
        f"Git-HEAD: {head_sha}\n"
        f"Commit-URL: https://github.com/tbao4151/DA_CNTT/commit/{head_sha}\n"
        f"Word-File: Bao-cao/DA005_Bao_cao_V12_GVHD.docx\n"
        f"Word-SHA256: {word_sha}\n"
        f"PDF-Summary-File: Bao-cao/DA005_Tom_tat_V12_GVHD.pdf\n"
        f"PDF-Summary-Pages: {pdf_pages}\n"
        f"PDF-Summary-SHA256: {pdf_sha}\n"
        f"Slide-Poster-Outline: Bao-cao/DA005_SLIDE_AND_POSTER_OUTLINE_V12.md\n"
        f"Slide-Poster-SHA256: {outline_sha}\n"
    )
    (args.staging_dir / "VERSION.txt").write_text(version_text, encoding="utf-8")

    hashed_files = write_and_verify_sha256sums(args.staging_dir)
    create_zip_from_staging(args.staging_dir, args.zip_out)

    v10_docx_sha_after = sha256_file(args.v10_docx)
    v10_zip_sha_after = sha256_file(args.v10_zip) if args.v10_zip.exists() else None
    if v10_docx_sha_after != v10_docx_sha_before or v10_zip_sha_after != v10_zip_sha_before:
        raise RuntimeError("V10 artifact integrity check failed: V10 files were modified!")

    summary = {
        "status": "PASS",
        "branch": branch,
        "head_sha": head_sha,
        "staging_dir": str(args.staging_dir),
        "zip_path": str(args.zip_out),
        "zip_size_bytes": args.zip_out.stat().st_size,
        "zip_sha256": sha256_file(args.zip_out),
        "word_path": str(out_docx),
        "word_size_bytes": out_docx.stat().st_size,
        "word_sha256": word_sha,
        "pdf_path": str(out_pdf),
        "pdf_pages": pdf_pages,
        "pdf_size_bytes": out_pdf.stat().st_size,
        "pdf_sha256": pdf_sha,
        "sha256sums_entries_verified": hashed_files,
        "v10_preserved_untouched": True,
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
