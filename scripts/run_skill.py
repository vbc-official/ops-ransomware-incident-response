#!/usr/bin/env python3
"""Python runner and input validator for ops-ransomware-incident-response."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
  "id": "441",
  "slug": "ops-ransomware-incident-response",
  "title": "Quy trình cô lập, điều tra và khôi phục hệ thống khi bị tấn công Ransomware",
  "description": "Kịch bản ứng cứu sự cố khẩn cấp (Incident Response Playbook) khi phát hiện máy chủ hoặc hệ thống lưu trữ bị mã hóa tống tiền (Ransomware) hoặc có dấu hiệu xâm nhập: cô lập mạng tức thì, bảo toàn chứng cứ, rà soát lỗ hổng gốc và phục hồi sạch từ bản sao lưu 3-2-1.",
  "category": "Hạ tầng Cloud, VPS, DevOps & SecOps",
  "language": "vi",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "Dấu hiệu & Phạm vi ảnh hưởng",
      "detail": "Danh sách máy chủ, database hoặc bucket lưu trữ nghi ngờ bị xâm nhập và thời điểm phát hiện đầu tiên."
    },
    {
      "field": "Quyền quản trị Cloud/Hypervisor",
      "detail": "Quyền ngắt card mạng (Security Group / VPC) mà không cần tắt nguồn ngay lập tức."
    },
    {
      "field": "Kho lưu trữ bản sao lưu sạch (Immutable Backup)",
      "detail": "Vị trí bản sao lưu ngoài site (S3/R2 có Object Lock) và thời điểm bản backup sạch gần nhất."
    },
    {
      "field": "Đầu mối liên lạc khẩn cấp",
      "detail": "Danh sách lãnh đạo, đội kỹ thuật, pháp chế và đơn vị ứng cứu sự cố (nếu cần báo cáo)."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Cô lập tức thì (Containment) - Ngắt lây lan mà không xóa dấu vết",
      "actions": [
        "Ngắt kết nối mạng của máy chủ bị nhiễm ngay tại tầng Cloud Security Group / Firewall (chặn toàn bộ lưu lượng vào/ra, giữ lại kết nối Console quản trị nếu cần) để ngăn mã độc lây ngang sang máy chủ khác hoặc mã hóa tiếp kho backup.",
        "KHÔNG tắt nguồn đột ngột (Power Off) hoặc format đĩa ngay nếu cần điều tra pháp y số; hãy tạo Snapshot ổ đĩa hiện tại để lưu bằng chứng."
      ]
    },
    {
      "stepTitle": "Bảo vệ kho sao lưu và thu hồi toàn bộ khóa truy cập",
      "actions": [
        "Kiểm tra ngay trạng thái kho backup offsite (S3/R2), tạm khóa hoặc xoay vòng toàn bộ Access Key/API Token/SSH Key/Database Password từng lưu trên máy chủ bị nhiễm.",
        "Xác định mốc thời gian kẻ tấn công bắt đầu xâm nhập (Patient Zero) để chọn bản sao lưu sạch trước thời điểm đó."
      ]
    },
    {
      "stepTitle": "Điều tra nguyên nhân xâm nhập (Root Cause Analysis)",
      "actions": [
        "Kiểm tra nhật ký đăng nhập (/var/log/auth.log), lịch sử lệnh, cronjob, systemd service lạ và các cổng dịch vụ từng mở công khai (SSH password, Redis không mật khẩu, lỗ hổng RCE trong web app).",
        "Kiểm tra xem dữ liệu nhạy cảm có dấu hiệu bị đánh cắp ra ngoài (Exfiltration) trước khi mã hóa hay không để đánh giá nghĩa vụ thông báo theo quy định bảo vệ dữ liệu."
      ]
    },
    {
      "stepTitle": "Dựng lại hạ tầng sạch (Clean Rebuild) và Khôi phục dữ liệu",
      "actions": [
        "TUYỆT ĐỐI không chỉ giải mã hoặc xóa file độc trên máy chủ cũ để dùng tiếp; phải khởi tạo VPS mới hoàn toàn từ image sạch và gia cố bảo mật (Hardening Baseline).",
        "Vá triệt để lỗ hổng gốc, đổi mới 100% mật khẩu/API key rồi mới thực hiện khôi phục dữ liệu từ bản sao lưu sạch đã kiểm tra toàn vẹn."
      ]
    },
    {
      "stepTitle": "Giám sát tăng cường hậu sự cố và rút kinh nghiệm",
      "actions": [
        "Theo dõi sát lưu lượng mạng, log xác thực và tính toàn vẹn file trong 14 ngày sau khi mở lại dịch vụ.",
        "Lập báo cáo Post-Mortem ghi rõ diễn biến, thời gian khôi phục và các cải tiến phòng ngừa (bật MFA, tách mạng VPN, backup immutable)."
      ]
    }
  ],
  "rules": [
    "Nguyên tắc Không tái sử dụng máy chủ nhiễm mã độc: Một máy chủ đã bị chiếm quyền root không còn đáng tin cậy; bắt buộc Rebuild từ đầu.",
    "Nguyên tắc Tách ly Backup: Quyền ghi từ máy chủ Production lên S3/R2 chỉ được phép PUT/tạo mới, KHÔNG được phép DELETE hoặc tắt Object Lock.",
    "Không khuyến khích trả tiền chuộc vì không có gì đảm bảo lấy lại được dữ liệu và thường trở thành mục tiêu tấn công lặp lại."
  ],
  "pitfalls": [
    "Hoảng loạn format lại VPS ngay lập tức, làm mất sạch log điều tra nguyên nhân dẫn đến khi dựng lại vẫn bị tấn công qua đúng lỗ hổng cũ.",
    "Khôi phục bản backup lên môi trường mới nhưng vẫn giữ nguyên mật khẩu DB, API Key cũ vốn đã bị kẻ tấn công lấy cắp.",
    "Mount trực tiếp ổ backup (NFS/SMB/S3fs) vào VPS Production với quyền ghi/xóa, khiến Ransomware mã hóa luôn cả bản backup."
  ],
  "checklist": [
    "Biên bản cô lập mạng và Snapshot bảo toàn chứng cứ máy chủ bị sự cố.",
    "Danh sách toàn bộ khóa bí mật/mật khẩu đã được thu hồi và cấp mới.",
    "Báo cáo xác định lỗ hổng gốc (Root Cause) và phương án vá triệt để.",
    "Hạ tầng mới dựng sạch sẽ, đã khôi phục dữ liệu từ bản backup sạch và bật giám sát tăng cường."
  ]
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def export_markdown_report(payload: Dict[str, Any], out_path: Path) -> None:
    """Write a complete Markdown audit and checklist report to disk."""
    validation = validate_payload(payload)
    sections = [
        render_runbook(payload),
        "",
        "## Readiness Assessment",
        f"- Ready: {validation['ready']}",
        f"- Readiness Score: {validation['readinessPercent']}%",
        f"- Missing Fields: {', '.join(validation['missingFields']) or 'None'}",
        "",
        "## Key Rules & Guardrails",
    ]
    for rule in SKILL_SPEC["rules"]:
        sections.append(f"- {rule}")
    sections.append("")
    sections.append("## Common Pitfalls")
    for pitfall in SKILL_SPEC["pitfalls"]:
        sections.append(f"- {pitfall}")
    out_path.write_text("\n".join(sections) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
