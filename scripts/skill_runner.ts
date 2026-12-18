import fs from "node:fs";
import path from "node:path";

export interface SkillInputSpec {
  field: string;
  detail: string;
}

export interface WorkflowStepSpec {
  stepTitle: string;
  actions: string[];
}

export interface SkillSpecification {
  id: string;
  slug: string;
  title: string;
  description: string;
  category: string;
  language: string;
  inputsRequired: SkillInputSpec[];
  workflowSteps: WorkflowStepSpec[];
  rules: string[];
  pitfalls: string[];
  checklist: string[];
}

export interface ValidationSummary {
  slug: string;
  ready: boolean;
  readinessPercent: number;
  presentFields: string[];
  missingFields: string[];
}

export const SKILL_SPEC: SkillSpecification = {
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
};

export function createInputTemplate(): Record<string, string> {
  const template: Record<string, string> = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    template[item.field] = "";
  }
  return template;
}

export function validateSkillInput(payload: Record<string, unknown>): ValidationSummary {
  const presentFields: string[] = [];
  const missingFields: string[] = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const raw = payload[item.field];
    const hasValue = raw !== undefined && raw !== null && String(raw).trim().length > 0;
    if (hasValue) presentFields.push(item.field);
    else missingFields.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const readinessPercent = total > 0 ? Math.round((presentFields.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missingFields.length === 0, readinessPercent, presentFields, missingFields };
}

function runCli(): void {
  const args = process.argv.slice(2);
  if (args.includes("--checklist")) {
    console.log(SKILL_SPEC.checklist.map((item, idx) => `${idx + 1}. [ ] ${item}`).join("\n"));
    return;
  }
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const outPath = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(outPath, JSON.stringify(createInputTemplate(), null, 2) + "\n", "utf8");
    console.log("Wrote template:", outPath);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")) as Record<string, unknown>;
    const result = validateSkillInput(parsed);
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    inputs: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (process.argv[1] && process.argv[1].endsWith("skill_runner.ts")) {
  runCli();
}
