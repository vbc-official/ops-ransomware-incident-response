#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="441"
SKILL_SLUG="ops-ransomware-incident-response"
REPO_URL="https://github.com/vbc-official/ops-ransomware-incident-response.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "Dấu hiệu & Phạm vi ảnh hưởng" "Danh sách máy chủ, database hoặc bucket lưu trữ nghi ngờ bị xâm nhập và thời điểm phát hiện đầu tiên."
  printf '  - %s: %s\n' "Quyền quản trị Cloud/Hypervisor" "Quyền ngắt card mạng (Security Group / VPC) mà không cần tắt nguồn ngay lập tức."
  printf '  - %s: %s\n' "Kho lưu trữ bản sao lưu sạch (Immutable Backup)" "Vị trí bản sao lưu ngoài site (S3/R2 có Object Lock) và thời điểm bản backup sạch gần nhất."
  printf '  - %s: %s\n' "Đầu mối liên lạc khẩn cấp" "Danh sách lãnh đạo, đội kỹ thuật, pháp chế và đơn vị ứng cứu sự cố (nếu cần báo cáo)."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Biên bản cô lập mạng và Snapshot bảo toàn chứng cứ máy chủ bị sự cố."
  printf '%s\n' "2. [ ] Danh sách toàn bộ khóa bí mật/mật khẩu đã được thu hồi và cấp mới."
  printf '%s\n' "3. [ ] Báo cáo xác định lỗ hổng gốc (Root Cause) và phương án vá triệt để."
  printf '%s\n' "4. [ ] Hạ tầng mới dựng sạch sẽ, đã khôi phục dữ liệu từ bản backup sạch và bật giám sát tăng cường."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac
