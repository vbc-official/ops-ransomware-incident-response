---
name: ops-ransomware-incident-response
description: >-
  Kích hoạt khi: Phát hiện hàng loạt tệp trên máy chủ bị đổi đuôi lạ (.locked, .enc) kèm tệp đòi tiền chuộc (README_DECRYPT.txt). Kịch bản ứng cứu sự cố khẩn cấp (Incident Response Playbook) khi phát hiện máy chủ hoặc hệ thống lưu trữ bị mã hóa tống tiền (Ransomware) hoặc có dấu hiệu xâm nhập: cô lập mạng tức thì, bảo toàn chứng cứ, rà soát lỗ hổng gốc và phục hồi sạch từ bản sao lưu 3-2-1. Đầu ra: Biên bản cô lập mạng và Snapshot bảo toàn chứng cứ máy chủ bị sự cố.
---

# Quy trình cô lập, điều tra và khôi phục hệ thống khi bị tấn công Ransomware

> **Nhóm chuyên môn:** Hạ tầng Cloud, VPS, DevOps & SecOps | **Repository:** `vbc-official/ops-ransomware-incident-response`

## 1. Khi nào kích hoạt
- Phát hiện hàng loạt tệp trên máy chủ bị đổi đuôi lạ (.locked, .enc) kèm tệp đòi tiền chuộc (README_DECRYPT.txt).
- Hệ thống giám sát báo I/O đĩa tăng vọt bất thường kèm tiến trình lạ mã hóa file hoặc xóa bản sao lưu.
- Cần diễn tập quy trình ứng phó sự cố Ransomware định kỳ cho đội vận hành và an toàn thông tin.

## 2. Căn cứ pháp lý & Chuẩn nghiệp vụ
- NIST SP 800-61 Rev. 2 (Computer Security Incident Handling Guide): 4 giai đoạn Preparation - Detection & Analysis - Containment, Eradication & Recovery - Post-Incident Activity.
- CISA StopRansomware Guide về cô lập mạng, không trả tiền chuộc và bảo toàn bằng chứng điều tra.
- Nghị định 85/2016/NĐ-CP và Quyết định 05/2017/QĐ-TTg về quy trình ứng cứu sự cố an toàn thông tin mạng tại Việt Nam.

## 3. Dữ liệu đầu vào cần thu thập
| Thông tin cần có | Mô tả & Yêu cầu cụ thể |
| :--- | :--- |
| **Dấu hiệu & Phạm vi ảnh hưởng** | Danh sách máy chủ, database hoặc bucket lưu trữ nghi ngờ bị xâm nhập và thời điểm phát hiện đầu tiên. |
| **Quyền quản trị Cloud/Hypervisor** | Quyền ngắt card mạng (Security Group / VPC) mà không cần tắt nguồn ngay lập tức. |
| **Kho lưu trữ bản sao lưu sạch (Immutable Backup)** | Vị trí bản sao lưu ngoài site (S3/R2 có Object Lock) và thời điểm bản backup sạch gần nhất. |
| **Đầu mối liên lạc khẩn cấp** | Danh sách lãnh đạo, đội kỹ thuật, pháp chế và đơn vị ứng cứu sự cố (nếu cần báo cáo). |

## 4. Quy trình thực hiện từng bước
### Bước 1: Cô lập tức thì (Containment) - Ngắt lây lan mà không xóa dấu vết
  - Ngắt kết nối mạng của máy chủ bị nhiễm ngay tại tầng Cloud Security Group / Firewall (chặn toàn bộ lưu lượng vào/ra, giữ lại kết nối Console quản trị nếu cần) để ngăn mã độc lây ngang sang máy chủ khác hoặc mã hóa tiếp kho backup.
  - KHÔNG tắt nguồn đột ngột (Power Off) hoặc format đĩa ngay nếu cần điều tra pháp y số; hãy tạo Snapshot ổ đĩa hiện tại để lưu bằng chứng.

### Bước 2: Bảo vệ kho sao lưu và thu hồi toàn bộ khóa truy cập
  - Kiểm tra ngay trạng thái kho backup offsite (S3/R2), tạm khóa hoặc xoay vòng toàn bộ Access Key/API Token/SSH Key/Database Password từng lưu trên máy chủ bị nhiễm.
  - Xác định mốc thời gian kẻ tấn công bắt đầu xâm nhập (Patient Zero) để chọn bản sao lưu sạch trước thời điểm đó.

### Bước 3: Điều tra nguyên nhân xâm nhập (Root Cause Analysis)
  - Kiểm tra nhật ký đăng nhập (/var/log/auth.log), lịch sử lệnh, cronjob, systemd service lạ và các cổng dịch vụ từng mở công khai (SSH password, Redis không mật khẩu, lỗ hổng RCE trong web app).
  - Kiểm tra xem dữ liệu nhạy cảm có dấu hiệu bị đánh cắp ra ngoài (Exfiltration) trước khi mã hóa hay không để đánh giá nghĩa vụ thông báo theo quy định bảo vệ dữ liệu.

### Bước 4: Dựng lại hạ tầng sạch (Clean Rebuild) và Khôi phục dữ liệu
  - TUYỆT ĐỐI không chỉ giải mã hoặc xóa file độc trên máy chủ cũ để dùng tiếp; phải khởi tạo VPS mới hoàn toàn từ image sạch và gia cố bảo mật (Hardening Baseline).
  - Vá triệt để lỗ hổng gốc, đổi mới 100% mật khẩu/API key rồi mới thực hiện khôi phục dữ liệu từ bản sao lưu sạch đã kiểm tra toàn vẹn.

### Bước 5: Giám sát tăng cường hậu sự cố và rút kinh nghiệm
  - Theo dõi sát lưu lượng mạng, log xác thực và tính toàn vẹn file trong 14 ngày sau khi mở lại dịch vụ.
  - Lập báo cáo Post-Mortem ghi rõ diễn biến, thời gian khôi phục và các cải tiến phòng ngừa (bật MFA, tách mạng VPN, backup immutable).

## 5. Công thức & Quy tắc kiểm soát
- Nguyên tắc Không tái sử dụng máy chủ nhiễm mã độc: Một máy chủ đã bị chiếm quyền root không còn đáng tin cậy; bắt buộc Rebuild từ đầu.
- Nguyên tắc Tách ly Backup: Quyền ghi từ máy chủ Production lên S3/R2 chỉ được phép PUT/tạo mới, KHÔNG được phép DELETE hoặc tắt Object Lock.
- Không khuyến khích trả tiền chuộc vì không có gì đảm bảo lấy lại được dữ liệu và thường trở thành mục tiêu tấn công lặp lại.

## 6. Lỗi thường gặp & Checklist nghiệm thu
### Lỗi thực tế cần tránh
- [!] Hoảng loạn format lại VPS ngay lập tức, làm mất sạch log điều tra nguyên nhân dẫn đến khi dựng lại vẫn bị tấn công qua đúng lỗ hổng cũ.
- [!] Khôi phục bản backup lên môi trường mới nhưng vẫn giữ nguyên mật khẩu DB, API Key cũ vốn đã bị kẻ tấn công lấy cắp.
- [!] Mount trực tiếp ổ backup (NFS/SMB/S3fs) vào VPS Production với quyền ghi/xóa, khiến Ransomware mã hóa luôn cả bản backup.

### Checklist đầu ra bắt buộc
- [ ] Biên bản cô lập mạng và Snapshot bảo toàn chứng cứ máy chủ bị sự cố.
- [ ] Danh sách toàn bộ khóa bí mật/mật khẩu đã được thu hồi và cấp mới.
- [ ] Báo cáo xác định lỗ hổng gốc (Root Cause) và phương án vá triệt để.
- [ ] Hạ tầng mới dựng sạch sẽ, đã khôi phục dữ liệu từ bản backup sạch và bật giám sát tăng cường.
