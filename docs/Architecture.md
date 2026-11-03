# Kiến trúc SOC Lab Wazuh

## Luồng dữ liệu

Phép thử trên Windows VM → Windows endpoint → Sysmon Operational Event Channel → Wazuh Agent → Wazuh Manager trên Ubuntu → decoder và local rules → Filebeat → Wazuh Indexer → Wazuh Dashboard / Threat Hunting.

## Vai trò các thành phần

- **Windows endpoint:** chạy các ứng dụng và process được giám sát.
- **Sysmon:** ghi telemetry Windows. Project hiện tập trung vào Event ID 1 (Process Create) và trường CommandLine.
- **Wazuh Agent:** đọc channel Microsoft-Windows-Sysmon/Operational theo log format eventchannel và chuyển event đến Manager.
- **Wazuh Manager:** giải mã event, áp dụng built-in rules và custom rules.
- **Filebeat và Wazuh Indexer:** chuyển tiếp và lập chỉ mục alert để tìm kiếm.
- **Wazuh Dashboard:** giao diện tìm alert tại **Threat intelligence → Threat hunting → Events**.

Kali có thể dùng làm SSH client quản trị Ubuntu. Kali không nằm trong luồng thu thập event từ Windows và không cần để phát sinh test event.

## Cấu hình lab đã quan sát

Các giá trị dưới đây được báo cáo hoặc quan sát trong một phiên kiểm tra; không phải cấu hình mặc định cho mọi người tái dựng.

| Thành phần | Giá trị đã ghi nhận |
|---|---|
| Wazuh central components | Wazuh 4.9.2; Manager, Indexer và Dashboard báo active |
| Địa chỉ Manager | 192.168.170.132 tại thời điểm kiểm tra |
| Windows Agent | Tên Windows-Victim, ID 001, trạng thái Active |
| Windows services | Sysmon64 và WazuhSvc báo Running |
| Sysmon source | Microsoft-Windows-Sysmon/Operational đã khai báo trong agent |
| Custom detection | Rule 100100, level 12, có alert từ Windows-Victim |

Các IP là địa chỉ NAT riêng, có thể đổi khi DHCP cấp lại. Hãy thay bằng placeholder trong hướng dẫn tái dựng.

## Ví dụ luồng detection

Với phép thử PowerShell encoded marker:

1. PowerShell khởi chạy cùng tham số -EncodedCommand và chỉ in một chuỗi vô hại.
2. Sysmon ghi Process Create event.
3. Wazuh Agent chuyển event về Manager.
4. Local rule 100100 dùng parent SID 61603 và trường win.eventdata.commandLine để tạo alert level 12.
5. Alert xuất hiện trong Threat Hunting với agent.name là Windows-Victim và rule.id là 100100.

JSON alert do người dùng cung cấp cho lần kiểm tra này có ba alert rule 100100. Một alert được mở chi tiết chứa command line encoded; payload Base64 giải mã thành Write-Output LAB-ENCODED-TEST.

## Giới hạn và giả định

- Khả năng thu thập phụ thuộc Sysmon config. Không có Event ID 1 thì các detection dựa trên command line không hoạt động.
- Parent rule ID và tên field có thể khác theo Wazuh ruleset version. Đối chiếu lại khi đổi version.
- Custom rules hiện khớp một số chuỗi command line; chúng không chứng minh process đã thực hiện hành vi tương ứng.
- Marker test chỉ kiểm tra logic match, không chứng minh đã dump credential, thay đổi trạng thái Defender hay chạy Atomic Red Team.
- Chi tiết mã hóa và luồng truyền agent phụ thuộc cấu hình hiệu lực; tài liệu này không khẳng định cipher suite chưa được xác minh.

Xem SETUP.md để biết hướng dẫn dựng và kiểm chứng.

