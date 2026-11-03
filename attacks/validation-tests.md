# Kế hoạch kiểm chứng detection

## Phạm vi và thuật ngữ

Các lệnh dưới đây là **phép thử marker command line vô hại**, không phải bài Atomic Red Team. Chúng tạo Sysmon Process Create event có chuỗi mà Wazuh rules đang tìm kiếm. Các phép thử không dump credential, không gọi Mimikatz và không thay đổi cấu hình Windows Defender.

Không mô tả marker test là đã chạy Atomic Red Team hoặc tái hiện đầy đủ hành vi ATT&CK. Atomic Red Team là bước tùy chọn tiếp theo; nếu sử dụng, hãy đọc đúng test và cleanup, ghim version của repository, tạo snapshot VM riêng và ghi lại test ID cùng kết quả.

## Trước khi test

1. Chỉ dùng Windows VM lab biệt lập.
2. Xác nhận Sysmon64 và WazuhSvc đang chạy.
3. Xác nhận Event ID 1 được ghi vào Microsoft-Windows-Sysmon/Operational.
4. Xác nhận Wazuh Manager liệt kê endpoint ở trạng thái Active.
5. Ghi thời gian chạy và chọn cùng khoảng thời gian trong Threat Hunting.

## Các test case

Chạy từng case một trong PowerShell trên Windows endpoint. Sau mỗi lệnh, lọc rule.id tương ứng tại **Threat intelligence → Threat hunting → Events** và mở chi tiết event.

### T1059.001 — PowerShell encoded, rule 100100

    $payload = 'Write-Output LAB-ENCODED-TEST'
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($payload))
    powershell.exe -NoProfile -EncodedCommand $encoded

Kết quả mong đợi: Sysmon Event ID 1 cho PowerShell và Wazuh alert rule.id 100100, level 12, agent Windows-Victim.

### T1003.001 — Chuỗi chỉ dấu Mimikatz, rule 100101

    $marker = 'sekurlsa::logonpasswords'
    powershell.exe -NoProfile -Command "Write-Output '$marker'"

Kết quả mong đợi: process command line có marker và, nếu parent rule/field khớp, Wazuh alert rule.id 100101. Phép thử không truy cập LSASS hoặc lấy credential. Nó chỉ kiểm tra signature command line. XML hiện tại chưa có pattern ProcDump.

### T1562.001 — Marker command line Defender, rule 100102

    $marker = 'Set-MpPreference -DisableRealtimeMonitoring $true'
    powershell.exe -NoProfile -Command "Write-Output '$marker'"

Kết quả mong đợi: process command line có marker và, nếu rule khớp, alert rule.id 100102. Lệnh chỉ in chuỗi; không gọi Defender cmdlet và không thay đổi trạng thái bảo vệ.

## Biểu mẫu ghi kết quả

| Trường | Kết quả |
|---|---|
| Test case / ATT&CK technique | |
| Loại test (marker hoặc Atomic Red Team) | |
| Ngày giờ và timezone | |
| Windows endpoint / agent name | |
| Sysmon Event ID | |
| Wazuh rule ID và level | |
| Có command-line marker như mong đợi | |
| Có alert | |
| Ảnh hoặc tham chiếu event đã làm sạch | |
| Ghi chú / khả năng false positive | |

Không đưa password, token, raw memory hoặc dữ liệu endpoint không liên quan vào evidence. Một marker test thành công chỉ xác nhận rule khớp chuỗi đó; nó không đo độ chính xác và không chứng minh hành vi ATT&CK thực sự đã diễn ra.

