# Hướng dẫn dựng và kiểm chứng lab

Tài liệu này mô tả một SOC lab nhỏ chạy trên VM biệt lập. Các hướng dẫn dùng biến mẫu để người đọc tự thay bằng địa chỉ của lab mình.

## 1. Sơ đồ và yêu cầu

| VM | Vai trò | Cấu hình gợi ý |
|---|---|---|
| Ubuntu Server | Wazuh Manager, Indexer, Dashboard all-in-one | 2–4 vCPU, 6–8 GB RAM, 50 GB disk |
| Windows 10/11 | Wazuh Agent và Sysmon endpoint | 2 vCPU, 4 GB RAM, 40 GB disk |
| Kali Linux (tùy chọn) | SSH client để quản trị Ubuntu | Không cần để tạo event Windows |

Dùng mạng NAT riêng hoặc host-only và tạo snapshot trước khi thay đổi lab. Ghi lại địa chỉ Manager dưới dạng biến WAZUH_MANAGER_IP; địa chỉ VM có thể đổi sau khi DHCP cấp lại. Môi trường project đã kiểm tra dùng Wazuh 4.9.2 và agent tên Windows-Victim. Chưa ghi nhận chính xác bản Ubuntu và Windows, vì vậy hãy ghi lại các phiên bản này khi tái dựng.

## 2. Cài Wazuh all-in-one

Để tái dựng phiên bản lịch sử của project, dùng Wazuh 4.9.x tương thích và tài liệu đúng phiên bản. Không triển khai phiên bản cũ trên máy hướng Internet hoặc hệ thống production.

Mẫu lệnh cài đặt chính thức:

    curl -sO https://packages.wazuh.com/4.9/wazuh-install.sh
    less wazuh-install.sh
    sudo bash ./wazuh-install.sh -a

Trình cài đặt hiển thị URL Dashboard và thông tin đăng nhập ban đầu. Nó tạo wazuh-install-files.tar trong thư mục chạy lệnh. Giữ archive đó riêng tư, tuyệt đối không commit. Mở https://<WAZUH_MANAGER_IP> từ trình duyệt có thể truy cập mạng lab.

Kiểm tra các dịch vụ trên Ubuntu:

    sudo systemctl is-active wazuh-manager
    sudo systemctl is-active wazuh-indexer
    sudo systemctl is-active wazuh-dashboard
    sudo /var/ossec/bin/wazuh-control info

## 3. Cài Sysmon trên Windows

Tải Sysmon từ [Microsoft Sysinternals](https://learn.microsoft.com/sysinternals/downloads/sysmon), xem xét package rồi cài trong PowerShell chạy quyền Administrator:

    .\Sysmon64.exe -accepteula -i
    Get-Service Sysmon64

Cấu hình mặc định của Sysmon ghi nhận Process Create (Event ID 1). Nếu dùng custom config, lưu XML chính xác cùng phiên bản và nguồn trong repository; tránh phụ thuộc âm thầm vào cấu hình tải từ URL có thể thay đổi.

Xác nhận Event ID 1 được ghi:

    Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-Sysmon/Operational'
        Id = 1
        StartTime = (Get-Date).AddMinutes(-10)
    } -MaxEvents 5 | Select-Object TimeCreated, Id, ProviderName

## 4. Cài và đăng ký Wazuh Windows Agent

Trong Dashboard, mở **Agents management → Deploy new agent**, chọn Windows và nhập địa chỉ WAZUH_MANAGER_IP. Dùng agent version tương thích với Manager; hãy ghim version khi ghi lại quy trình tái dựng. Không đưa registration password hoặc generated key vào repository.

Sau khi cài, kiểm tra service trên Windows:

    Get-Service WazuhSvc

Trên Ubuntu, kiểm tra agent đã đăng ký và đang hoạt động:

    sudo /var/ossec/bin/agent_control -l

Kết quả mong đợi là Windows agent với đúng tên đã cấu hình và trạng thái Active.

## 5. Cấu hình thu thập Sysmon Event Channel

Trên Windows, mở với quyền Administrator tệp C:\Program Files (x86)\ossec-agent\ossec.conf. Thêm block sau bên trong thẻ ossec_config:

    <localfile>
      <location>Microsoft-Windows-Sysmon/Operational</location>
      <log_format>eventchannel</log_format>
    </localfile>

Khởi động lại agent:

    Restart-Service WazuhSvc

Xác nhận cấu hình channel và trạng thái services:

    Select-String -Path 'C:\Program Files (x86)\ossec-agent\ossec.conf' `
      -Pattern 'Microsoft-Windows-Sysmon/Operational|eventchannel'
    Get-Service WazuhSvc, Sysmon64

## 6. Cài custom Wazuh rules

Sao chép nội dung từ wazuh-rules/local_rules.xml vào /var/ossec/etc/rules/local_rules.xml trên Manager. Sao lưu file hiện có trước và giữ lại các local rules khác. Đảm bảo rule ID thuộc dải local và không trùng với rule đã cài.

Kiểm tra cấu hình analysis trước khi restart:

    sudo /var/ossec/bin/wazuh-analysisd -t

Nếu kiểm tra thành công, restart Manager:

    sudo systemctl restart wazuh-manager
    sudo systemctl is-active wazuh-manager

Rules trong repository dùng parent rule ID 61603 cho Sysmon process-creation event và trường win.eventdata.commandLine. Đối chiếu parent ID và field với event thực tế/ruleset đang cài trước khi chuyển sang phiên bản Wazuh khác.

## 7. Phép thử marker command line an toàn

Các lệnh sau tạo process event có chuỗi phù hợp với rule. Chúng **không dump LSASS, không chạy Mimikatz và không thay đổi cài đặt Windows Defender**. Chúng chỉ xác minh logic khớp command line; không tái hiện đầy đủ hành vi ATT&CK và không được tính là đã chạy Atomic Red Team.

Chạy từng lệnh trong PowerShell trên Windows endpoint. Sau đó mở Dashboard **Threat intelligence → Threat hunting → Events**, chọn khoảng thời gian gần đây và tìm rule.id tương ứng.

### Rule 100100 — PowerShell encoded (T1059.001)

    $payload = 'Write-Output LAB-ENCODED-TEST'
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($payload))
    powershell.exe -NoProfile -EncodedCommand $encoded

Tìm rule.id:100100. Alert mong đợi có agent Windows-Victim, level 12 và command line chứa -EncodedCommand.

### Rule 100101 — marker chỉ dấu Mimikatz (T1003.001)

    $marker = 'sekurlsa::logonpasswords'
    powershell.exe -NoProfile -Command "Write-Output '$marker'"

Tìm rule.id:100101. Đây chỉ là kiểm tra chuỗi; không truy cập dữ liệu credential. Rule XML hiện tại chưa có pattern ProcDump.

### Rule 100102 — marker command line Defender (T1562.001)

    $marker = 'Set-MpPreference -DisableRealtimeMonitoring $true'
    powershell.exe -NoProfile -Command "Write-Output '$marker'"

Tìm rule.id:100102. Lệnh chỉ in marker; không gọi cmdlet Set-MpPreference và không tắt Defender.

Với mỗi alert, mở chi tiết và lưu các trường timestamp, agent.name, rule.id, rule.level, data.win.eventdata.image, data.win.eventdata.commandLine. Chỉ giữ bằng chứng đã làm sạch khi đưa lên repository công khai.

## 8. Xử lý lỗi thường gặp

| Hiện tượng | Kiểm tra |
|---|---|
| Không có Sysmon Event ID 1 cục bộ | Xác nhận Sysmon64 đang chạy, channel đúng và có process mới sau thời điểm bắt đầu truy vấn. |
| Có Sysmon event cục bộ nhưng Wazuh không nhận | Xác nhận WazuhSvc đang chạy, block channel nằm trong ossec_config và Windows-Victim Active trong agent_control -l. |
| Wazuh nhận event nhưng không có custom alert | Kiểm tra parent SID, tên field, regex, log phân tích Manager và thử lại bằng marker an toàn. |
| Dashboard không có alert cần tìm | Chọn thời gian sau phép thử, bỏ các filter không liên quan, refresh và kiểm tra đúng rule.id. manager.name là Manager; agent.name là endpoint. |

## 9. Bằng chứng và cách mô tả kết quả

Để kết quả dùng được trong portfolio, lưu phiên bản các thành phần, thời gian và timezone, loại phép thử, Sysmon Event ID, agent, Wazuh rule ID/level cùng ảnh hoặc JSON alert đã làm sạch. Phân biệt rõ marker test với Atomic Red Team. Chỉ khẳng định độ chính xác sau khi đánh giá true positive và false positive trên tập test được mô tả.

## Tài liệu tham khảo

- [Wazuh Quickstart](https://documentation.wazuh.com/current/quickstart.html)
- [Cài Wazuh Agent trên Windows](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html)
- [Biến triển khai Windows Agent](https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/deployment-variables/deployment-variables-windows.html)
- [Microsoft Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon)
- [Sigma documentation](https://sigmahq.io/docs/)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)

