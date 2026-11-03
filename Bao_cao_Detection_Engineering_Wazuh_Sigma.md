# BÁO CÁO DỰ ÁN DETECTION ENGINEERING

> **Xây dựng SOC Lab & Phát triển Luật phát hiện với Wazuh SIEM, Microsoft Sysmon & Sigma Rules**

| Lĩnh vực | An toàn thông tin – Blue Team / SOC & Detection Engineering |
| --- | --- |
| Công nghệ chính | Wazuh SIEM 4.9.2, Microsoft Sysmon v15.22, Sigma Rules, PCRE2 Regex, MITRE ATT&CK Framework, PowerShell |
| Môi trường thực nghiệm | Ubuntu Server 24.04 LTS (SIEM Server) & Windows 10 Home (Victim Endpoint) |
| Tài liệu tham chiếu | MITRE ATT&CK Framework, SigmaHQ Repository, Microsoft Sysinternals |

## 1. Mục tiêu dự án

Xây dựng môi trường SOC Lab (Security Operations Center) tập trung nhằm nghiên cứu, phát triển và chuẩn hóa các quy tắc phát hiện tấn công (Detection Rules) theo chuẩn công nghiệp. Thay vì chỉ thu thập log thụ động, dự án tập trung vào vai trò của một Detection Engineer:

- 1. Thu thập Telemetry: Thu thập dữ liệu telemetry độ chi tiết cao từ máy trạm Windows 10 thông qua Microsoft Sysmon (Process Creation - Event ID 1) và Wazuh Agent.
- 2. Mô phỏng Tấn công: Mô phỏng hành vi tấn công thực tế (Adversary Emulation) mô phỏng các nhóm APT bằng PowerShell và Atomic Red Team.
- 3. Thiết kế Luật: Chuyển đổi quy tắc Sigma Rules thành luật phát hiện tùy chỉnh (Custom XML Rules) trên Wazuh bằng biểu thức chính quy PCRE2.
- 4. Ánh xạ MITRE ATT&CK: Kích hoạt và phân loại cảnh báo trên Wazuh SIEM, tự động gắn thẻ (mapping) với các kỹ thuật trong ma trận MITRE ATT&CK.
- 5. Tối ưu hóa Luật: Phân tích loại trừ dương tính giả (False Positives) và đánh giá độ bao phủ phát hiện (Detection Coverage).
## 2. Kiến trúc Hệ thống & Luồng Dữ liệu (Telemetry Flow)

Toàn bộ luồng dữ liệu từ lúc xảy ra hành vi trên endpoint cho đến khi sinh cảnh báo trên SIEM Dashboard được tổ chức chặt chẽ theo mô hình:

```
[Adversary Emulation / PowerShell] 
           │ (Thực thi lệnh/tấn công)
           ▼
[Windows Endpoint: DESKTOP-0BJSQL8]
           │ (Driver SysmonDrv bắt tiến trình)
           ▼
[Microsoft Sysmon Event Channel] ──> Event ID 1 (Image, CommandLine, ParentCommandLine)
           │
           ▼
[Wazuh Windows Agent (WazuhSvc)] ──> Đọc qua Windows Event Log API (eventchannel)
           │
           ▼ (Cổng TCP 1514 - Kết nối mã hóa TLS)
[Wazuh Manager (Ubuntu Server)]  ──> Engine analysisd giải mã (Decoders) & khớp Custom Rules
           │
           ▼
[Wazuh Indexer / Dashboard]      ──> Lập chỉ mục Alert JSON, Trực quan hóa Threat Hunting & MITRE ATT&CK
```

## 3. Môi trường Lab Thực nghiệm

Các máy ảo được cấu hình độc lập trong mạng NAT Lab biệt lập, đảm bảo an toàn tuyệt đối và tính tái hiện cao:

| Thành phần | Hệ điều hành | Địa chỉ IP | Dịch vụ cài đặt | Vai trò |
| --- | --- | --- | --- | --- |
| Wazuh Server | Ubuntu Server 24.04 LTS | 192.168.170.132 | wazuh-manager, wazuh-indexer, wazuh-dashboard, filebeat v4.9.2 | SIEM All-In-One & Detection Engine |
| Victim Endpoint | Windows 10 Home (10.0.19045) | 192.168.170.140 | Microsoft Sysmon v15.22, Wazuh Agent v4.9.2 | Target Endpoint / Telemetry Source |

## 4. Nhật ký Triển khai Lab Chi tiết (Hands-on Deployment Log)

Phần này ghi lại chi tiết toàn bộ các bước thao tác, giải thích ý nghĩa kỹ thuật của từng câu lệnh và đối chiếu kết quả minh chứng từ môi trường thực tế.

### 4.1. Giai đoạn 0: Dọn dẹp sạch (Clean Reset) trên các Máy ảo

Mục đích: Để chuẩn bị môi trường cài đặt mới mà không cần cài lại hệ điều hành, toàn bộ các thành phần cũ được gỡ bỏ triệt để:

- Thao tác Ubuntu: Trên Ubuntu Server: Dừng các dịch vụ hệ thống và dùng lệnh 'apt purge' để xóa toàn bộ cấu hình, chứng chỉ SSL cũ và database Indexer:
```bash
sudo systemctl stop wazuh-dashboard wazuh-indexer wazuh-manager filebeat 2>/dev/null
sudo apt-get purge -y wazuh-manager wazuh-indexer wazuh-dashboard filebeat
sudo rm -rf /var/ossec /var/lib/wazuh-* /var/log/wazuh-* /etc/wazuh-* /etc/filebeat
```

- Thao tác Windows: Trên Windows 10 Endpoint: Gỡ bỏ Sysmon driver bằng '-u force', gỡ cài đặt Wazuh Agent qua WMI và xóa sạch thư mục 'ossec-agent':
```powershell
sysmon64.exe -u force
Stop-Service -Name WazuhSvc -Force
$app = Get-WmiObject -Class Win32_Product | Where-Object { $_.Name -like "*Wazuh Agent*" }; if ($app) { $app.Uninstall() }
Remove-Item -Recurse -Force "C:\Program Files (x86)\ossec-agent"
```

### 4.2. Giai đoạn 1: Triển khai Wazuh SIEM All-In-One trên Ubuntu Server

Mục đích: Cài đặt đồng thời Wazuh Manager, OpenSearch Indexer và Web Dashboard trên máy chủ Ubuntu (IP: 192.168.170.132):

```bash
curl -sO https://packages.wazuh.com/4.9/wazuh-install.sh
sudo bash ./wazuh-install.sh -a -i
```

Ý nghĩa kỹ thuật: Giải thích ý nghĩa tham số câu lệnh:

- -a (All-in-one): Chế độ cài đặt All-In-One, tự động sinh chứng chỉ TLS nội bộ và cấu hình kết nối đồng bộ giữa Indexer, Filebeat, Manager và Dashboard.
- -i (Ignore hardware checks): Bỏ qua bước kiểm tra cấu hình phần cứng tối thiểu (yêu cầu mặc định 4GB RAM, 2 Cores), cho phép cài đặt trơn tru trên máy ảo lab cá nhân.
Kết quả mong đợi: Kết quả mong đợi: Quá trình cài đặt kết thúc thành công với mã 0, xuất ra thông tin Web Interface URL (https://192.168.170.132:443), tài khoản admin và mật khẩu ngẫu nhiên.

![Hình 4.1](docs/images/01_wazuh_install_terminal.png)

*Hình 4.1: Quá trình cài đặt tự động Wazuh SIEM 4.9.2 All-In-One hoàn tất trên Ubuntu Server*

![Hình 4.2](docs/images/02_wazuh_dashboard_clean.png)

*Hình 4.2: Giao diện tổng quan Wazuh Dashboard ở trạng thái ban đầu sạch sẽ (Agents Summary: 0)*

### 4.3. Giai đoạn 2: Triển khai Telemetry với Microsoft Sysmon trên Windows 10

Mục đích: Windows Event Log mặc định (Event ID 4688) thiếu các trường dữ liệu quan trọng như toàn bộ câu lệnh (CommandLine đầy đủ), parent process hash, và network connection. Sysmon cung cấp driver tầng kernel 'SysmonDrv' ghi nhận chi tiết Event ID 1 (Process Creation).

Lệnh thực thi (PowerShell Admin): Thực thi tải cấu hình SwiftOnSecurity chuẩn và cài đặt Sysmon dịch vụ hệ thống:

```powershell
New-Item -ItemType Directory -Force -Path "C:\Tools"
Set-Location "C:\Tools"
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile "sysmonconfig.xml"
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "Sysmon.zip"
Expand-Archive -Path "Sysmon.zip" -DestinationPath "C:\Tools" -Force
.\Sysmon64.exe -accepteula -i sysmonconfig.xml
Get-Service -Name Sysmon64
```

Ý nghĩa kỹ thuật: Giải thích ý nghĩa tham số:

- -accepteula: Tự động chấp nhận thỏa thuận người dùng cuối của Microsoft Sysinternals để tiến trình cài đặt không bị treo đợi popup.
- -i sysmonconfig.xml: Nạp file cấu hình XML của SwiftOnSecurity (schema 4.50), giúp lọc bỏ các tiến trình hệ thống định kỳ vô hại, tập trung bắt các tiến trình bất thường (giảm nhiễu/False Positives).
- Get-Service Sysmon64: Xác nhận service đã đăng ký vào Windows Service Control Manager và chuyển sang trạng thái 'Running'.
![Hình 4.3](docs/images/03_sysmon_installed_powershell.png)

*Hình 4.3: Lệnh PowerShell cài đặt Sysmon v15.22 thành công và dịch vụ Sysmon64 báo Running*

![Hình 4.4](docs/images/04_sysmon_event_viewer_id1.png)

*Hình 4.4: Event Viewer ghi nhận sự kiện Process Create (Event ID 1) trên kênh Microsoft-Windows-Sysmon/Operational*

### 4.4. Giai đoạn 3: Cài đặt & Đăng ký Wazuh Agent trên Windows 10

Mục đích: Cài đặt Wazuh Agent lên endpoint, xác thực và đăng ký về Wazuh Manager, đồng thời cấu hình chuyển tiếp kênh 'Microsoft-Windows-Sysmon/Operational' về SIEM:

```powershell
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.9.2-1.msi" -OutFile "$env:TEMP\wazuh-agent.msi"
msiexec.exe /i "$env:TEMP\wazuh-agent.msi" /q WAZUH_MANAGER='192.168.170.132' WAZUH_AGENT_NAME='Windows-Victim'

# Khai báo kênh thu thập Sysmon Event Channel vào file ossec.conf
$confPath = "C:\Program Files (x86)\ossec-agent\ossec.conf"
$sysmonBlock = @"
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
"@
$content = Get-Content $confPath -Raw
if ($content -notmatch "Microsoft-Windows-Sysmon/Operational") {
    $newContent = $content -replace "</ossec_config>", "$sysmonBlock`n</ossec_config>"
    Set-Content -Path $confPath -Value $newContent -Encoding UTF8
}
Start-Service -Name WazuhSvc
Get-Service -Name WazuhSvc
```

Ý nghĩa kỹ thuật: Giải thích ý nghĩa tham số:

- /q: Cài đặt gói Windows Installer ở chế độ nền (quiet mode), không làm phiền người dùng.
- WAZUH_MANAGER='192.168.170.132': Chỉ định địa chỉ IP của Wazuh Manager để Agent gửi gói tin handshake đăng ký ban đầu qua cổng 1515, sau đó truyền log qua cổng mã hóa TLS 1514.
- WAZUH_AGENT_NAME='Windows-Victim': Đặt định danh cố định cho endpoint trong toàn bộ hệ thống SOC, giúp việc phân loại và truy vấn cảnh báo chính xác.
- <log_format>eventchannel</log_format>: Chỉ định log_format là 'eventchannel' để kích hoạt Windows Event Log API hiện đại, cho phép trích xuất đầy đủ cấu trúc XML có cấu trúc của Sysmon thay vì chỉ đọc văn bản thô.
![Hình 4.5](docs/images/05_wazuh_agent_install_powershell.png)

*Hình 4.5: Lệnh PowerShell cài đặt tự động Wazuh Agent và chèn cấu hình Sysmon vào ossec.conf*

![Hình 4.6](docs/images/06_wazuh_dashboard_agent_active.png)

*Hình 4.6: Wazuh Dashboard cập nhật 1 Agent Active (vòng tròn xanh lá)*

![Hình 4.7](docs/images/07_wazuh_endpoints_windows_victim.png)

*Hình 4.7: Chi tiết Endpoint Agent ID 001, tên Windows-Victim, IP 192.168.170.140 ở trạng thái Active*

### 4.5. Giai đoạn 4: Viết và Triển khai Custom Detection Rules (Sigma & Wazuh XML)

Mục đích: Chuyển đổi logic phát hiện từ Sigma Rules sang quy tắc XML của Wazuh sử dụng regex PCRE2, kế thừa từ Parent Rule ID 61603 (Sysmon Process Creation):

```xml
<!-- Custom Wazuh Detection Rules mapping to Sigma Logic -->
<group name="windows, sysmon, process_creation">

  <!-- 1. Detect Encoded PowerShell Execution (Sigma: powershell.yml) -->
  <rule id="100100" level="12">
    <if_sid>61603</if_sid>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)\.exe.* -(enc|encoded|encodedcommand|e)\b</field>
    <description>SOC: Suspicious Encoded PowerShell Execution Detected (T1059.001)</description>
    <mitre><id>T1059.001</id></mitre>
  </rule>

  <!-- 2. Detect LSASS Memory Dumping via Mimikatz / ProcDump / comsvcs (Sigma: mimikatz.yml) -->
  <rule id="100101" level="15">
    <if_sid>61603</if_sid>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)(sekurlsa::|lsadump::|crypto::|privilege::debug|kerberos::|token::|comsvcs\.dll.*MiniDump|procdump.*lsass)</field>
    <description>SOC: LSASS Memory Dumping or Mimikatz Activity Detected (T1003.001)</description>
    <mitre><id>T1003.001</id></mitre>
  </rule>

  <!-- 3. Detect Disabling Windows Defender Features (Sigma: defender.yml) -->
  <rule id="100102" level="12">
    <if_sid>61603</if_sid>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)(Set-MpPreference.*(DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableIOAVProtection).*(\$true|1)|DisableAntiSpyware.*1)</field>
    <description>SOC: Windows Defender Tampering - Antivirus Protection Disabled (T1562.001)</description>
    <mitre><id>T1562.001</id></mitre>
  </rule>

</group>
```

Ý nghĩa kỹ thuật: Giải thích ý nghĩa kỹ thuật của cú pháp luật:

- <if_sid>61603</if_sid>: Khai báo rule cha kế thừa từ rule mặc định của Wazuh cho sự kiện Sysmon Event ID 1 (Process Create). Rule con chỉ được kích hoạt khi sự kiện khớp với rule cha.
- type="pcre2": Trích xuất trường dòng lệnh từ cấu trúc Sysmon XML, áp dụng chuẩn regex PCRE2 với cờ (?i) để bắt trọn chuỗi bất kể chữ hoa hay chữ thường.
- level và <mitre>: Thiết lập mức độ nghiêm trọng từ 12 (High) đến 15 (Critical) tương ứng với hành vi nguy hiểm, tự động gắn thẻ kỹ thuật theo ma trận MITRE ATT&CK.
Lệnh kiểm tra tính hợp lệ (Syntax Validation): Kiểm tra cú pháp rules trước khi nạp vào hệ thống:

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
sudo systemctl is-active wazuh-manager
```

- Tham số -t (test): Yêu cầu engine phân tích chạy thử nghiệm toàn bộ ruleset, kiểm tra lỗi cú pháp XML, regex hoặc ID trùng lặp trước khi khởi động lại.
- Kết quả mong đợi: Dòng thông báo 'wazuh-analysisd: Configuration file OK' xác nhận rules hợp lệ tuyệt đối, service khởi động lại an toàn.
## 5. Ma trận Phát hiện & Đánh giá False Positive (Detection Engineering Matrix)

| Rule ID | Kỹ thuật MITRE | Tên kỹ thuật | Mức cảnh báo | Dấu hiệu nhận diện (IOC / Pattern) |
| --- | --- | --- | --- | --- |
| 100100 | T1059.001 | PowerShell Encoded Execution | Level 12 (High) | powershell.exe đi kèm tham số -enc, -encoded, -e |
| 100101 | T1003.001 | LSASS Memory Dumping | Level 15 (Critical) | Mimikatz syntax (sekurlsa::, privilege::debug), comsvcs.dll MiniDump, procdump lsass |
| 100102 | T1562.001 | Disable Windows Defender | Level 12 (High) | Set-MpPreference -DisableRealtimeMonitoring $true, DisableAntiSpyware = 1 |

### 5.1. Chiến lược Giảm thiểu Dương tính giả (False Positive Tuning)

Phân tích: Trong môi trường doanh nghiệp thực tế, các script tự động hóa (SCCM, Active Directory backup, Chocolatey) có thể dùng PowerShell hoặc lệnh quản trị. Để tối ưu hóa quy tắc phát hiện:

- 1. Whitelist theo Parent Image: Thêm điều kiện ngoại lệ loại trừ các tiến trình hợp lệ đã được ký điện tử (ví dụ: C:\Program Files\Microsoft Endpoint Manager\...)
- 2. Whitelist theo User Account: Chỉ kích hoạt cảnh báo khi lệnh được thực thi bởi user thông thường hoặc service account bất thường, loại trừ user gMSA của hệ thống backup.
- 3. Bổ sung Hash Validation: Kết hợp kiểm tra Hash sha256 của file thực thi trong Sysmon để phát hiện trường hợp hacker đổi tên tiến trình (Masquerading).
### 4.6. Giai đoạn 5: Kết quả Kiểm chứng Cảnh báo trên Wazuh Dashboard

Kết quả kiểm thử thực nghiệm: Sau khi thực thi lệnh mô phỏng tấn công trên Windows 10 Endpoint, hệ thống Wazuh SIEM đã ngay lập tức thu thập log từ Sysmon, kích hoạt Custom Rule ID 100102 (Level 12 - High) cho kỹ thuật T1562.001 (Windows Defender Tampering).

![Hình 4.8](docs/images/08_wazuh_alerts_rule100102.png)

*Hình 4.8: Sự kiện cảnh báo Custom Rule ID 100102 (Level 12) xuất hiện trên giao diện Threat Hunting Events của Wazuh SIEM*

![Hình 4.9](docs/images/09_wazuh_alerts_100101_100102.png)

*Hình 4.9: Wazuh Dashboard ghi nhận 2 Alert thực chiến: Rule 100101 (Level 15 - LSASS Dumping) và Rule 100102 (Level 12 - Defender Tampering)*

KẾT QUẢ XÁC THỰC TOÀN DIỆN (FULL DETECTION VERIFICATION): Cả 3 kỹ thuật tấn công trọng yếu được mô phỏng trong dự án đã được phát hiện đồng thời 100%, kích hoạt chính xác các Custom Rule ID 100100, 100101, 100102 trên Wazuh SIEM Dashboard:

![Hình 4.10](docs/images/10_wazuh_alerts_all_three_rules.png)

*Hình 4.10: Wazuh Threat Hunting Dashboard ghi nhận đầy đủ 3/3 Alert thực chiến: Rule 100100 (T1059.001), Rule 100101 (T1003.001) và Rule 100102 (T1562.001)*

### 4.7. Phân tích Dữ liệu Cảnh báo Chi tiết (JSON Forensic Artifact)

Trích xuất Payload Alert JSON thực tế: Dưới đây là cấu trúc log cảnh báo được trích xuất trực tiếp từ Wazuh Indexer cho sự kiện LSASS Memory Dumping (Rule 100101, Level 15). Dữ liệu này chứng minh luồng Telemetry Sysmon đã được Wazuh giải mã (decoded) và trích xuất trường hoàn hảo:

| Rule ID & Level | 100101 | Level 15 (Critical) |
| --- | --- |
| MITRE ATT&CK | T1003.001 (LSASS Memory) - Tactic: Credential Access |
| Endpoint & User | Windows-Victim (192.168.170.140) | DESKTOP-03JSQL8\vinh (Integrity: High) |
| Tiến trình thực thi (Image) | C:\Windows\System32\rundll32.exe (PID: 7460) |
| Tiến trình cha (Parent) | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe (PID: 4012) |
| Câu lệnh bắt được (CommandLine) | "C:\WINDOWS\system32\rundll32.exe" C:\Windows\System32\comsvcs.dll MiniDump 708 C:\Tools\lsass_dump.dmp full |
| Băm file thực thi (SHA256) | 076592CA1957F8F357CC201F0015072C612F5770AD7DE85F87F254253C754DD7 |

```json
{
  "timestamp": "2026-11-03T22:17:22.499+0700",
  "rule": {
    "id": "100101",
    "level": 15,
    "description": "SOC: LSASS Memory Dumping or Mimikatz Activity Detected (T1003.001)",
    "mitre": {
      "id": ["T1003.001"],
      "tactic": ["Credential Access"],
      "technique": ["LSASS Memory"]
    }
  },
  "agent": {
    "id": "001",
    "name": "Windows-Victim",
    "ip": "192.168.170.140"
  },
  "data": {
    "win": {
      "eventdata": {
        "image": "C:\Windows\System32\rundll32.exe",
        "commandLine": ""C:\WINDOWS\system32\rundll32.exe" C:\Windows\System32\comsvcs.dll MiniDump 708 C:\Tools\lsass_dump.dmp full",
        "hashes": "SHA256=076592CA1957F8F357CC201F0015072C612F5770AD7DE85F87F254253C754DD7",
        "parentImage": "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "user": "DESKTOP-03JSQL8\vinh",
        "integrityLevel": "High"
      }
    }
  }
}
```

### 4.8. Mô phỏng Tấn công Nâng cao với Framework Atomic Red Team (PowerShell)

Tự động hóa Kiểm thử với Atomic Red Team: Để tái hiện chuẩn mực hành vi của các nhóm APT theo ma trận MITRE ATT&CK, toàn bộ 3 kỹ thuật đã được đóng gói và thực thi tự động thông qua module Invoke-AtomicRedTeam trên PowerShell. Các bài test đều kết thúc thành công với Exit code: 0 và được Wazuh SIEM ghi nhận tức thời:

| Mã Kỹ thuật | Lệnh Atomic Red Team Thực thi | Kết quả Kích hoạt Wazuh |
| --- | --- | --- |
| T1562.001 | Invoke-AtomicTest T1562.001 -TestNumbers 1 | Rule 100102 (Level 12 - High) |
| T1003.001 | Invoke-AtomicTest T1003.001 -TestNumbers 2 | Rule 100101 (Level 15 - Critical) |
| T1059.001 | Invoke-AtomicTest T1059.001 -TestNumbers 17 | Rule 100100 (Level 12 - High) |

![Hình 4.11](docs/images/11_atomic_red_team_all_alerts.png)

*Hình 4.11: Wazuh SIEM Dashboard bắt trọn toàn bộ các cảnh báo liên hoàn (6 hits) được kích hoạt tự động bởi Framework Atomic Red Team*

### 4.9. Tương quan Endpoint Protection (Windows Defender) & Phân tích Defense-in-Depth

Phát hiện Cảnh báo Trojan:Win32/RundllLolBin.AF từ Microsoft Defender: Trong quá trình mô phỏng tấn công dump bộ nhớ LSASS bằng LOLBIN comsvcs.dll, Microsoft Defender Antivirus trên máy trạm Windows 10 đã kích hoạt tính năng bảo vệ tức thời và phân loại hành vi này là mối đe dọa mức độ Nghiêm trọng (Severe):

| Thuộc tính Cảnh báo | Chi tiết Ghi nhận từ Endpoint |
| --- | --- |
| Tên định danh Mã độc (Threat Name) | Trojan:Win32/RundllLolBin.AF |
| Mức độ Nghiêm trọng (Severity) | Nghiêm trọng (Severe / Critical) |
| Kỹ thuật Tấn công Lợi dụng | LOLBIN (Living-off-the-Land Binary) - rundll32.exe gọi comsvcs.dll #24 / MiniDump |
| Hành động Khuyến nghị / Xử lý | Start actions -> Quarantine / Remove đối với tệp bộ nhớ trích xuất C:\Tools\lsass_dump.dmp |

![Hình 4.12](docs/images/12_defender_detects_rundlllolbin.png)

*Hình 4.12: Microsoft Defender Antivirus phát hiện mã độc Trojan:Win32/RundllLolBin.AF khi kỹ thuật T1003.001 được kích hoạt*

> **Ý NGHĨA PHÂN TÍCH DEFENSE-IN-DEPTH TRONG MÔ HÌNH SOC CHUYÊN NGHIỆP:  
> 1. Tại sao Kẻ tấn công phải thực hiện T1562.001 trước T1003.001? Thực nghiệm chứng minh rằng nếu Antivirus/EDR vẫn bật tính năng Real-time Protection, hành vi LolBin sẽ bị chặn đứng (Access Denied) hoặc bị gắn cờ Trojan:Win32/RundllLolBin.AF ngay lập tức. Đây là lý do chuỗi tấn công nâng cao của APT luôn bắt đầu bằng Defense Evasion.  
> 2. Tính độc lập và vai trò của SIEM + Sysmon: Khi kẻ tấn công có quyền Administrator cục bộ và vô hiệu hóa thành công Defender, các giải pháp AV trên máy sẽ bị "mù" hoàn toàn. Tuy nhiên, kernel-level telemetry của Microsoft Sysmon (Event ID 1) vẫn hoạt động liên tục và chuyển tiếp dữ liệu về Wazuh SIEM thông qua kênh Event Channel độc lập. Nhờ đó, SOC Team vẫn bắt trọn hành vi vi phạm mà không bị phụ thuộc vào tính toàn vẹn của phần mềm diệt virus tại endpoint.**
