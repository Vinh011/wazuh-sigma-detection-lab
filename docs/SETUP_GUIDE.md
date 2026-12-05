# Hướng dẫn Xây dựng & Triển khai SOC Lab — Wazuh & Detection Engineering

> **Tài liệu hướng dẫn kỹ thuật chi tiết & Nhật ký thực hành (Hands-on Reproduction Guide & Technical Log)**  
> **Dự án:** SOC Lab & Detection Engineering với Wazuh SIEM, Microsoft Sysmon, Sigma Rules & Atomic Red Team.  
> **Tác giả:** Detection Engineering Portfolio  

---

## 1. Sơ đồ Kiến trúc & Luồng Dữ liệu (Telemetry Flow)

```mermaid
flowchart TD
    subgraph Windows_Victim ["Windows 10 Victim Endpoint (DESKTOP-0BJSQL8 | 192.168.170.140)"]
        AT["Adversary Emulation<br/>(PowerShell / LOLBAS comsvcs.dll)"]
        ART["Framework Atomic Red Team<br/>(Invoke-AtomicTest PowerShell)"]
        SY["Microsoft Sysmon v15.22<br/>(Sysmon64 Service + SysmonDrv)"]
        WA["Wazuh Agent v4.9.2<br/>(WazuhSvc)"]
        
        AT -->|Sinh tiến trình| SY
        ART -->|Tự động hóa kịch bản APT| SY
        SY -->|"Ghi nhận Event ID 1 (Process Create)"| EV["Event Channel:<br/>Microsoft-Windows-Sysmon/Operational"]
        EV -->|Đọc qua eventchannel API| WA
    end

    subgraph Ubuntu_Server ["Ubuntu Server 24.04 (Wazuh SIEM All-In-One | 192.168.170.132)"]
        WM["Wazuh Manager (Analysisd)<br/>• Decoders<br/>• Custom Rules 100100-100102"]
        WI["Wazuh Indexer (OpenSearch)<br/>Lưu trữ & Lập chỉ mục Alert"]
        WD["Wazuh Dashboard<br/>Threat Hunting & Trực quan hóa"]
        FB["Filebeat Forwarder"]
        
        WA -->|"Forward Telemetry (Port 1514/TCP)"| WM
        WM -->|Trùng khớp Rule -> Alert JSON| FB
        FB -->|Đẩy log| WI
        WI -->|Truy vấn hiển thị| WD
    end

    WD -->|Phân tích & Phản hồi| Analyst["SOC Analyst / Detection Engineer"]
```

### Thông số kỹ thuật môi trường thực tế:
* **Ubuntu Server 24.04 LTS (Wazuh Central Components)**:
  * IP Address: `192.168.170.132`
  * Phiên bản: Wazuh 4.9.2 All-In-One (Manager, Indexer, Dashboard, Filebeat).
* **Windows 10 Endpoint (Victim Machine)**:
  * Hostname: `DESKTOP-0BJSQL8`
  * IP Address: `192.168.170.140`
  * Hệ điều hành: `Microsoft Windows 10 Home 10.0.19045.6466`
  * Dịch vụ giám sát: Microsoft Sysmon v15.22 (`Sysmon64.exe` + `SysmonDrv`), Wazuh Agent v4.9.2 (`WazuhSvc`).
  * Framework kiểm thử: `Invoke-AtomicRedTeam` v2.x (Red Canary).

---

## Giai đoạn 0: Dọn dẹp sạch (Clean Reset) trên các Máy ảo

### 0.1. Dọn dẹp trên máy chủ Ubuntu
```bash
sudo systemctl stop wazuh-dashboard wazuh-indexer wazuh-manager filebeat 2>/dev/null
sudo systemctl disable wazuh-dashboard wazuh-indexer wazuh-manager filebeat 2>/dev/null
sudo apt-get purge -y wazuh-manager wazuh-indexer wazuh-dashboard filebeat
sudo rm -rf /var/ossec /var/lib/wazuh-* /var/log/wazuh-* /etc/wazuh-* /usr/share/wazuh-*
sudo rm -rf /etc/filebeat /var/lib/filebeat /var/log/filebeat ~/wazuh-install* ~/wazuh-install-files*
sudo apt-get autoremove -y && sudo apt-get clean
```

### 0.2. Dọn dẹp trên máy Windows 10
```powershell
sysmon64.exe -u force
Stop-Service -Name WazuhSvc -Force -ErrorAction SilentlyContinue
$app = Get-WmiObject -Class Win32_Product | Where-Object { $_.Name -like "*Wazuh Agent*" }
if ($app) { $app.Uninstall() }
Remove-Item -Recurse -Force "C:\Program Files (x86)\ossec-agent" -ErrorAction SilentlyContinue
```

---

## Giai đoạn 1: Triển khai Wazuh SIEM All-In-One trên Ubuntu

```bash
curl -sO https://packages.wazuh.com/4.9/wazuh-install.sh
sudo bash ./wazuh-install.sh -a -i
```
* **URL Dashboard:** `https://192.168.170.132:443` | User: `admin`

![Quá trình cài đặt Wazuh hoàn tất](images/01_wazuh_install_terminal.png)
*Hình 1.1: Quá trình cài đặt tự động Wazuh SIEM 4.9.2 hoàn tất.*

![Giao diện Wazuh Dashboard ban đầu](images/02_wazuh_dashboard_clean.png)
*Hình 1.2: Giao diện tổng quan Wazuh Dashboard ở trạng thái ban đầu sạch sẽ.*

---

## Giai đoạn 2: Triển khai Telemetry với Microsoft Sysmon trên Windows 10

```powershell
New-Item -ItemType Directory -Force -Path "C:\Tools"
Set-Location "C:\Tools"
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile "sysmonconfig.xml"
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "Sysmon.zip"
Expand-Archive -Path "Sysmon.zip" -DestinationPath "C:\Tools" -Force
.\Sysmon64.exe -accepteula -i sysmonconfig.xml
Get-Service -Name Sysmon64
```

![Cài đặt Sysmon thành công trên PowerShell](images/03_sysmon_installed_powershell.png)
*Hình 2.1: Triển khai thành công Microsoft Sysmon v15.22 với cấu hình SwiftOnSecurity.*

![Kiểm tra Sysmon Event ID 1 trong Event Viewer](images/04_sysmon_event_viewer_id1.png)
*Hình 2.2: Event Viewer ghi nhận sự kiện Process Creation (Event ID 1).*

---

## Giai đoạn 3: Cài đặt & Đăng ký Wazuh Agent trên Windows 10

```powershell
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.9.2-1.msi" -OutFile "$env:TEMP\wazuh-agent.msi"
msiexec.exe /i "$env:TEMP\wazuh-agent.msi" /q WAZUH_MANAGER='192.168.170.132' WAZUH_AGENT_NAME='Windows-Victim'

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
```

![Dashboard hiển thị 1 Agent Active](images/06_wazuh_dashboard_agent_active.png)
*Hình 3.1: Giao diện tổng quan Wazuh Dashboard cập nhật 1 Agent Active.*

![Chi tiết Endpoint Windows-Victim](images/07_wazuh_endpoints_windows_victim.png)
*Hình 3.2: Chi tiết Agent ID 001, tên Windows-Victim, IP 192.168.170.140 ở trạng thái Active.*

---

## Giai đoạn 4: Viết và Triển khai Custom Detection Rules (Sigma & Wazuh XML)

Bộ luật `/var/ossec/etc/rules/local_rules.xml` trên Ubuntu Server:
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

---

## Giai đoạn 5: Chuỗi Mô phỏng Tấn công Thực chiến & Kết quả Cảnh báo Hoàn chỉnh

### 5.1. Mô phỏng Thực chiến Thủ công (Attack Chain)
* **T1562.001**: Vô hiệu hóa Defender: `Set-MpPreference -DisableRealtimeMonitoring $true`
* **T1003.001**: Dump LSASS: `$lsassPid = (Get-Process lsass).Id; rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump $lsassPid C:\Tools\lsass_dump.dmp full` (File dump tạo ra: **24.4 MB**).
* **T1059.001**: PowerShell Encoded: `powershell.exe -NoProfile -enc VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIABTAE8AQwAtAFQARQBTAFQACg==`

![Wazuh Alert cả 3 Rules 100100, 100101, 100102](images/10_wazuh_alerts_all_three_rules.png)
*Hình 5.1: Wazuh Threat Hunting Dashboard ghi nhận đầy đủ 3/3 Cảnh báo thực chiến.*

---

## Giai đoạn 6: Mô phỏng Tấn công Nâng cao với Framework Atomic Red Team (PowerShell)

### 6.1. Cài đặt Framework & Cấu hình Kịch bản YAML
```powershell
# 1. Cài đặt framework Invoke-AtomicRedTeam
Set-ExecutionPolicy Bypass -Scope Process -Force
IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1');
Install-AtomicRedTeam -getAtomics -Force

# 2. Tạo kịch bản Atomic Test YAML cho T1562.001
New-Item -ItemType Directory -Force -Path "C:\AtomicRedTeam\atomics\T1562.001"
@'
attack_technique: T1562.001
display_name: "Impair Defenses: Disable or Modify Tools"
atomic_tests:
- name: Disable Windows Defender Realtime Monitoring
  auto_generated_guid: 1b234567-89ab-cdef-0123-456789abcdef
  description: Disables the real-time protection of Windows Defender using Set-MpPreference.
  supported_platforms:
    - windows
  executor:
    command: |
      Set-MpPreference -DisableRealtimeMonitoring $true
    cleanup_command: |
      Set-MpPreference -DisableRealtimeMonitoring $false
    name: powershell
    elevation_required: true
'@ | Out-File -FilePath "C:\AtomicRedTeam\atomics\T1562.001\T1562.001.yaml" -Encoding utf8
```

### 6.2. Kích hoạt Chuỗi Atomic Tests
```powershell
# Test 1: Tắt Windows Defender qua Atomic Red Team
Invoke-AtomicTest T1562.001 -TestNumbers 1

# Test 2: Dump LSASS bằng LOLBAS comsvcs.dll qua Atomic Red Team
Invoke-AtomicTest T1003.001 -TestNumbers 2

# Test 3: Thực thi PowerShell Encoded qua Atomic Red Team
Invoke-AtomicTest T1059.001 -TestNumbers 17
```
*Toàn bộ 3 bài test đều kết thúc với mã `Exit code: 0`.*

### 6.3. Bằng chứng Xác thực trên Wazuh SIEM
Hệ thống Wazuh Dashboard ghi nhận liên hoàn 6 sự kiện cảnh báo từ cả hai đợt kiểm thử thủ công và tự động hóa qua Atomic Red Team:

![Bằng chứng cảnh báo Atomic Red Team](images/11_atomic_red_team_all_alerts.png)
*Hình 6.1: Giao diện Threat Hunting ghi nhận 6 Alert liên hoàn từ các bài test tự động của Atomic Red Team.*

---

## 7. Giai đoạn 7: Phản ứng Sự cố (Incident Response), Dọn dẹp Lab & An toàn Endpoint

### 7.1. Ghi nhận từ Endpoint Protection (Windows Defender)
Khi kỹ thuật LOLBAS Dump LSASS được kích hoạt, Microsoft Defender phát hiện và gắn cờ mức độ Nghiêm trọng (Severe):
- **Threat Name**: `Trojan:Win32/RundllLolBin.AF`
- **File bị gắn cờ**: `C:\Tools\lsass_dump.dmp`
- **Thông báo**: Toast Notification xuất hiện ngay trên khay hệ thống.

![Windows Defender Alert](images/12_defender_detects_rundlllolbin.png)
*Hình 7.1: Microsoft Defender gắn cờ mối đe dọa Trojan:Win32/RundllLolBin.AF.*

### 7.2. Quy trình Dọn dẹp & Khôi phục Trạng thái An toàn (Remediation)
Sau khi hoàn thành thực nghiệm mô phỏng tấn công, thực hiện dọn dẹp artifact để đưa hệ thống về trạng thái an toàn:

1. **Xử lý cảnh báo trên Windows Defender**:
   - Trong cửa sổ **Windows Security** $\to$ **Virus & threat protection**, nhấn **Start actions** để Windows Defender tự động xóa/cách ly tệp bộ nhớ `lsass_dump.dmp`.

2. **Dọn dẹp thủ công và hoàn trả cấu hình qua PowerShell (Admin)**:
```powershell
# Xóa file dump bộ nhớ nếu còn tồn tại
Remove-Item -Path "C:\Tools\lsass_dump.dmp" -Force -ErrorAction SilentlyContinue

# Bật lại tính năng Real-time Protection của Windows Defender
Set-MpPreference -DisableRealtimeMonitoring $false

# Chạy cleanup tự động của Atomic Red Team
Invoke-AtomicTest T1562.001 -TestNumbers 1 -Cleanup

# Xác nhận lại tính năng bảo vệ đã được kích hoạt thành công (Kết quả trả về False = An toàn)
(Get-MpPreference).DisableRealtimeMonitoring
```

---

## 8. Kết luận Dự án
Lab đã chứng minh thành công toàn diện 4 nội dung kỹ thuật:
1. Triển khai kiến trúc SOC tập trung với Wazuh SIEM 4.9.2 và Telemetry chuẩn xác từ Sysmon Event ID 1.
2. Tái hiện tấn công thực chiến APT bằng cả phương pháp thủ công và tự động hóa qua Atomic Red Team.
3. Chuyển hóa Threat Intelligence & Sigma Rules thành XML Rules có độ nhạy cao, ánh xạ MITRE ATT&CK.
4. Minh chứng rõ nét mô hình Phòng thủ theo chiều sâu (Defense-in-Depth): SIEM & Sysmon duy trì khả năng phát hiện ngay cả khi AV bị làm tê liệt.
