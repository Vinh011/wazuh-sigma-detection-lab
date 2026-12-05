# SOC Lab & Detection Engineering với Wazuh SIEM & Sigma Rules

[![Wazuh SIEM](https://img.shields.io/badge/Wazuh-v4.9.2-blue?logo=wazuh&logoColor=white)](https://wazuh.com)
[![Sysmon](https://img.shields.io/badge/Sysmon-v15.22-orange?logo=windows&logoColor=white)](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v14-red)](https://attack.mitre.org)
[![Sigma Rules](https://img.shields.io/badge/Sigma-Detection%20Format-green)](https://github.com/SigmaHQ/sigma)
[![Status](https://img.shields.io/badge/Validation-100%25%20Verified%20Runtime-brightgreen)](#)

> **Dự án Thực chiến Xây dựng Môi trường SOC Lab & Kỹ thuật Phát hiện Mối đe dọa (Detection Engineering)**  
> Triển khai thu thập dữ liệu Telemetry độ chi tiết cao từ Windows Endpoint bằng **Microsoft Sysmon**, thiết kế luật phát hiện chuẩn **Sigma Rules**, chuyển đổi sang logic **Wazuh XML/PCRE2** và thực hiện mô phỏng tấn công thực tế (**Adversary Emulation**) theo ma trận **MITRE ATT&CK**.

---

## 📸 Bằng chứng Thực nghiệm

![Wazuh Alert cả 3 Rules 100100, 100101, 100102](docs/images/10_wazuh_alerts_all_three_rules.png)
*Giao diện Threat Hunting trên Wazuh Dashboard ghi nhận trọn vẹn cả 3/3 Alert thực chiến với mức độ nghiêm trọng High & Critical.*

---

## 🎯 Ma trận Phát hiện (Detection Coverage Matrix)

Toàn bộ 3 kỹ thuật tấn công trọng yếu đã được **triển khai, kiểm thử thực chiến và xác nhận 100% runtime**:

| Rule ID | Kỹ thuật MITRE ATT&CK | Hành vi / IOC Thực chiến | Mức độ | Trạng thái Thực nghiệm |
|:---:|:---:|---|:---:|:---:|
| **100100** | **[T1059.001](https://attack.mitre.org/techniques/T1059/001/)**<br/>PowerShell Encoded | Thực thi tiến trình PowerShell bị mã hóa Base64 (`-enc`, `-encodedcommand`) che giấu lệnh do thám hệ thống | **Level 12**<br/>(High) | ✅ **Đã xác thực Runtime**<br/>(Bắt trọn lệnh mã hóa Base64) |
| **100101** | **[T1003.001](https://attack.mitre.org/techniques/T1003/001/)**<br/>LSASS Memory Dump | Trích xuất bộ nhớ tiến trình `lsass.exe` bằng LOLBAS `rundll32.exe comsvcs.dll, MiniDump` và cú pháp Mimikatz/ProcDump | **Level 15**<br/>(Critical) | ✅ **Đã xác thực Runtime**<br/>(File dump 24.4 MB được sinh ra thật) |
| **100102** | **[T1562.001](https://attack.mitre.org/techniques/T1562/001/)**<br/>Impair Defenses | Can thiệp vô hiệu hóa tính năng Real-time Protection của Windows Defender (`Set-MpPreference -DisableRealtimeMonitoring $true`) | **Level 12**<br/>(High) | ✅ **Đã xác thực Runtime**<br/>(Xác nhận trạng thái Defender = False) |

---

## 🔬 Phân tích Log Cảnh báo Thực tế (Alert JSON Artifact)

Trích xuất trực tiếp từ Wazuh Indexer cho cảnh báo **Rule 100101 (Level 15 - Critical: LSASS Memory Dump)**:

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
        "image": "C:\\Windows\\System32\\rundll32.exe",
        "commandLine": "\"C:\\WINDOWS\\system32\\rundll32.exe\" C:\\Windows\\System32\\comsvcs.dll MiniDump 708 C:\\Tools\\lsass_dump.dmp full",
        "hashes": "SHA256=076592CA1957F8F357CC201F0015072C612F5770AD7DE85F87F254253C754DD7",
        "parentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "user": "DESKTOP-03JSQL8\\vinh",
        "integrityLevel": "High"
      }
    }
  }
}
```

### 🔴 Mô phỏng Tấn công Nâng cao với Framework Atomic Red Team
Toàn bộ 3 kỹ thuật được tự động hóa bằng module `Invoke-AtomicRedTeam` trên PowerShell:
- `T1562.001`: `Invoke-AtomicTest T1562.001 -TestNumbers 1` $\to$ Kích hoạt Rule **100102**
- `T1003.001`: `Invoke-AtomicTest T1003.001 -TestNumbers 2` $\to$ Kích hoạt Rule **100101**
- `T1059.001`: `Invoke-AtomicTest T1059.001 -TestNumbers 17` $\to$ Kích hoạt Rule **100100**

![Atomic Red Team Detection Hits](docs/images/11_atomic_red_team_all_alerts.png)
*Hình: Wazuh Dashboard bắt trọn 6 lượt cảnh báo liên hoàn từ cả hai lượt kiểm thử thủ công và tự động hóa qua Atomic Red Team.*

### 🛡️ Tương quan Endpoint Protection (Windows Defender) & Defense-in-Depth
Khi kỹ thuật LOLBAS Dump LSASS được kích hoạt, Microsoft Defender trên máy trạm Windows 10 gắn cờ tức thời:
- **Threat Name**: `Trojan:Win32/RundllLolBin.AF`
- **Severity**: Nghiêm trọng (Severe)
- **Cơ chế**: Phát hiện hành vi lợi dụng Living-off-the-Land Binary (`rundll32.exe comsvcs.dll MiniDump`).

![Defender Detection](docs/images/12_defender_detects_rundlllolbin.png)
*Hình: Windows Defender phát hiện Trojan:Win32/RundllLolBin.AF và cô lập file trích xuất.*

> **Bài học Kiến trúc SOC (Defense-in-Depth):**  
> Khi kẻ tấn công có quyền Administrator cục bộ, họ có thể tắt Defender (`T1562.001`). Khi đó, Antivirus tại endpoint hoàn toàn "mù". Tuy nhiên, Sysmon (Kernel Driver) và Wazuh Agent hoạt động qua luồng kênh độc lập vẫn ghi nhận đầy đủ Telemetry và bắn Alert về SIEM. Điều này chứng minh giá trị cốt lõi của **Centralized SOC Telemetry & Detection Engineering**.

---

## 🏗️ Kiến trúc Hệ thống & Luồng Dữ liệu (Telemetry Flow)

```mermaid
flowchart TD
    subgraph Windows_Victim ["Windows 10 Victim Endpoint (DESKTOP-0BJSQL8 | 192.168.170.140)"]
        AT["Adversary Emulation<br/>(PowerShell / LOLBAS comsvcs.dll)"]
        SY["Microsoft Sysmon v15.22<br/>(Sysmon64 Service + SysmonDrv)"]
        WA["Wazuh Agent v4.9.2<br/>(WazuhSvc)"]
        
        AT -->|1. Sinh tiến trình tấn công thật| SY
        SY -->|"2. Ghi nhận Event ID 1 (Process Create)"| EV["Event Channel:<br/>Microsoft-Windows-Sysmon/Operational"]
        EV -->|3. Đọc qua Windows Event Log API| WA
    end

    subgraph Ubuntu_Server ["Ubuntu Server 24.04 (Wazuh All-In-One | 192.168.170.132)"]
        WM["Wazuh Manager (Analysis Engine)<br/>• Decoders<br/>• Custom Rules 100100-100102 (PCRE2)"]
        WI["Wazuh Indexer (OpenSearch)<br/>Lưu trữ & Đánh chỉ mục Alert JSON"]
        WD["Wazuh Dashboard<br/>Trực quan hóa Threat Hunting & ATT&CK"]
        FB["Filebeat Forwarder"]
        
        WA -->|"4. Forward Telemetry (Cổng TCP 1514 - TLS)"| WM
        WM -->|5. Khớp Rule -> Alert Event JSON| FB
        FB -->|6. Bulk Index| WI
        WI -->|7. Query & Visualize| WD
    end

    WD -->|8. Điều tra & Tương quan| Analyst["SOC Analyst / Detection Engineer"]
```

---

## 📁 Cấu trúc Repository

```text
.
├── docs/
│   ├── SETUP_GUIDE.md             # Hướng dẫn tái dựng lab chi tiết từ A-Z kèm giải thích từng câu lệnh
│   ├── Architecture.md           # Thiết kế kiến trúc, luồng log và thông số mạng
│   └── images/                   # 12 ảnh minh chứng thực nghiệm từ lab thật
├── attacks/
│   ├── validation-tests.md       # Kịch bản mô phỏng tấn công APT & test case an toàn
│   └── evidence_alert_100101.json # Bản trích xuất JSON Forensic Alert thực tế từ SIEM
├── sigma/
│   ├── powershell.yml            # Sigma rule: Encoded PowerShell (T1059.001)
│   ├── mimikatz.yml              # Sigma rule: LSASS Memory Dump (T1003.001)
│   └── defender.yml              # Sigma rule: Disable Windows Defender (T1562.001)
├── wazuh-rules/
│   └── local_rules.xml           # Bộ Custom XML Rules 100100 - 100102 cho Wazuh
├── scripts/
│   └── test_regex.py             # Script kiểm thử biểu thức PCRE2 cho Wazuh rules
├── Bao_cao_Detection_Engineering_Wazuh_Sigma.md # Báo cáo hoàn chỉnh định dạng Markdown (12 ảnh minh chứng)
└── README.md                     # Tài liệu tổng quan dự án
```

---

## 🛡️ Phân tích Dương tính giả & Tối ưu Luật (False Positive Tuning)

Trong môi trường doanh nghiệp thực tế, các quy tắc phát hiện dòng lệnh cần được tối ưu hóa để tránh gây ngập lụt cảnh báo cho SOC:
1. **Whitelist Parent Process**: Ngoại trừ các tiến trình hợp lệ từ phần mềm quản trị hệ thống (SCCM/MECM, Chocolatey, PDQ Deploy) có chữ ký số hợp lệ của Microsoft.
2. **Whitelist Service Accounts**: Thiết lập bộ lọc ngoại trừ các tài khoản gMSA (Group Managed Service Accounts) thực hiện backup hệ thống định kỳ.
3. **Correlation Rules**: Thay vì chỉ cảnh báo đơn lẻ khi Defender bị tắt, kết hợp cảnh báo tương quan: *Nếu Defender bị tắt và trong vòng 60 giây tiếp theo xuất hiện tiến trình truy cập LSASS hoặc kết nối mạng ra IP ngoài $\to$ Tự động nâng mức độ lên Critical và kích hoạt Active Response (cô lập máy).*

---

## 📖 Hướng dẫn Tái hiện Lab
Xem tài liệu hướng dẫn từng bước chi tiết (kèm giải thích lệnh, ý nghĩa tham số và ảnh chụp thực tế) tại:  
👉 **[docs/SETUP_GUIDE.md](docs/SETUP_GUIDE.md)**
