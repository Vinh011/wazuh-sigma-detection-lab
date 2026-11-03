# Project Overview — Wazuh Detection Engineering Lab

## Mục tiêu

Xây dựng một SOC lab nhỏ để thu thập sự kiện Windows bằng Sysmon và Wazuh Agent, viết logic phát hiện dưới dạng Sigma và Wazuh XML, ánh xạ phát hiện sang MITRE ATT&CK, sau đó kiểm chứng bằng log và cảnh báo trong Wazuh.

Đây là project cá nhân phục vụ học tập và thực hành detection engineering. Các bài mô phỏng chỉ nên chạy trên VM lab riêng có snapshot; không chạy các bài có tác động lên máy dùng thật.

## Kiến trúc

```mermaid
flowchart LR
  T[Kiểm thử mô phỏng trong Windows lab] --> W[Windows endpoint]
  W --> S[Sysmon Operational Event Channel]
  S --> A[Wazuh Agent]
  A --> M[Wazuh Manager trên Ubuntu]
  M --> I[Wazuh Indexer]
  I --> D[Wazuh Dashboard]
```

### Thành phần đã quan sát trong lab

| Thành phần | Trạng thái đã ghi nhận |
|---|---|
| Ubuntu Server / Wazuh Manager | Wazuh `4.9.2`; `wazuh-manager`, `wazuh-indexer`, `wazuh-dashboard` đều báo `active` khi kiểm tra |
| Ubuntu Server IP | `192.168.170.132` tại thời điểm kiểm tra; IP DHCP có thể thay đổi |
| Windows endpoint | Dịch vụ `Sysmon64` và `WazuhSvc` báo `Running` |
| Windows Sysmon channel | `Microsoft-Windows-Sysmon/Operational` được khai báo trong `ossec.conf` của agent |
| Wazuh Agent | Manager liệt kê `Windows-Victim`, ID `001`, trạng thái `Active`; IP hiển thị `any` |
| Kali | Có địa chỉ `192.168.170.141` trên interface cùng mạng lab; SSH tới Ubuntu đã kết nối được |

Các trạng thái trên là ảnh chụp tại thời điểm kiểm tra trong cuộc trao đổi, không bảo đảm chúng vẫn còn đúng sau khi VM khởi động lại hoặc cấp lại DHCP.

## Phát hiện trong project

| Rule ID | Hành vi dự kiến | MITRE ATT&CK | Nguồn |
|---|---|---|---|
| `100100` | Command line có tham số PowerShell encoded như `-enc`, `-encoded` hoặc `-e` | T1059.001 — PowerShell | `sigma/powershell.yml`, `wazuh-rules/local_rules.xml` |
| `100101` | Chuỗi command line liên quan Mimikatz hoặc `comsvcs.dll` / `MiniDump` | T1003.001 — LSASS Memory | `sigma/mimikatz.yml`, `wazuh-rules/local_rules.xml` |
| `100102` | Một số lệnh thay đổi cấu hình Windows Defender | T1562.001 — Disable or Modify Tools | `sigma/defender.yml`, `wazuh-rules/local_rules.xml` |

Các rule XML hiện dựa trên parent rule `61603` và trường `win.eventdata.commandLine`. Trong Wazuh 4.9.2 của lab, event thực tế cho thấy rule `100100` khớp command line PowerShell encoded. Khi đổi Wazuh version, vẫn cần đối chiếu parent SID và field với ruleset đang cài.

## Cấu trúc hiện tại

```text
.
├── attacks/
│   └── validation-tests.md   # Phép thử marker an toàn
├── docs/
│   ├── Architecture.md      # Thành phần và luồng log
│   └── SETUP.md              # Dựng lab và kiểm chứng
├── sigma/
│   ├── defender.yml
│   ├── mimikatz.yml
│   └── powershell.yml
├── wazuh-rules/
│   └── local_rules.xml       # Các custom rules 100100–100102
├── README.md                 # Giới thiệu project
└── PROJECT_OVERVIEW.md       # Tóm tắt project, trạng thái và giới hạn
```

## Trạng thái kiểm chứng

### Đã xác nhận

- Ba dịch vụ Wazuh trên Ubuntu trả về `active`.
- Wazuh Manager báo phiên bản `4.9.2`.
- Agent `Windows-Victim` xuất hiện ở trạng thái `Active`.
- Dịch vụ `Sysmon64` và `WazuhSvc` trên Windows báo `Running`.
- Cấu hình Windows agent có khai báo thu thập Sysmon Event Channel.
- Ba custom rule ID `100100`–`100102` có mặt trong `local_rules.xml` và dùng `if_sid 61603`.
- Một event Sysmon Event ID 1 thuộc phép thử encoded PowerShell xuất hiện trong Wazuh alert JSON; command line chứa `-enc` và payload giải mã thành `Write-Output LAB-ENCODED-TEST`.
- Threat Hunting hiển thị ba alert `100100`, level 12, từ agent `Windows-Victim` trong cửa sổ 24 giờ tại thời điểm chụp ảnh.

### Chưa được xác nhận bằng bằng chứng runtime

- Runtime validation cho các rule `100101` và `100102`.
- Việc chạy Atomic Red Team và test ID cụ thể.
- Độ chính xác, false positive và false negative của các rule.
- Khả năng bắt ProcDump, đầy đủ các biến thể vô hiệu hóa Defender, hoặc hành vi không để lại dấu hiệu trong command line.

Hiện đã có bằng chứng runtime cho rule `100100`; chưa có bằng chứng cho cả ba detection hoặc phép đo precision/false-positive. Vì vậy chưa nên khẳng định “độ chính xác cao”. Nên lưu thêm event và alert cho `100101`, `100102` sau khi kiểm tra.

## Các điểm cần sửa trước khi xem rule là hoàn chỉnh

1. `sigma/defender.yml` lặp khóa `CommandLine|contains` trong cùng mapping `selection_powershell`. YAML parser có thể báo lỗi hoặc chỉ giữ một giá trị. Gộp các điều kiện thành cấu trúc Sigma hợp lệ và chạy validator trước khi công bố.
2. `wazuh-rules/local_rules.xml` rule `100101` nhận diện chuỗi Mimikatz và `comsvcs.dll.*MiniDump`, nhưng chưa bao phủ mẫu ProcDump được mô tả trong Sigma.
3. Rule `100102` trong XML chỉ bao phủ một số mẫu Defender, hẹp hơn các hành vi nêu trong Sigma.
4. Rule `100100` trong XML tìm tham số encoded trên command line nhưng không ràng buộc `Image` phải là `powershell.exe` hoặc `pwsh.exe`; so sánh lại với Sigma để giảm cảnh báo ngoài mục tiêu.
5. Hướng dẫn setup nằm trong `docs/SETUP.md`; phép thử marker an toàn ở `attacks/validation-tests.md` không thay thế cho việc chạy Atomic Red Team.
6. Trong ảnh CV ban đầu, T1050.001 cần sửa thành T1059.001 cho PowerShell.

## Quy trình kiểm chứng đề xuất

1. Ghi lại phiên bản và trạng thái service của Wazuh, Sysmon, agent; không đưa mật khẩu hoặc token vào ảnh/log công khai.
2. Dùng một phép thử vô hại tạo process command line có chuỗi nhận diện, chẳng hạn chạy PowerShell với `-enc` và payload chỉ in `LAB-ENCODED-TEST`.
3. Xác nhận Event ID 1 xuất hiện cục bộ trong `Microsoft-Windows-Sysmon/Operational`.
4. Tìm cùng event ở Wazuh và xác nhận rule ID `100100` cùng dữ liệu command line tương ứng.
5. Lưu bằng chứng tối thiểu: thời điểm, tên agent, Event ID, Rule ID, ảnh dashboard đã che thông tin nhạy cảm.
6. Chỉ kiểm thử các hành vi có tác động cao như truy cập LSASS hoặc tắt Defender trong VM riêng có snapshot, theo đúng bài Atomic đã đọc và kế hoạch khôi phục; không dùng log mẫu để tuyên bố runtime detection đã thành công.

## Hướng dẫn xử lý credential khi đưa lên GitHub

- Không ghi mật khẩu Dashboard/Indexer/API, SSH key, token, private key hoặc file password vào README, ảnh chụp hay commit.
- `Passadmin.txt` và `lệnh quên pass.txt` là tệp cục bộ cần giữ ngoài GitHub; `.gitignore` đã loại tên hai tệp này.
- Mật khẩu `admin` đã xuất hiện trong nội dung chat. Hãy xem credential này là đã lộ và đổi nó trước khi công khai repo; không chép lại mật khẩu mới vào tài liệu.
- Kiểm tra toàn bộ danh sách tệp sẽ commit và lịch sử commit trước khi push. `.gitignore` không tự gỡ tệp nếu nó đã được track.

