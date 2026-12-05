# Detection rules

Mỗi rule là một module trong `engine/rules/`, kế thừa `Rule` và khai báo: Rule ID, tên, mô tả, severity, ngưỡng, cửa sổ thời gian, ánh xạ MITRE ATT&CK. Rule đọc bảng `events` và trả về các `Detection` (thực thể, khoảng thời gian, danh sách event bằng chứng kèm vai trò, evidence dạng JSON, lý do kết luận).

Ngưỡng và cửa sổ thời gian chỉnh trong `config/settings.json` (xem `config/settings.example.json`).

Cách gom "một đợt" dùng chung cho các rule: event của cùng một thực thể được sắp theo thời gian và tách thành các đợt mỗi khi khoảng cách giữa hai event liên tiếp lớn hơn cửa sổ thời gian. Mỗi đợt thỏa điều kiện cho ra đúng một detection.

## SOC-001 — SSH Brute Force

| Thuộc tính | Giá trị |
|---|---|
| Nguồn | `linux_auth`, action `failed_login` |
| Thực thể | (IP nguồn, host đích) |
| Điều kiện | Có ít nhất `threshold` = 5 lần đăng nhập thất bại trong `window_seconds` = 60 giây (tính cả đúng 60 giây) |
| Theo dõi tiếp | `followup_seconds` = 60 giây sau đợt thất bại (đúng mốc của đề bài) |
| Chế độ đúng đề (`require_followup`) | `false` (mặc định): báo cả đợt thất bại đơn thuần (MEDIUM) để analyst thấy tấn công chưa thành công. `true`: **chỉ** báo khi đợt thất bại được theo sau bởi đăng nhập thành công hoặc khóa tài khoản, đúng nguyên văn điều kiện của đề |
| MITRE | T1110.001 Brute Force: Password Guessing |

Ba mẫu được phân biệt trong `evidence.pattern`:

| Mẫu | Điều kiện thêm | Severity |
|---|---|---|
| `failed_login_burst` | Chỉ có chuỗi thất bại | 3 MEDIUM |
| `account_lockout` | Có event khóa tài khoản trên cùng host, cùng IP hoặc cùng username bị thử | 4 HIGH |
| `success_after_failures` | Có đăng nhập thành công từ **cùng IP** trên **cùng host**, sau thời điểm đạt ngưỡng | 5 CRITICAL |

`evidence.matches_assignment_condition` = `true` khi alert đúng điều kiện của đề (≥ 5 thất bại trong 60 giây, sau đó thành công hoặc bị khóa từ cùng IP). Bật chế độ đúng đề trong `config/settings.json`: `"ssh_bruteforce": {"require_followup": true}`.

Dòng `sudo` (thành công, nhập sai mật khẩu) và `pam_unix(...:auth): authentication failure` được parse thành action riêng (`sudo_command`, `sudo_auth_failure`, `auth_failure`) và **không** được đếm là SSH failed login.

Event thành công / khóa tài khoản được lưu thành bằng chứng riêng (`successful_logins`, `account_lockouts`) với vai trò riêng trong `alert_events`.

Không báo động khi: dưới 5 lần; 5 lần nhưng trải quá 60 giây; thất bại rải trên nhiều IP hoặc nhiều host; một lần đăng nhập thành công đơn lẻ; đăng nhập thành công từ IP khác.

## SOC-002 — Internal Port Scan

| Thuộc tính | Giá trị |
|---|---|
| Nguồn | Suricata `network_flow` và Sysmon `network_connection` |
| Thực thể | (IP nguồn, IP đích) |
| Điều kiện | Ít nhất `threshold` = 15 cổng đích **khác nhau** trong `window_seconds` = 30 giây |
| `internal_only` | Mặc định `true`: chỉ xét IP nguồn nội bộ (RFC1918, loopback, link-local, IPv6 ULA) |
| Severity | 3 MEDIUM |
| MITRE | T1046 Network Service Discovery |

Evidence: danh sách cổng (tối đa 500), số cổng khác nhau, số cổng nhiều nhất trong một cửa sổ, toàn bộ event kết nối. Lặp lại cùng một cổng không làm tăng số đếm.

## SOC-003 — Suspicious Process Execution

Dựa trên Sysmon Event ID 1. Mỗi tiến trình được **chấm điểm** theo các dấu hiệu; alert sinh ra khi điểm >= `min_score` (mặc định 2).

| Nhóm | Dấu hiệu | Điểm |
|---|---|---|
| Vị trí (tính tối đa một) | `exec_from_appdata_temp` (`\AppData\Local\Temp\`) | 2 |
| | `exec_from_temp` (`\Temp\`, `\Windows\Temp\`, `\tmp\`) | 2 |
| | `exec_from_appdata` (`\AppData\Roaming\`, `\AppData\Local\`, `\AppData\LocalLow\`; đề bài yêu cầu Temp **hoặc AppData**) | 2 |
| | `exec_from_unusual_dir` (`\Users\Public\`, exe ngay trong `\ProgramData\`, `$Recycle.Bin`, `\PerfLogs\`, `\Downloads\`) | 2 |
| Command line | `encoded_powershell` (`-enc <base64>`) | 3 |
| | `hidden_window` (`-w hidden`) | 2 |
| | `download_cradle` (`DownloadString`, `Net.WebClient`, `FromBase64String`, `IEX`, ...) | 2 |
| | `certutil_download_or_decode`, `bitsadmin_transfer`, `mshta_remote_script`, `regsvr32_scriptlet`, `rundll32_script`, `shadow_copy_deletion`, `wmic_process_create` | 3 mỗi loại |
| Parent | `office_spawned_script_host` (Word/Excel/Outlook... sinh ra cmd, powershell, wscript, mshta, ...) | 3 |
| | `web_server_spawned_shell` (w3wp, httpd, nginx, php-cgi, tomcat, java, node sinh ra cmd/powershell...: dấu hiệu webshell trên máy chủ web) | 3 |

Điểm -> severity: 2 -> LOW, 3-4 -> MEDIUM, 5-6 -> HIGH, >= 7 -> CRITICAL.

Giảm false positive:

- **Chỉ có dấu hiệu vị trí** thì alert ở mức LOW và lý do ghi rõ "location only: review, not necessarily malicious". Rule không kết luận mọi tiến trình trong Temp là malware.
- Nếu chỉ có dấu hiệu vị trí và parent là trình cài đặt tin cậy (`trusted_parent_names`: msiexec.exe, trustedinstaller.exe, tiworker.exe) thì trừ 2 điểm và không báo. Parent tin cậy **không** che được dấu hiệu command line.
- `allow_image_patterns`: regex đường dẫn không bao giờ báo.
- Thiếu `ParentImage` hoặc `CommandLine`: không suy đoán; ghi `parent_unknown` / `command_line_unknown` trong evidence.
- Nhiều lần chạy cùng một file trên cùng host trong `dedup_window_seconds` = 300 giây gộp thành một alert.

MITRE: T1059 Command and Scripting Interpreter / T1204 User Execution.

## SOC-004 — Network-to-Host Pivot (lateral movement)

Đúng theo đề: **một IP nội bộ bị Suricata cảnh báo mức cao, sau đó chính IP này khởi tạo kết nối tới các host nội bộ khác (Sysmon ghi nhận) trong vòng 5 phút.**

| Thuộc tính | Giá trị |
|---|---|
| Alert đầu vào | Suricata `ids_alert` có severity chuẩn hóa ≥ `min_alert_severity` = 4 (Suricata priority 1 = HIGH) |
| IP pivot | Endpoint **nội bộ** của alert: IP đích nếu là tấn công từ ngoài vào; nếu đích không nội bộ thì IP nguồn nội bộ (alert đi ra, ví dụ C2) |
| Kết nối Sysmon | Event ID 3 có `SourceIp` = IP pivot, `DestinationIp` là **IP nội bộ khác** (không phải peer của alert), cổng đích không thuộc `ignore_dst_ports` (53, 123, 137, 138: DNS, NTP, NetBIOS) |
| Cửa sổ thời gian | Kết nối nằm trong [thời điểm alert, alert + `window_seconds` = 300 giây]. Kết nối **trước** alert không tính |
| Ngưỡng | ≥ `min_internal_targets` = 1 host nội bộ khác |
| Severity | 4 HIGH; 5 CRITICAL khi IP pivot chạm ≥ `escalate_targets` = 3 host nội bộ |
| Thực thể | `entity_key = "<pivot_ip>|<hostname>"`, `src_ip` = IP pivot, `dst_ip` = host đích nếu chỉ có một |
| MITRE | TA0008 Lateral Movement (T1021 Remote Services) |

Evidence: `pivot_ip`, `remote_ips`, `alert_direction` (`inbound`/`outbound`), các signature, `internal_targets` dạng `ip:port`, `first_delay_seconds`, tên tiến trình; vai trò event trong `alert_events` là `suricata_alert` và `sysmon_internal_connection`. Nhiều alert cùng IP pivot gần nhau được gộp thành một detection.

Ví dụ trong dữ liệu mẫu (kịch bản S14): Suricata báo exploit 203.0.113.99 -> 10.0.0.30 (priority 1); 60 giây sau WS02 (10.0.0.30) chạy `rundll32.exe` kết nối 10.0.0.40:445 và 10.0.0.41:3389 -> một alert SOC-004 HIGH. Các kịch bản âm: S15 (alert không có hoạt động nội bộ), S16 (kết nối nội bộ sau 20 phút), S18 (alert severity thấp).

## SOC-005 — Web Attack (thêm cho website, ngoài 4 rule của đề)

Đọc access log nginx/Apache (`ingestors/web_access.py`). Rule nằm ở `engine/rules/web_attack.py`.

| Thuộc tính | Giá trị |
|---|---|
| Dữ liệu | Event `web_request`, gom theo IP client (và tên máy chủ web), chia đợt khi hai request cách nhau quá `group_gap_seconds` = 300 giây |
| Dấu hiệu tấn công (trên URL đã giải mã 2 lần, viết thường) | `sql_injection` (`union select`, `' or '1'='1`, `or 1=1`, `sleep(`, `information_schema`, `waitfor delay`, `; drop table`, `'--`), `xss` (`<script`, `javascript:`, `onerror=`, `<svg`, `document.cookie`), `path_traversal` (`../`, `/etc/passwd`, `win.ini`), `command_injection` (`;cat `, `\|id `, `$(`, `${jndi:` cả trong User-Agent) |
| Dấu hiệu dò thám | File nhạy cảm (`/.env`, `/.git/`, `/phpmyadmin`, `/wp-config.php`, `/server-status`, `/backup.zip`...), công cụ quét tự khai trong User-Agent (sqlmap, nikto, nmap, gobuster, nuclei...) |
| Báo khi | có request tấn công; hoặc >= `error_threshold` = 20 response 4xx trong `error_window_seconds` = 60 giây; hoặc có công cụ quét / >= `min_probe_requests` = 3 lần dò file nhạy cảm |
| Severity | 4 HIGH: request tấn công được trả 2xx (có thể đã thành công); 3 MEDIUM: có request tấn công, hoặc lỗi 4xx dồn dập; 2 LOW: chỉ dò thám |
| Thực thể | `entity_key = "<ip>|<web_server_name>"`; incident gộp theo IP, nên IP vừa dò SSH vừa tấn công web thành **một** incident (kịch bản S01 + S27) |
| MITRE | T1190 Exploit Public-Facing Application / T1595 Active Scanning |

Evidence: `pattern`, `attack_categories` (đếm theo loại), `answered_2xx`, `probe_requests`, `scanner_user_agents`, `error_responses`, `error_burst`, `status_counts`, `samples` (tối đa 20 request). Vai trò event: `web_attack_request`, `web_probe_request`, `web_error_response`.

Các regex được viết để không có hai cách khớp cùng một đoạn (chú thích SQL `/*...*/` dùng `[^*]`). Fuzz test có các ca ReDoS riêng cho rule này.

## Correlation, deduplication và incident

Thuật ngữ:

| Khái niệm | Định nghĩa | Hành vi |
|---|---|---|
| Duplicate alert | Cùng rule, cùng thực thể, khoảng thời gian giao nhau **hoặc** cách alert trước không quá `alert_cooldown_seconds` = 600 giây (incident của alert đó chưa CLOSED/FALSE_POSITIVE), không có bằng chứng mới | Không ghi gì |
| Updated alert | Như trên nhưng có event mới hoặc severity tăng | Cập nhật alert cũ; `occurrence_count` = số lần rule phát hiện (đợt) đã gộp vào alert này |
| Related event | Event là bằng chứng của alert | Dòng trong `alert_events` |
| Related alert | Alert khác (kể cả khác rule) về **cùng thực thể**, cách incident không quá 30 phút | Gắn vào cùng incident, `occurrence_count` của incident + 1 |
| Incident | Vụ việc gồm một hoặc nhiều alert liên quan | Bảng `incidents` |

- **Cooldown dedup**: một kẻ tấn công thử SSH 4 đợt, mỗi đợt cách 3 phút (kịch bản S19) sinh 4 detection nhưng chỉ còn **1 alert** với `occurrence_count = 4`; evidence `occurrences` liệt kê từng đợt.
- **Chỉ số giảm nhiễu** (`python main.py stats`, trang Overview): raw alerts = detection thô của rule + số Suricata alert; so với số alert sau dedup và số incident. Dữ liệu mẫu: 18 raw alerts (14 detection + 4 Suricata alert) -> 11 alert -> 10 incident, giảm 44,4% số mục phải xử lý.
- Fingerprint của alert: `sha256(rule_id | entity_key | thời điểm bắt đầu)`, có ràng buộc UNIQUE.
- Thực thể của incident: `ip:<src_ip>` nếu alert có IP nguồn, ngược lại `host:<hostname>`.
- Alert chỉ gần nhau về thời gian nhưng khác thực thể **không** bị gộp.
- Incident đã CLOSED hoặc FALSE_POSITIVE không được tái sử dụng: đợt sự kiện mới tạo incident mới. Xử lý lại dữ liệu cũ không tạo incident trùng vì alert vẫn gắn với incident đã đóng.
- Khi một event đến muộn nối hai alert cùng thực thể, hai alert được hợp nhất thành một.

## Giới hạn đã biết của các rule

Tổng hợp từ ma trận kịch bản (xem `benchmark_report.md`) và từ phạm vi thiết kế của rule:

| Rule | Bỏ sót (false negative) | Báo nhầm (false positive) |
|---|---|---|
| SOC-001 | Tấn công chậm (1 lần / 30 giây); password spraying từ nhiều IP | Script cấu hình sai thử lại 6 lần liên tiếp |
| SOC-002 | Quét chậm (1 cổng / 5 giây); quét từ IP ngoài khi `internal_only = true`; quét ngang một cổng trên nhiều host (ngoài phạm vi rule) | Máy giám sát hợp lệ kiểm tra 20 cổng |
| SOC-003 | Malware nằm trong Program Files với command line bình thường; payload trong Temp được khởi chạy qua msiexec | Công cụ portable chạy từ Downloads; ứng dụng người dùng cài trong `AppData\Local\Programs`; agent quản trị dùng PowerShell `-enc` |
| SOC-004 | Kết nối nội bộ xảy ra sau alert hơn 5 phút; kẻ tấn công di chuyển trước khi IDS kịp báo; có NAT giữa sensor và host (IP trong alert không phải IP nội bộ của host) | IDS báo nhầm mức cao trên một máy rồi máy đó truy cập file share nội bộ bình thường |
| SOC-005 | Dò thư mục chậm (dưới 20 lỗi / phút); tấn công nằm trong body của POST (access log không ghi body) | Người dùng tìm kiếm chữ "union select"; công cụ kiểm tra link chết gặp nhiều 404 |

Ngoài ra: đổi ngưỡng không tự xóa alert cũ; rule không dùng threat intelligence, chữ ký số hay hash file.
