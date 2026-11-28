# Snort 3 IDS Lab

Ứng dụng Streamlit để xem cảnh báo Snort 3, phân tích dữ liệu thực nghiệm và chạy demo phát hiện HTTP/Nmap trong Docker lab cô lập.

## Yêu cầu

- Windows và Python 3.11.
- Docker Desktop dùng Linux containers/WSL2 để chạy Live Demo. Xem dữ liệu lịch sử có sẵn không cần Docker.

## Cài đặt và chạy

Mở PowerShell tại thư mục repository:

```powershell
python -m venv .venv-dashboard
.\.venv-dashboard\Scripts\python.exe -m pip install -r requirements-dashboard.lock.txt
.\scripts\preflight.ps1
.\scripts\start_demo.ps1
```

Mở [Dashboard](http://127.0.0.1:8501). Nhấn F8 hoặc Ctrl+Alt+G để bật/tắt Study Mode.

Nếu đã có `.venv-dashboard` với đủ thư viện, chỉ cần chạy `start_demo.ps1`.

Chuẩn bị Docker lab lần đầu:

```powershell
docker compose build
```

Trong **Live Demo**, dùng **Start Lab**, chọn kịch bản rồi chạy. Traffic chỉ được tạo giữa các container trong mạng Docker nội bộ. Sensor quan sát thụ động và ghi cảnh báo JSON; app không phải IPS.

Dừng dashboard:

```powershell
.\scripts\stop_demo.ps1
# Dừng cả dashboard và lab của dự án:
.\scripts\stop_demo.ps1 -Lab
```

## Thành phần

| Đường dẫn | Vai trò |
| --- | --- |
| `dashboard/` | Giao diện, controller, worker và tài nguyên Study Mode |
| `scripts/` | Launcher, điều khiển lab, kịch bản, kiểm tra đầu ra và tính metrics |
| `snort/` | Cấu hình và rule baseline/tuned |
| `infra/`, `traffic/`, `web/` | Docker image và web server nội bộ |
| `evaluation/protocol.json` | Định nghĩa kịch bản và protocol app sử dụng |
| `.streamlit/`, `compose.yaml` | Cấu hình dashboard và Docker lab |
| `artifacts/` | Dữ liệu lịch sử đi kèm app; dữ liệu và trạng thái chạy mới được Git bỏ qua |

## Dữ liệu dashboard

Repository chứa sẵn hai dataset thực nghiệm trong `artifacts/evaluations/` và 58 run liên quan trong `artifacts/runs/` (khoảng 2,9 MB). Sau khi clone và cài thư viện, dashboard đọc được lịch sử ngay, không cần Docker hoặc chép dữ liệu riêng. Danh sách dữ liệu đi kèm nằm trong `artifacts/history_selection.json`.

Dataset nghiệm thu `20261124T101956Z-607255b9` có kết quả PASS và là lựa chọn mặc định: 20 cases, 56 runs, 28 PCAP, 31 cảnh báo, 4 detector/profile. Dataset cũ `20261124T100931Z-644453b4` có kết quả INVALID; giữ lại để đối chiếu lịch sử, không coi là kết quả đã nghiệm thu.

Các file dữ liệu gốc được giữ nguyên byte; `.gitattributes` tắt chuyển đổi xuống dòng đối với evidence để SHA-256 vẫn khớp khi clone trên Windows. Chỉ các thư mục lịch sử đã chọn được Git theo dõi. Run mới, phiên Live Demo, log launcher và trạng thái tiến trình vẫn được bỏ qua. Không cần chép virtualenv; tạo lại bằng các lệnh cài đặt phía trên.

## Tài liệu và kiểm thử cục bộ

Báo cáo, tài liệu đầy đủ, test và công cụ QA nằm trong thư mục anh em `../snort3-ids-lab-support/`, bên ngoài Git repository. App chạy độc lập với thư mục này.

Nếu có bộ hỗ trợ trên máy, chạy test từ thư mục app:

```powershell
.\.venv-dashboard\Scripts\python.exe ..\snort3-ids-lab-support\run_tests.py
```

Đồ án An toàn thông tin IT4015 — Đại học Bách khoa Hà Nội.
