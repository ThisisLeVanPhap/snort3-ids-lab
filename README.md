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
| `artifacts/` | Dữ liệu và trạng thái sinh trong quá trình chạy; Git bỏ qua |

## Dữ liệu dashboard

Dữ liệu lịch sử hiện có trên máy được giữ nguyên trong `artifacts/evaluations/` và `artifacts/runs/`. Bản clone mới từ GitHub không chứa dữ liệu này; trang lịch sử sẽ thông báo chưa có evaluation. Live Demo vẫn có thể tạo dữ liệu phiên mới khi Docker lab sẵn sàng.

Để xem lại lịch sử trên máy khác, chép các thư mục evaluation và toàn bộ run liên quan vào đúng vị trí dưới `artifacts/`, giữ nguyên cấu trúc và nội dung để kiểm tra SHA-256. Có thể chép cả hai thư mục `artifacts/evaluations/` và `artifacts/runs/`. Không cần chép virtualenv; tạo lại bằng các lệnh cài đặt phía trên.

## Tài liệu và kiểm thử cục bộ

Báo cáo, tài liệu đầy đủ, test và công cụ QA nằm trong thư mục anh em `../snort3-ids-lab-support/`, bên ngoài Git repository. App chạy độc lập với thư mục này.

Nếu có bộ hỗ trợ trên máy, chạy test từ thư mục app:

```powershell
.\.venv-dashboard\Scripts\python.exe ..\snort3-ids-lab-support\run_tests.py
```

Đồ án An toàn thông tin IT4015 — Đại học Bách khoa Hà Nội.
