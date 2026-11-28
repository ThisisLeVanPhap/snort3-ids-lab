# `artifacts/`

`history_selection.json` liệt kê hai dataset và 58 run lịch sử đi kèm repository. Các dataset nằm trong `evaluations/<evaluation_id>/`, còn PCAP, JSON alert, log, rule/config snapshot và manifest SHA-256 nằm trong `runs/<run_id>/`.

Giữ nguyên nội dung các file lịch sử để kiểm tra hash vẫn đúng. Dataset cũ có trạng thái INVALID được giữ nguyên để đối chiếu, không thay thế dataset nghiệm thu PASS.

Git chỉ theo dõi các thư mục lịch sử được chọn trong `.gitignore`. Run/evaluation mới, trạng thái launcher, khóa chạy và phiên Live Demo được bỏ qua. `.gitattributes` giữ nguyên byte của dữ liệu lịch sử khi commit và checkout.
