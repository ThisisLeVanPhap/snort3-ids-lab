# Protocol đánh giá Phase 3B · revision 2

Revision 1 chốt ngày 24/11/2026 trước thí nghiệm Phase 3B, giữ tại evaluation/revisions/protocol-v1.json và EVALUATION_PROTOCOL-v1.md. Revision 2 sửa duy nhất status HTTP kỳ vọng của HTTP-012 từ 404 thành 200 sau khi thực nghiệm cho thấy BaseHTTPRequestHandler chuẩn hóa leading slash. Ground-truth labels, expected signature matches và các detector giữ nguyên. Dataset v1 và run FAIL được bảo toàn. Dataset v2 tái sử dụng các run của case không đổi và chạy mới hai profile của HTTP-012. Đây là sửa lỗi đặc tả response trước phép đo sửa đổi, không đổi nhãn theo kết quả detector.

Bản máy đọc được là evaluation/protocol.json. Mỗi evaluation lưu bản sao và SHA-256 của cả JSON lẫn tài liệu này. Mọi revision tiếp theo phải được lưu riêng cùng lý do.

## Mục tiêu và ground truth

Evaluation A đo signature correctness đối với một mục tiêu chung đã định nghĩa trước. HTTP positive là method GET với normalized URI path chính xác /admin, bao gồm percent decoding, dot-segment resolution và collapse nhiều slash. Query không thuộc path. Các trường hợp còn lại là negative. Hai profile được chấm theo cùng mục tiêu này. Baseline vốn được viết để match tiền tố, nên FP theo mục tiêu chung không có nghĩa baseline sai với thiết kế ban đầu của nó. Báo cáo giữ riêng expected native-profile match và common-target label.

Portscan positive là Nmap TCP connect scan 32 cổng 8064–8095 của đúng web container, gồm 8080 mở và 31 cổng đóng, tốc độ tối đa 10 hoặc 2 probes/giây, một retry, giới hạn 60 giây. Negative là HTTP bình thường, năm HTTP connection cùng service, mười TCP connection tới cổng mở, một đợt kiểm tra quản trị bốn cổng với tối đa ba phản hồi âm, hoặc một kết nối tới cổng đóng. Các negative được thiết kế nằm dưới ngưỡng medium/high hiện có. Không thay đổi threshold ở Phase 3B.

Evaluation B chỉ phân tích định tính theo nhãn chính sách giả định. Có cặp GET /admin và cặp scan 32 cổng cùng mẫu traffic nhưng được giả định cho phép hoặc ngoài chính sách. Lab không có cơ chế xác thực/phân quyền để chứng thực ground truth về xâm nhập, nên không tính security TP/FP/TN/FN, Precision, Recall, FPR hoặc F1. Nhãn này được chốt từ hành động/threat model thử nghiệm, không suy từ Snort.

## Dataset và đơn vị đánh giá

12 case HTTP gồm tám case Phase 3A, GET /about, GET /admin có quyền theo giả định, GET /docs/../admin và GET //admin. Case /admin được phép dùng riêng cho phân tích B, tránh đếm lặp cùng wire specification trong metrics A. Như vậy HTTP A có 11 case độc lập về đặc tả method/URI, 5 positive và 6 negative. Hai ca normalization mới kiểm tra thêm hành vi inspector, giữ nguyên nhãn kể cả kết quả trái kỳ vọng.

8 case scan gồm năm negative đã mô tả, hai positive Nmap 32 cổng ở tốc độ 10 và 2, và một scan quản trị được phép giống scan nhanh dùng riêng cho B. Scan A có 7 case, 2 positive và 5 negative. Không tạo thêm biến thể scan chỉ để đủ năm positive. Hai positive là cùng một kiểu TCP connect scan với tốc độ khác nhau, nên độ đa dạng còn thấp.

Mỗi case chạy hai profile trên cùng PCAP thật. HTTP capture/analyze bằng tuned rồi replay baseline. Scan capture/analyze bằng medium rồi replay high. Cả hai phía so sánh định lượng dùng offline pcap DAQ, tiến trình Snort mới và cùng timestamp/thứ tự packet. Cặp replay không là hai quan sát độc lập về traffic. Tổng cộng 20 case được đặt tên, 18 case dùng định lượng A.

Lặp độc lập thêm hai lần cho HTTP-002, HTTP-003, SCAN-101 và SCAN-106, tạo ba capture độc lập cho mỗi case này. Repetition 1 là tập primary đã chọn trước. Repetition 2/3 chỉ đánh giá ổn định, không cộng vào confusion matrix primary và không thay thế repetition 1 nếu repetition 1 lỗi. Tổng dự kiến 28 capture độc lập và 56 run phân tích theo profile.

Mỗi case có case_id, scenario_id, description, traffic_spec, ground_truth_label/rationale, expected_signature_match theo profile, evaluation_layers, detection_profiles, valid_mode, positive/negative definition, repetitions và evidence requirements trong JSON protocol.

## Metrics và alert liên quan

Đơn vị của confusion matrix là một scenario execution hợp lệ của repetition 1, cho từng detector và profile. HTTP chỉ đếm rule 1:1000001 đúng revision 1/2 của profile. Scan chỉ đếm event 122:1:1 hoặc 122:5:1. Phải đúng IP lab và chiều/hướng khi phù hợp. Nhiều alert trong run chỉ tạo một prediction positive. Tổng alert thực tế được báo riêng.

TP = positive có relevant alert, FP = negative có relevant alert, TN = negative không có relevant alert, FN = positive không có relevant alert. Precision = TP/(TP+FP), Recall = TP/(TP+FN), FPR = FP/(FP+TN), Specificity = TN/(TN+FP). F1 dùng 2PR/(P+R). Mẫu số bằng 0 trả N/A kèm lý do, kể cả F1 khi Precision/Recall chưa xác định hoặc P+R=0.

Phải báo evaluated cases, excluded/invalid runs, UNVERIFIED khi thiếu coverage, số run, capture độc lập và actual/relevant alert counts riêng. Không dùng 30 run PASS Phase 3A, packet hay alert làm mẫu số cho case metrics. Không suy latency mili giây từ pkt_num. Detection point chỉ ghi packet index và timestamp thực từ alert.

## Điều kiện hợp lệ và loại trừ

Run chỉ được chấm khi identity/profile/scenario đúng protocol, config/rule hash đúng profile đã chốt, manifest hashes khớp, PCAP có dữ liệu, rule/config validate thành công, Snort xử lý packet với exit code 0, log parse được và endpoints phù hợp. Lỗi hạ tầng, startup, thiếu/corrupt file, hash mismatch, sai profile, unknown SID, thiếu nhãn và run ID trùng phải được báo rõ INVALID/EXCLUDED. Coverage thiếu là UNVERIFIED. Không âm thầm bỏ qua evidence lỗi hoặc tính thành FN/TN.

Nếu wrapper đánh FAIL chỉ vì detector khác kỳ vọng nhưng Snort và traffic evidence hợp lệ, đó là detection_mismatch và vẫn được chấm theo alert quan sát được. Giữ run lỗi gốc và mọi lần chạy lại. Không thay nhãn sau kết quả để cải thiện metrics.

## Bảo toàn và tái lập

Trước thí nghiệm, lập SHA-256 cho evidence cũ. Output mới ghi artifacts/runs/ và artifacts/evaluations/<evaluation_id>/, không ghi đè. Dataset manifest liệt kê case, repetition, profile và đường dẫn manifest kèm hash. Engine đọc và xác minh dữ liệu gốc để sinh CSV/JSON derived, không dùng observed count đã ghi sẵn làm nguồn prediction.

Tách ba thao tác run, evaluate và report. Evaluate/report không cần Docker và tạo thư mục derived mới khi tính lại. Chỉ dùng thư viện chuẩn Python cho metrics. Synthetic unit fixtures nằm ở tests và thư mục tạm, không được đưa vào empirical dataset.

## Giới hạn nghiên cứu

Tập nhỏ, cân bằng có chủ đích, một host, một HTTP rule và một kiểu TCP scan trong Docker. PCAP replay không bao phủ mọi timing/state live. Checksum exception và false-positive context giữ như Phase 3A. Metrics mô tả tập được chốt này, không chứng minh phát hiện mọi tấn công hay cuộc xâm nhập. Security labels là giả định định tính. Chỉ có hai positive scan, chưa đủ đánh giá độ đa dạng của các kỹ thuật scan khác.
