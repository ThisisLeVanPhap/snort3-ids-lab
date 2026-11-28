# Kết quả đánh giá thực nghiệm

Trạng thái evidence/dataset PASS.

Dataset có 20 case, 18 case primary, 56 run hợp lệ, 28 capture độc lập.

INVALID/EXCLUDED 0 run, UNVERIFIED 0 run.

| Nhóm/profile | TP | FP | TN | FN | Precision | Recall | FPR | Specificity | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| http/baseline | 5 | 3 | 3 | 0 | 0.625000 | 1.000000 | 0.500000 | 0.500000 | 0.769231 |
| http/tuned | 5 | 0 | 6 | 0 | 1.000000 | 1.000000 | 0.000000 | 1.000000 | 1.000000 |
| scan/baseline | 2 | 0 | 5 | 0 | 1.000000 | 1.000000 | 0.000000 | 1.000000 | 1.000000 |
| scan/tuned | 2 | 0 | 5 | 0 | 1.000000 | 1.000000 | 0.000000 | 1.000000 | 1.000000 |

Evaluation B chỉ phân tích định tính. Nhãn quyền truy cập là giả định, không có hệ xác thực/phân quyền được thực thi để tính security metrics.

Repetition 2/3 nằm trong evidence_index và comparison, được tách khỏi metrics primary.
Các chỉ số chỉ mô tả dataset Docker lab theo protocol đã chốt.

## Functional agreement với thiết kế riêng của profile

- http/baseline. 11/11 case hợp lệ đúng native expectation.
- http/tuned. 11/11 case hợp lệ đúng native expectation.
- scan/baseline. 7/7 case hợp lệ đúng native expectation.
- scan/tuned. 7/7 case hợp lệ đúng native expectation.

## Kết quả theo case primary

| Case | Ground truth | Baseline alerts | Tuned alerts | Cùng PCAP |
| --- | --- | --- | --- | --- |
| HTTP-001 | False | 0 | 0 | True |
| HTTP-002 | True | 1 | 1 | True |
| HTTP-003 | False | 1 | 0 | True |
| HTTP-004 | True | 1 | 1 | True |
| HTTP-005 | False | 1 | 0 | True |
| HTTP-006 | False | 0 | 0 | True |
| HTTP-007 | False | 1 | 0 | True |
| HTTP-008 | True | 1 | 1 | True |
| HTTP-009 | False | 0 | 0 | True |
| HTTP-011 | True | 1 | 1 | True |
| HTTP-012 | True | 1 | 1 | True |
| SCAN-101 | False | 0 | 0 | True |
| SCAN-102 | False | 0 | 0 | True |
| SCAN-103 | False | 0 | 0 | True |
| SCAN-104 | False | 0 | 0 | True |
| SCAN-105 | False | 0 | 0 | True |
| SCAN-106 | True | 1 | 1 | True |
| SCAN-107 | True | 1 | 1 | True |

## Sai khác theo mục tiêu signature

- http/baseline. FP=['HTTP-003', 'HTTP-005', 'HTTP-007'], FN=[].
- http/tuned. FP=[], FN=[].
- scan/baseline. FP=[], FN=[].
- scan/tuned. FP=[], FN=[].

## Lặp độc lập

| Case/profile | Repetitions hợp lệ | Relevant alert counts theo lượt |
| --- | --- | --- |
| HTTP-002/baseline | 3 | [1, 1, 1] |
| HTTP-002/tuned | 3 | [1, 1, 1] |
| HTTP-003/baseline | 3 | [1, 1, 1] |
| HTTP-003/tuned | 3 | [0, 0, 0] |
| SCAN-101/baseline | 3 | [0, 0, 0] |
| SCAN-101/tuned | 3 | [0, 0, 0] |
| SCAN-106/baseline | 3 | [1, 1, 1] |
| SCAN-106/tuned | 3 | [1, 1, 1] |

## Điểm phát hiện scan

| Case/repetition/profile | Packet index thực | Timestamp alert thực |
| --- | --- | --- |
| SCAN-106/1/baseline | 31 | 11/24-10:17:32.076636 |
| SCAN-106/1/tuned | 21 | 11/24-10:17:31.575985 |
| SCAN-106/2/baseline | 31 | 11/24-10:17:57.781995 |
| SCAN-106/2/tuned | 21 | 11/24-10:17:57.281832 |
| SCAN-106/3/baseline | 31 | 11/24-10:18:21.380028 |
| SCAN-106/3/tuned | 21 | 11/24-10:18:20.880212 |
| SCAN-107/1/baseline | 31 | 11/24-10:18:51.987522 |
| SCAN-107/1/tuned | 21 | 11/24-10:18:49.488065 |
| SCAN-108/1/baseline | 31 | 11/24-10:19:21.191475 |
| SCAN-108/1/tuned | 21 | 11/24-10:19:20.691456 |

## Nhãn chính sách giả định

| Case/profile | Nhãn giả định | Alert quan sát |
| --- | --- | --- |
| HTTP-010/tuned | assumed_authorized_admin | True |
| HTTP-010/baseline | assumed_authorized_admin | True |
| SCAN-108/baseline | assumed_authorized_inventory | True |
| SCAN-108/tuned | assumed_authorized_inventory | True |
