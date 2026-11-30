# BT4 — Alert & Report test cases

Mỗi thư mục `tc_XX_<tên>/` gồm `README.md`, `detections.jsonl` + `config.json` (sinh bởi `tests/gen_detections_bt4.py`, timestamp cố định), output thật (`alerts.jsonl`, `report.*`, `query*.txt`, log) và unit test tương ứng trong `tests/bt4/`.

Chạy lại toàn bộ (từ thư mục gốc repo):

```bash
PYTHON=.venv/bin/python bash TEST/run_bt4.sh
pytest tests/bt4 -q
```

`run_bt4.sh` chạy CLI thật (`python -m alert.cli`, `python -m report.cli`) nên output commit đúng là output chương trình tạo ra. `tests/gen_detections_bt4.py` ghi đè `detections.jsonl`/`config.json` nhưng không đụng output.

| Case | Nội dung | Điểm kiểm tra chính | Kết quả |
|---|---|---|---|
| [TC01](tc_01_valid_event/) | Event hợp lệ | đủ field, `alert_id` unique | PASS |
| [TC02](tc_02_severity_mapping/) | Priority → severity | map 1–4, default + reason | PASS |
| [TC03](tc_03_missing_fields/) | Thiếu trường | rejected/partial, không crash | PASS |
| [TC04](tc_04_filter_severity/) | Filter severity | dưới ngưỡng bỏ, bằng giữ | PASS |
| [TC05](tc_05_filter_sid/) | Filter SID | suppress/include, suppress thắng | PASS |
| [TC06](tc_06_distinct_groups/) | Khác khóa | 3 nhóm count=1 | PASS |
| [TC07](tc_07_window_inside/) | Trong cửa sổ | count=4, biên inclusive | PASS |
| [TC08](tc_08_window_outside/) | Ngoài cửa sổ | nhóm mới, nhóm cũ giữ nguyên | PASS |
| [TC09](tc_09_repository/) | Repository | round-trip, nối `alert_id`, dòng hỏng | PASS |
| [TC10](tc_10_query/) | Query | thời gian inclusive + AND | PASS |
| [TC11](tc_11_severity_stats/) | Severity stats | 4 mức, tổng alerts/events | PASS |
| [TC12](tc_12_top_sid_ip/) | Top-N | theo events, tie-break, cắt N | PASS |
| [TC13](tc_13_protocol_time/) | Protocol/time | bucket UTC, biên giờ | PASS |
| [TC14](tc_14_report_output/) | Report output | text khớp JSON, khoảng rỗng | PASS |

Ngoài 14 case còn test end-to-end `tests/bt4/test_e2e_pipeline.py`: PCAP của BT3 case 14 → `main.py` → `alerts.jsonl` → `report.cli`; và test `--no-alert` giữ hành vi BT3.
