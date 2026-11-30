# TC14 — Report output

**Mục tiêu:** sinh được text + JSON; số liệu text khớp JSON khớp repository; khoảng rỗng vẫn là báo cáo hợp lệ.

**Input:** 3 event → 3 alert (SID 5001/5002/5003, priority 1/2/3).

**Chạy:**

```bash
bash TEST/run_bt4.sh 14
pytest tests/bt4/test_tc14_report_output.py
```

**Kết quả mong đợi / thực tế (report đầy đủ):**

| Chỉ số | Giá trị |
|---|---|
| total_alerts / total_count | 3 / 3 |
| CRITICAL / HIGH / MEDIUM / LOW | 1 / 1 / 1 / 0 (mỗi mức 1 event) |
| Top SID | 5001, 5002, 5003 |
| Protocol | TCP 3 alerts / 3 events |
| Timeline hour | `2026-11-15T10:00:00Z` 3 alerts / 3 events |

File `report.txt` khớp chính xác output của `format_text`; `report.json` khớp `format_json` (bỏ `generated_from` vì đường dẫn store khác nhau khi chạy test). Khoảng rỗng 2030 (`report_empty.*`): mọi số = 0, list rỗng, timeline rỗng, `period` vẫn có.

**Kết luận: PASS.**
