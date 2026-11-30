# TC11 — Severity statistics

**Mục tiêu:** `total_alerts`, `total_count` và phân bố severity đúng với dữ liệu mẫu; luôn có đủ 4 mức kể cả 0.

**Input:** 7 event → 4 alert:

| Alert | SID | priority | count |
|---|---|---|---|
| A000001 | 3001 | 1 (CRITICAL) | 3 |
| A000002 | 3002 | 2 (HIGH) | 2 |
| A000003 | 3003 | 3 (MEDIUM) | 1 |
| A000004 | 3004 | 4 (LOW) | 1 |

**Chạy:**

```bash
bash TEST/run_bt4.sh 11
pytest tests/bt4/test_tc11_severity_stats.py
```

**Kết quả mong đợi / thực tế (`report.json`):**

| severity | alerts | events |
|---|---|---|
| CRITICAL | 1 | 3 |
| HIGH | 1 | 2 |
| MEDIUM | 1 | 1 |
| LOW | 1 | 1 |

`summary = {total_alerts: 4, total_count: 7}`. Invariant: tổng alerts/events theo severity bằng summary.

**Kết luận: PASS.**
