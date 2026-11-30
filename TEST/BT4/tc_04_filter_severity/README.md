# TC04 — Filter theo severity

**Mục tiêu:** alert có severity **dưới** `min_severity` bị loại (không vào repository, đếm trong stats); bằng ngưỡng thì giữ.

**Input:** 4 event priority 4, 3, 2, 1 (SID 1401–1404); config `alert.filter.min_severity = HIGH`.

**Chạy:**

```bash
python -m alert.cli ingest --input TEST/BT4/tc_04_filter_severity/detections.jsonl \
    --config TEST/BT4/tc_04_filter_severity/config.json \
    --store TEST/BT4/tc_04_filter_severity/alerts.jsonl --no-console
pytest tests/bt4/test_tc04_filter_severity.py
```

**Kết quả mong đợi / thực tế:**

| SID | severity | Kết quả |
|---|---|---|
| 1401 | LOW | filtered `min_severity` |
| 1402 | MEDIUM | filtered `min_severity` |
| 1403 | HIGH | giữ (bằng ngưỡng) |
| 1404 | CRITICAL | giữ |

`alerts.jsonl` chỉ có SID 1403, 1404; `stats.filtered = 2` với reason `min_severity`.

**Kết luận: PASS.**
