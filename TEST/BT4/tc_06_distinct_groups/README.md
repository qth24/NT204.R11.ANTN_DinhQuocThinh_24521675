# TC06 — Hai event khác nhau

**Mục tiêu:** khác SID, khác src hoặc khác dst → hai nhóm độc lập, mỗi nhóm `count = 1`.

**Input:** 3 event cùng timestamp: (SID 1601, 10.0.0.5→192.168.1.20), (SID 1602, cùng cặp IP), (SID 1601, 10.0.0.3→192.168.1.20).

**Chạy:**

```bash
python -m alert.cli ingest --input TEST/BT4/tc_06_distinct_groups/detections.jsonl \
    --config TEST/BT4/tc_06_distinct_groups/config.json \
    --store TEST/BT4/tc_06_distinct_groups/alerts.jsonl --no-console
pytest tests/bt4/test_tc06_distinct_groups.py
```

**Kết quả mong đợi / thực tế:** 3 alert, 3 `alert_id` khác nhau, tất cả `count = 1`.

| alert_id | SID | src_ip | dst_ip |
|---|---|---|---|
| A000001 | 1601 | 10.0.0.5 | 192.168.1.20 |
| A000002 | 1602 | 10.0.0.5 | 192.168.1.20 |
| A000003 | 1601 | 10.0.0.3 | 192.168.1.20 |

**Kết luận: PASS.**
