# TC08 — Event ngoài cửa sổ

**Mục tiêu:** event vượt window đóng nhóm cũ và mở nhóm mới với `alert_id` mới; nhóm cũ giữ nguyên `count`/`last_seen`; kiểm tra biên `window + ε`.

**Input:** 3 event SID 1801, cùng 5-tuple, timestamp +0, +60 (đúng biên), +120.1 (vượt 60.1s); `window_seconds = 60`.

**Chạy:**

```bash
python -m alert.cli ingest --input TEST/BT4/tc_08_window_outside/detections.jsonl \
    --config TEST/BT4/tc_08_window_outside/config.json \
    --store TEST/BT4/tc_08_window_outside/alerts.jsonl --no-console
pytest tests/bt4/test_tc08_window_outside.py
```

**Kết quả mong đợi / thực tế:**

| Alert | count | first_seen | last_seen | packet_ids |
|---|---|---|---|---|
| A000001 | 2 | 1794736800.0 (10:00:00Z) | 1794736860.0 (10:01:00Z) | `[1,2]` |
| A000002 | 1 | 1794736920.1 (10:02:00.1Z) | 1794736920.1 | `[3]` |

Nhóm cũ được ghi một lần khi đóng, giá trị `count`/`last_seen` không đổi sau đó.

**Kết luận: PASS.**
