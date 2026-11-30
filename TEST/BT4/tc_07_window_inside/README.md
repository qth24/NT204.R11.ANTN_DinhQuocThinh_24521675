# TC07 — Event lặp trong cửa sổ

**Mục tiêu:** các event cùng khóa trong window gom thành 1 alert; `first_seen` = ts nhỏ nhất, `last_seen` = ts lớn nhất; biên `ts - first_seen == window` vẫn thuộc nhóm (inclusive).

**Input:** 4 event SID 1701, cùng 5-tuple, timestamp +0, +10, +30, **+60** giây; `window_seconds = 60`.

**Chạy:**

```bash
python -m alert.cli ingest --input TEST/BT4/tc_07_window_inside/detections.jsonl \
    --config TEST/BT4/tc_07_window_inside/config.json \
    --store TEST/BT4/tc_07_window_inside/alerts.jsonl --no-console
pytest tests/bt4/test_tc07_window_inside.py
```

**Kết quả mong đợi / thực tế:**

| Field | Mong đợi | Thực tế |
|---|---|---|
| Số alert | 1 | 1 |
| `count` | 4 | 4 |
| `first_seen` | 1794736800.0 (10:00:00Z) | đúng |
| `last_seen` | 1794736860.0 (10:01:00Z, đúng biên) | đúng |
| `packet_ids` | `[1,2,3,4]` | đúng |

**Kết luận: PASS.**
