# TC01 — Detection Event hợp lệ

**Mục tiêu:** một Detection Event hợp lệ tạo Alert có đủ mọi field bắt buộc, `alert_id` đúng định dạng, hai alert có id khác nhau.

**Input:** `detections.jsonl` — 2 event hợp lệ (SID 10001 TCP/HTTP, SID 10002 UDP/DNS), timestamp cố định 2026-11-15T10:00:00Z và +5s.

**Chạy:**

```bash
python -m alert.cli ingest --input TEST/BT4/tc_01_valid_event/detections.jsonl \
    --config TEST/BT4/tc_01_valid_event/config.json \
    --store TEST/BT4/tc_01_valid_event/alerts.jsonl --no-console
pytest tests/bt4/test_tc01_valid_event.py
```

**Kết quả mong đợi / thực tế:**

| Kiểm tra | Mong đợi | Thực tế |
|---|---|---|
| Số alert | 2 | 2 |
| `alert_id` | `A000001`, `A000002` | đúng, khác nhau |
| SID / severity | 10001/CRITICAL, 10002/HIGH | đúng |
| `status`, `count` | `ok`, 1 | đúng |
| Field bắt buộc | đủ 24 field trong contract | đủ |
| `first_seen_iso` | UTC ISO-8601 | `2026-11-15T10:00:00+00:00` |

**Kết luận: PASS.**
