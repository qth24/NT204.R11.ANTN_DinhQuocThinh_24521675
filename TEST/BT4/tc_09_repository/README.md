# TC09 — Repository

**Mục tiêu:** ghi rồi đọc lại không mất field (JSONL và SQLite); chạy ingest lần hai trên repository cũ tiếp nối `alert_id` (không trùng); dòng hỏng bị bỏ qua + warning.

**Input:** 2 event (SID 1901, 1902). Case chạy **hai lần** ingest vào cùng `alerts.jsonl`, sau đó thêm một dòng hỏng `this is not json`.

**Chạy:**

```bash
bash TEST/run_bt4.sh 09
pytest tests/bt4/test_tc09_repository.py
```

**Kết quả mong đợi / thực tế:**

| Kiểm tra | Mong đợi | Thực tế |
|---|---|---|
| Sau 2 lần ingest | 4 alert, id `A000001`..`A000004` | đúng, không trùng |
| Đọc lại JSONL | giữ nguyên int/float/None/list | unit test so khớp toàn bộ `to_dict()` |
| SQLite | round-trip giống JSONL | unit test PASS |
| Dòng hỏng | bị bỏ qua, `warnings = 1` | đúng, không crash |
| `query_all.txt` | thứ tự `first_seen`, rồi `alert_id`: A1, A3, A2, A4 | đúng |

`ingest.log` ghi cả hai lần chạy (2 + 2 alert). `show_A000003.json` là Alert JSON đầy đủ.

**Kết luận: PASS.**
