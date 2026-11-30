# TC02 — Priority → Severity

**Mục tiêu:** mapping priority của Snort (số nhỏ = nghiêm trọng hơn) ra severity; priority thiếu/ngoài map dùng `default_severity` kèm reason `severity_defaulted`; đổi config thì đổi kết quả.

**Input:** 6 event, priority lần lượt 1, 2, 3, 4, null, 9 (mỗi event một SID riêng nên không gom nhóm).

**Chạy:**

```bash
python -m alert.cli ingest --input TEST/BT4/tc_02_severity_mapping/detections.jsonl \
    --config TEST/BT4/tc_02_severity_mapping/config.json \
    --store TEST/BT4/tc_02_severity_mapping/alerts.jsonl --no-console
pytest tests/bt4/test_tc02_severity_mapping.py
```

**Kết quả mong đợi / thực tế:**

| priority | severity mong đợi | thực tế | reasons |
|---|---|---|---|
| 1 | CRITICAL | CRITICAL | `[]` |
| 2 | HIGH | HIGH | `[]` |
| 3 | MEDIUM | MEDIUM | `[]` |
| 4 | LOW | LOW | `[]` |
| null | MEDIUM (default) | MEDIUM | `severity_defaulted` |
| 9 (ngoài map) | MEDIUM (default) | MEDIUM | `severity_defaulted` |

Đổi `alert.severity_map=1=HIGH,2=CRITICAL,...` → priority 1 ra HIGH (unit test). Priority mặc định không làm alert thành `partial` (vẫn `status = ok`).

**Kết luận: PASS.**
