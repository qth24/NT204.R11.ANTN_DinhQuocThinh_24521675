# TC05 — Filter theo SID

**Mục tiêu:** SID trong `suppress_sids` không được lưu; SID khác vẫn lưu. Khi SID nằm trong cả `suppress_sids` và `include_sids` thì suppress thắng.

**Input:** 3 event SID 1501, 1502, 1503; config `alert.filter.suppress_sids = [1501]`.

**Chạy:**

```bash
python -m alert.cli ingest --input TEST/BT4/tc_05_filter_sid/detections.jsonl \
    --config TEST/BT4/tc_05_filter_sid/config.json \
    --store TEST/BT4/tc_05_filter_sid/alerts.jsonl --no-console
pytest tests/bt4/test_tc05_filter_sid.py
```

**Kết quả mong đợi / thực tế:**

| SID | Kết quả |
|---|---|
| 1501 | filtered `suppressed_sid`, không có trong file |
| 1502 | lưu (`A000001`) |
| 1503 | lưu (`A000002`) |

Unit test bổ sung: SID 1234 trong cả hai list → `suppressed_sid`; SID 9999 khi có `include_sids` → `not_included_sid`.

**Kết luận: PASS.**
