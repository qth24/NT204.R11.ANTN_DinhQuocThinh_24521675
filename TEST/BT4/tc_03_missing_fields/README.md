# TC03 — Event thiếu trường

**Mục tiêu:** thiếu field core → `rejected` + reason; thiếu field optional → `partial` + reason; event `None`/không phải dict không crash và các event sau vẫn được xử lý.

**Input:** 6 dòng — event hợp lệ, event thiếu `classtype`, event thiếu `sid`, event sai `src_ip`, `null`, một mảng JSON.

**Chạy:**

```bash
python -m alert.cli ingest --input TEST/BT4/tc_03_missing_fields/detections.jsonl \
    --config TEST/BT4/tc_03_missing_fields/config.json \
    --store TEST/BT4/tc_03_missing_fields/alerts.jsonl --no-console
pytest tests/bt4/test_tc03_missing_fields.py
```

**Kết quả mong đợi / thực tế (`ingest.log`):**

| Chỉ số | Giá trị |
|---|---|
| received | 6 |
| accepted / partial | 1 / 1 |
| rejected | 4 (`invalid_event_type=2`, `invalid_ip:src_ip=1`, `missing_field:sid=1`) |
| alerts written | 2 (SID 1301 `ok`, 1302 `partial`) |

Alert 1302 có reason `missing_field:classtype`. Event `None`, mảng và số đều bị `rejected` với `invalid_event_type`, không exception.

**Kết luận: PASS.**
