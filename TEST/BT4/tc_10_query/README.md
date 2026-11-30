# TC10 — Query

**Mục tiêu:** query đúng khoảng thời gian (biên inclusive) kết hợp tiêu chí khác (severity/SID/IP) bằng AND; không khớp trả list rỗng.

**Input:** 4 event tạo 4 alert:

| Alert | SID | severity | src_ip | first_seen |
|---|---|---|---|---|
| A000001 | 2001 | CRITICAL | 10.0.0.5 | 10:00:00 |
| A000002 | 2002 | LOW | 10.0.0.6 | 10:01:40 |
| A000003 | 2001 | CRITICAL | 10.0.0.5 | 10:03:20 |
| A000004 | 2003 | MEDIUM | 10.0.0.7 | 10:05:00 |

**Chạy:**

```bash
bash TEST/run_bt4.sh 10
pytest tests/bt4/test_tc10_query.py
```

**Kết quả mong đợi / thực tế:**

| Query | Kết quả |
|---|---|
| `--from 10:00:00 --to 10:01:40` | A000001, A000002 |
| `--from 10:01:40 --to 10:01:40` | A000002 (biên inclusive) |
| `--severity CRITICAL` | A000001, A000003 |
| `--sid 2002 --from 10:00:00 --to 10:01:40` | A000002 |
| `--src-ip 10.0.0.99` | rỗng |

**Kết luận: PASS.**
