# TC13 — Protocol / time statistics

**Mục tiêu:** thống kê transport/application protocol đúng; bucket theo `first_seen` UTC, kiểm tra biên giờ; cả `hour` và `minute`.

**Input:** 5 event, 4 alert:
- A1 SID 4001 TCP/HTTP lúc 10:59:59 và 10:59:59.5 → count 2
- A2 SID 4002 UDP/DNS lúc 11:00:00
- A3 SID 4003 UDP/none lúc 11:00:00
- A4 SID 4004 TCP/none lúc 10:59:59

**Chạy:**

```bash
bash TEST/run_bt4.sh 13
pytest tests/bt4/test_tc13_protocol_time.py
```

**Kết quả mong đợi / thực tế:**

| Protocol | alerts | events |
|---|---|---|
| TCP | 2 | 3 |
| UDP | 2 | 2 |

| Application | alerts | events |
|---|---|---|
| HTTP | 1 | 2 |
| DNS | 1 | 1 |
| none | 2 | 2 |

Bucket `hour`: `10:00:00Z` → 2 alerts / 3 events; `11:00:00Z` → 2 alerts / 2 events (event 10:59:59 nằm đúng bucket 10h, event 11:00:00 sang bucket 11h).
Bucket `minute`: `10:59:00Z` → 2/3; `11:00:00Z` → 2/2.

**Kết luận: PASS.**
