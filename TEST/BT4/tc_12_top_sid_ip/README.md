# TC12 — Top SID / source IP / destination IP

**Mục tiêu:** Top-N xếp theo **tổng `count` (events)**, đồng hạng thì key tăng dần; `top_n` nhỏ hơn số lượng thật vẫn cắt đúng.

**Input:** 4 alert, tổng 10 event:

| SID | src_ip | dst_ip | events |
|---|---|---|---|
| 3101 | 10.0.0.5 | 192.168.1.20 | 4 |
| 3102 | 10.0.0.5 | 192.168.1.21 | 3 |
| 3103 | 10.0.0.6 | 192.168.1.20 | 2 |
| 3104 | 10.0.0.7 | 192.168.1.22 | 1 |

Config `report.top_n = 2`.

**Chạy:**

```bash
bash TEST/run_bt4.sh 12
pytest tests/bt4/test_tc12_top_sid_ip.py
```

**Kết quả mong đợi / thực tế:**

| Top | SID | src_ip | dst_ip |
|---|---|---|---|
| 1 | 3101 (4) | 10.0.0.5 (7) | 192.168.1.20 (6) |
| 2 | 3102 (3) | 10.0.0.6 (2) | 192.168.1.21 (3) |

`by_sid` vẫn giữ đủ 4 dòng. Unit test kiểm tra tie-break: cùng count → SID tăng dần, IP so sánh chuỗi tăng dần.

**Kết luận: PASS.**
