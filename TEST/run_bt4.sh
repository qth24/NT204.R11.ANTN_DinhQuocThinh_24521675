#!/usr/bin/env bash
# Build TEST/BT4 inputs (fixed timestamps) and run the real CLIs for each case.
# Usage (from the repository root): bash TEST/run_bt4.sh [01 07 ...]
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON:-python}"

cases=("$@")
[ ${#cases[@]} -eq 0 ] && cases=(01 02 03 04 05 06 07 08 09 10 11 12 13 14)
"$PY" tests/gen_detections_bt4.py "${cases[@]}" >/dev/null

for id in "${cases[@]}"; do
    dir="$(ls -d TEST/BT4/tc_"${id}"_*)"
    cfg="$dir/config.json"
    store="$dir/alerts.jsonl"
    input="$dir/detections.jsonl"
    rm -f "$store" "$dir"/ingest.log "$dir"/query*.txt "$dir"/query.log \
        "$dir"/show_*.json "$dir"/report*.txt "$dir"/report*.json

    echo "== $dir"
    "$PY" -m alert.cli ingest --input "$input" --config "$cfg" \
        --store "$store" --no-console 2> "$dir/ingest.log"

    case "$id" in
        09)
            # Second run must continue the alert_id sequence (append mode).
            "$PY" -m alert.cli ingest --input "$input" --config "$cfg" \
                --store "$store" --no-console 2>> "$dir/ingest.log"
            printf 'this is not json\n' >> "$store"
            "$PY" -m alert.cli query --store "$store" --config "$cfg" \
                > "$dir/query_all.txt" 2>> "$dir/query.log"
            "$PY" -m alert.cli query --store "$store" --config "$cfg" \
                --severity CRITICAL > "$dir/query_critical.txt" \
                2>> "$dir/query.log"
            "$PY" -m alert.cli show --store "$store" --config "$cfg" \
                --alert-id A000003 > "$dir/show_A000003.json" \
                2>> "$dir/query.log"
            ;;
        10)
            "$PY" -m alert.cli query --store "$store" --config "$cfg" \
                --from 2026-11-15T10:00:00 --to 2026-11-15T10:01:40 \
                > "$dir/query_time.txt" 2>> "$dir/query.log"
            "$PY" -m alert.cli query --store "$store" --config "$cfg" \
                --severity CRITICAL > "$dir/query_critical.txt" \
                2>> "$dir/query.log"
            "$PY" -m alert.cli query --store "$store" --config "$cfg" \
                --sid 2002 --from 2026-11-15T10:00:00 \
                --to 2026-11-15T10:01:40 > "$dir/query_sid.txt" \
                2>> "$dir/query.log"
            "$PY" -m alert.cli query --store "$store" --config "$cfg" \
                --src-ip 10.0.0.99 > "$dir/query_none.txt" \
                2>> "$dir/query.log"
            ;;
        11|12)
            "$PY" -m report.cli --store "$store" --config "$cfg" \
                --report-output "$dir/report.txt" \
                --report-json "$dir/report.json"
            ;;
        13)
            "$PY" -m report.cli --store "$store" --config "$cfg" \
                --report-output "$dir/report.txt" \
                --report-json "$dir/report.json"
            "$PY" -m report.cli --store "$store" --config "$cfg" \
                --time-bucket minute --report-output "$dir/report_minute.txt" \
                --report-json "$dir/report_minute.json"
            ;;
        14)
            "$PY" -m report.cli --store "$store" --config "$cfg" \
                --report-output "$dir/report.txt" \
                --report-json "$dir/report.json"
            "$PY" -m report.cli --store "$store" --config "$cfg" \
                --from 2030-01-01T00:00:00 --to 2030-01-02T00:00:00 \
                --report-output "$dir/report_empty.txt" \
                --report-json "$dir/report_empty.json"
            ;;
    esac
done
