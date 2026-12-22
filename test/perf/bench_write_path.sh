#!/usr/bin/env bash
# Benchmark the audit write path with valkey-benchmark.
#
# Usage:
#   test/perf/bench_write_path.sh [-r rounds] [-n requests] [-P pipeline] label=module.so ...
#
# A module path of "none" runs the server without the module ("audit off").
# With the module, every command is audited to a file: audit.events all,
# audit.command_result_mode all, text format. Builds are run round-robin
# for each round, to spread machine noise evenly. Prints the median ops/sec
# and p99 latency for SET and GET per build, and how many audit lines were
# written per run (2 x requests when nothing was dropped). Raw results go
# to $OUT (default ./bench_write_path.csv).
#
# Environment: VALKEY_SERVER, VALKEY_BENCHMARK, VALKEY_CLI (default: from PATH).
set -euo pipefail

ROUNDS=5
REQUESTS=1000000
PIPELINE=16
CLIENTS=50
while getopts "r:n:P:c:" opt; do
    case $opt in
        r) ROUNDS=$OPTARG ;;
        n) REQUESTS=$OPTARG ;;
        P) PIPELINE=$OPTARG ;;
        c) CLIENTS=$OPTARG ;;
        *) exit 2 ;;
    esac
done
shift $((OPTIND - 1))
[ $# -gt 0 ] || { echo "usage: $0 [-r rounds] [-n requests] [-P pipeline] label=module.so ..." >&2; exit 2; }

SERVER=${VALKEY_SERVER:-valkey-server}
BENCH=${VALKEY_BENCHMARK:-valkey-benchmark}
CLI=${VALKEY_CLI:-valkey-cli}
OUT=${OUT:-bench_write_path.csv}
PORT=${PORT:-6499}

echo "label,round,test,rps,p99_ms,audit_lines" > "$OUT"

run_one() {  # label module round
    local label=$1 module=$2 round=$3 dir
    dir=$(mktemp -d)
    local args=(--port "$PORT" --save "" --appendonly no --logfile "$dir/server.log" --daemonize yes --pidfile "$dir/server.pid")
    if [ "$module" != "none" ]; then
        args+=(--loadmodule "$module"
               --audit.protocol "file $dir/audit.log"
               --audit.events all --audit.command_result_mode all --audit.format text)
    fi
    "$SERVER" "${args[@]}" >/dev/null
    for _ in $(seq 50); do "$CLI" -p "$PORT" ping >/dev/null 2>&1 && break; sleep 0.1; done

    local results
    results=$("$BENCH" -p "$PORT" -t set,get -n "$REQUESTS" -c "$CLIENTS" -P "$PIPELINE" -r 100000 --csv 2>/dev/null)

    # Shut down first so the writer thread has flushed the audit log
    "$CLI" -p "$PORT" shutdown nosave >/dev/null 2>&1 || kill "$(cat "$dir/server.pid")" 2>/dev/null || true
    for _ in $(seq 50); do "$CLI" -p "$PORT" ping >/dev/null 2>&1 || break; sleep 0.1; done
    local lines=0
    [ -f "$dir/audit.log" ] && lines=$(grep -c " result=" "$dir/audit.log" || true)

    printf "%s\n" "$results" | python3 -c '
import csv, sys
label, rnd, lines = sys.argv[1], sys.argv[2], sys.argv[3]
for row in csv.DictReader(sys.stdin):
    print(",".join([label, rnd, row["test"], row["rps"], row["p99_latency_ms"], lines]))
' "$label" "$round" "$lines" >> "$OUT"
    rm -rf "$dir"
}

for round in $(seq "$ROUNDS"); do
    for spec in "$@"; do
        label=${spec%%=*}
        module=${spec#*=}
        echo "round $round/$ROUNDS: $label" >&2
        run_one "$label" "$module" "$round"
    done
done

python3 - "$OUT" "$@" <<'EOF'
import csv, statistics, sys
path, specs = sys.argv[1], sys.argv[2:]
rows = list(csv.DictReader(open(path)))
labels = [s.split("=", 1)[0] for s in specs]
print(f"{'build':<24} {'SET ops/s':>11} {'SET p99 ms':>11} {'GET ops/s':>11} {'GET p99 ms':>11} {'audit lines':>12}")
for label in labels:
    cells = []
    for test in ("SET", "GET"):
        sel = [r for r in rows if r["label"] == label and r["test"] == test]
        cells.append(statistics.median(float(r["rps"]) for r in sel))
        cells.append(statistics.median(float(r["p99_ms"]) for r in sel))
    lines = statistics.median(int(r["audit_lines"]) for r in rows if r["label"] == label)
    print(f"{label:<24} {cells[0]:>11,.0f} {cells[1]:>11.3f} {cells[2]:>11,.0f} {cells[3]:>11.3f} {lines:>12,.0f}")
EOF
