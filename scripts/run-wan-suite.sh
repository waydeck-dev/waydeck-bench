#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TAG="${1:-baseline}"
OUT_DIR="${ROOT_DIR}/results/${TAG}"
mkdir -p "${OUT_DIR}"

WAYDECK_SERVER_BIN="${WAYDECK_SERVER_BIN:-/home/hao/projects/waydeck-dev/waydeck/target/release/waydeck-server}"
BENCH_BIN="${BENCH_BIN:-${ROOT_DIR}/target/release/waydeck-bench}"
DURATION_SECS="${DURATION_SECS:-12}"
ENCODER="${ENCODER:-vulkan}"
CODEC="${CODEC:-hevc}"
WIDTH="${WIDTH:-1920}"
HEIGHT="${HEIGHT:-1080}"
FPS="${FPS:-60}"
PACKET_SIZE="${PACKET_SIZE:-1392}"
FEC_PERCENT="${FEC_PERCENT:-20}"
EXTRA_SERVER_ARGS="${EXTRA_SERVER_ARGS:-}"
PROFILES="${PROFILES:-lan-ref wan-good wan-typical wan-lossy wan-congested}"

if [[ ! -x "${WAYDECK_SERVER_BIN}" ]]; then
    echo "ERROR: waydeck-server not found at ${WAYDECK_SERVER_BIN}" >&2
    exit 1
fi
if [[ ! -x "${BENCH_BIN}" ]]; then
    echo "ERROR: waydeck-bench not found at ${BENCH_BIN}; run cargo build --release first" >&2
    exit 1
fi

run_profile() {
    local profile="$1"
    local mtu="$2"
    local rate="$3"
    local burst="$4"
    local latency="$5"
    local srv_netem="$6"
    local cli_netem="$7"
    local req_bitrate_kbps="$8"
    local port="$9"

    local out_json="${OUT_DIR}/${profile}.json"
    local srv_log="${OUT_DIR}/${profile}.server.log"
    local state_dir
    state_dir="$(mktemp -d /tmp/waydeck-bench-state.XXXXXX)"

    echo ">>> Running profile [${profile}]: mtu=${mtu} rate=${rate} req=${req_bitrate_kbps}kbps pkt=${PACKET_SIZE} fec=${FEC_PERCENT}%"

    unshare -Urn bash -c '
        set -euo pipefail
        profile="$1"
        mtu="$2"
        rate="$3"
        burst="$4"
        latency="$5"
        srv_netem="$6"
        cli_netem="$7"
        req_bitrate_kbps="$8"
        port="$9"
        out_json="${10}"
        srv_log="${11}"
        state_dir="${12}"

        ip link set lo up

        # Spawn isolated client network namespace holder
        unshare -n sleep 600 &
        CLI_NS_PID=$!
        SRV_PID=""
        cleanup() {
            [[ -n "${SRV_PID}" ]] && kill "${SRV_PID}" 2>/dev/null || true
            kill "${CLI_NS_PID}" 2>/dev/null || true
            wait 2>/dev/null || true
            rm -rf "${state_dir}"
        }
        trap cleanup EXIT

        sleep 0.15
        ip link add veth-srv type veth peer name veth-cli
        ip link set veth-srv mtu "${mtu}" up
        ip addr add 10.200.0.1/24 dev veth-srv
        ip link set veth-cli netns "${CLI_NS_PID}"

        nsenter -t "${CLI_NS_PID}" -n bash -c "
            set -euo pipefail
            ip link set lo up
            ip link set veth-cli mtu ${mtu} up
            ip addr add 10.200.0.2/24 dev veth-cli
            if [[ -n \"${cli_netem}\" ]]; then
                tc qdisc add dev veth-cli root netem ${cli_netem}
            fi
        "

        if [[ -n "${rate}" ]]; then
            tc qdisc add dev veth-srv root handle 1: tbf rate "${rate}" burst "${burst}" latency "${latency}"
            if [[ -n "${srv_netem}" ]]; then
                tc qdisc add dev veth-srv parent 1:1 handle 10: netem ${srv_netem}
            fi
        elif [[ -n "${srv_netem}" ]]; then
            tc qdisc add dev veth-srv root netem ${srv_netem}
        fi

        # Start waydeck-server inside server netns
        RUST_LOG=info "${WAYDECK_SERVER_BIN}" run \
            --mode test-pattern \
            --transport moonlight \
            --moonlight-port "${port}" \
            --moonlight-state-dir "${state_dir}" \
            --moonlight-auto-pin 4242 \
            --no-mdns --no-web-ui --no-discovery --no-uinput-gamepad \
            --audio disabled \
            --encoder "${ENCODER}" \
            --codec "${CODEC}" \
            --width "${WIDTH}" --height "${HEIGHT}" --fps "${FPS}" \
            --bitrate-kbps "${req_bitrate_kbps}" \
            --max-bitrate-kbps 50000 \
            ${EXTRA_SERVER_ARGS} \
            >"${srv_log}" 2>&1 &
        SRV_PID=$!

        # Wait until Moonlight HTTP port is listening
        for _ in $(seq 1 50); do
            if nsenter -t "${CLI_NS_PID}" -n bash -c "echo >/dev/tcp/10.200.0.1/${port}" 2>/dev/null; then
                break
            fi
            sleep 0.1
        done

        # Run headless benchmark client inside client netns
        nsenter -t "${CLI_NS_PID}" -n "${BENCH_BIN}" wan-client \
            --host 10.200.0.1 \
            --http-port "${port}" \
            --pin 4242 \
            --profile "${profile}" \
            --duration-secs "${DURATION_SECS}" \
            --width "${WIDTH}" --height "${HEIGHT}" --fps "${FPS}" \
            --bitrate-kbps "${req_bitrate_kbps}" \
            --codec "${CODEC}" \
            --packet-size "${PACKET_SIZE}" \
            --fec-percent "${FEC_PERCENT}" \
            --output "${out_json}" >/dev/null
    ' _ \
        "${profile}" "${mtu}" "${rate}" "${burst}" "${latency}" \
        "${srv_netem}" "${cli_netem}" "${req_bitrate_kbps}" "${port}" \
        "${out_json}" "${srv_log}" "${state_dir}"
}

export WAYDECK_SERVER_BIN BENCH_BIN DURATION_SECS ENCODER CODEC WIDTH HEIGHT FPS PACKET_SIZE FEC_PERCENT EXTRA_SERVER_ARGS

PORT_BASE=52989
IDX=0
for p in ${PROFILES}; do
    PORT=$((PORT_BASE + IDX * 100))
    IDX=$((IDX + 1))
    case "${p}" in
        lan-ref)
            run_profile "lan-ref" 1500 "100mbit" "128kbit" "40ms" \
                "delay 1ms" "delay 1ms" 12000 "${PORT}"
            ;;
        wan-good)
            run_profile "wan-good" 1280 "15mbit" "48kbit" "40ms" \
                "delay 18ms 3ms distribution normal loss 0.2%" \
                "delay 18ms 3ms distribution normal" 10000 "${PORT}"
            ;;
        wan-typical)
            run_profile "wan-typical" 1280 "8mbit" "32kbit" "40ms" \
                "delay 30ms 6ms distribution normal loss 1.5% 25%" \
                "delay 30ms 6ms distribution normal loss 0.5%" 6000 "${PORT}"
            ;;
        wan-lossy)
            run_profile "wan-lossy" 1280 "6mbit" "24kbit" "45ms" \
                "delay 40ms 10ms distribution normal loss 3.0% 25% reorder 1% 50%" \
                "delay 40ms 10ms distribution normal loss 1.0%" 4500 "${PORT}"
            ;;
        wan-congested)
            # Client requests 10 Mbps over a 6 Mbps uplink bottle-neck (tests ABR / bufferbloat / IDR storm)
            run_profile "wan-congested" 1280 "6mbit" "24kbit" "40ms" \
                "delay 30ms 6ms distribution normal loss 0.5%" \
                "delay 30ms 6ms distribution normal" 10000 "${PORT}"
            ;;
        *)
            echo "Unknown profile: ${p}" >&2
            exit 1
            ;;
    esac
done

python3 - "${TAG}" "${OUT_DIR}" ${PROFILES} <<'PY'
import json, pathlib, sys
tag = sys.argv[1]
out_dir = pathlib.Path(sys.argv[2])
profiles = sys.argv[3:]
rows = []
for p in profiles:
    f = out_dir / f"{p}.json"
    if f.exists():
        rows.append(json.loads(f.read_text()))

summary = {"tag": tag, "profiles": rows}
(out_dir / "summary.json").write_text(json.dumps(summary, indent=2))

print(f"\n=== Waydeck WAN Suite Summary [{tag}] ===")
print(f"| Profile | FPS | Lost | FEC Rec% | Freeze% | MaxFrz(ms) | IDR(rx/req) | P99(ms) | Wire Mbps | Per-sec Mbps |")
print(f"| --- | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | --- |")
for r in rows:
    traj = ",".join(f"{x:.1f}" for x in r["per_sec_wire_mbps"][:8])
    print(
        f"| {r['profile']} | {r['effective_fps']:.1f} | {r['frames_lost_unrecoverable']} | "
        f"{r['fec_recovery_rate_pct']:.1f}% | {r['freeze_ratio_pct']:.2f}% | {r['max_freeze_ms']:.0f} | "
        f"{r['idr_frames_received']}/{r['idr_requests_sent']} | {r['inter_frame_p99_ms']:.1f} | "
        f"{r['total_wire_mbps']:.2f} | [{traj}] |"
    )
PY
