# waydeck-bench

Local WAN / low-bitrate / high-latency network emulation, objective video quality (`VMAF` / `SSIM` / `PSNR`), and end-to-end Moonlight streaming benchmark suite for [Waydeck](https://github.com/waydeck-dev/waydeck).

## Architecture

1. **Zero-root Dual-NetNS WAN Emulation (`scripts/run-wan-suite.sh`)**
   - Uses `unshare -Urn` + `nsenter` to create two isolated Linux network namespaces connected via a `veth` pair (`10.200.0.1` ↔ `10.200.0.2`), requiring **no `sudo`** and leaving the host network completely untouched.
   - Applies realistic VPN/Tailscale/WireGuard **MTU 1280**, `tc tbf` uplink bottleneck shaping & queue limits, and bidirectional `tc netem` latency, jitter, correlated burst loss, and packet reordering.
   - Runs a real `waydeck-server --mode test-pattern` with hardware GPU encoding on the server side and the headless `waydeck-bench wan-client` on the client side.

2. **Headless Moonlight Benchmark Client (`waydeck-bench wan-client`)**
   - Performs full 5-phase Moonlight pairing, `/launch`, RTSP handshake, encrypted ENet control channel (`PTYPE_ENCRYPTED_V2`), and UDP RTP + Multi-block Reed-Solomon FEC reassembly.
   - Reports packet loss, FEC recovery rate, unrecoverable frame drops, freeze count/ratio/max duration, IDR requests/frames, inter-frame arrival jitter (`P50`/`P95`/`P99`/`Max`), per-second wire bitrate trajectory, and optional `ffmpeg` bitstream decode error count.

3. **Objective Low-Bitrate Codec Quality Benchmark (`waydeck-bench codec-bench`)**
   - Evaluates hardware encoders (`hevc_vaapi`, `av1_vaapi`, 8-bit `nv12` vs 10-bit `p010`, `CBR` vs `VBR`, VBV buffer sizes) on deterministic 1080p60 stress clips using `libvmaf` (mean & 1% low), `ssim`, and `psnr`.

4. **Delta Comparator (`waydeck-bench compare`)**
   - Compares baseline vs optimized `summary.json` reports into a Markdown table.

## Standard WAN Profiles

| Profile | MTU | Uplink Cap | One-way Delay (each) | Loss / Reorder | Requested Bitrate | Purpose |
| --- | ---: | ---: | --- | --- | ---: | --- |
| `lan-ref` | 1500 | 100 Mbps | 1 ms | 0% | 12 Mbps | Clean LAN baseline |
| `wan-good` | 1280 | 15 Mbps | 18ms ± 3ms | 0.2% | 10 Mbps | Good cross-city VPN/Tailscale |
| `wan-typical` | 1280 | 8 Mbps | 30ms ± 6ms | 1.5% (25% corr) | 6 Mbps | Typical home uplink + WireGuard |
| `wan-lossy` | 1280 | 6 Mbps | 40ms ± 10ms | 3.0% (25% corr) + 1% reorder | 4.5 Mbps | Mobile / congested WAN |
| `wan-congested` | 1280 | 6 Mbps | 30ms ± 6ms | 0.5% | 10 Mbps (over-subscribed) | ABR backoff, bufferbloat & IDR storm test |

## Quick Start

```bash
# 1. Build waydeck-bench
cargo build --release

# 2. Run full WAN benchmark suite against waydeck-server
./scripts/run-wan-suite.sh baseline

# 3. Run objective low-bitrate codec quality benchmark (VMAF/SSIM/PSNR)
./target/release/waydeck-bench codec-bench --output results/codec-baseline.json

# 4. Compare baseline vs optimized
./target/release/waydeck-bench compare results/baseline/summary.json results/optimized/summary.json
```
