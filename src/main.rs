mod codec_bench;
mod compare;
mod crypto;
mod moonlight_client;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "waydeck-bench",
    about = "WAN / low-bitrate / high-latency benchmark & quality evaluation suite for Waydeck"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a headless Moonlight protocol client to benchmark streaming under WAN/netem conditions.
    WanClient {
        /// Server IP or hostname (e.g. 10.200.0.1)
        #[arg(long, default_value = "10.200.0.1")]
        host: String,
        /// Moonlight base HTTP port (HTTPS=port-5, Video=port+9, Ctrl=port+10, Audio=port+11, RTSP=port+21)
        #[arg(long, default_value_t = 51989)]
        http_port: u16,
        /// Auto-pairing 4-digit PIN configured on waydeck-server (--moonlight-auto-pin)
        #[arg(long, default_value = "4242")]
        pin: String,
        /// Profile label stored in the JSON report
        #[arg(long, default_value = "custom")]
        profile: String,
        /// Test duration in seconds after stream start
        #[arg(long, default_value_t = 12)]
        duration_secs: u64,
        /// Requested stream width
        #[arg(long, default_value_t = 1920)]
        width: u32,
        /// Requested stream height
        #[arg(long, default_value_t = 1080)]
        height: u32,
        /// Requested FPS
        #[arg(long, default_value_t = 60)]
        fps: u32,
        /// Requested video bitrate in kbps
        #[arg(long, default_value_t = 8000)]
        bitrate_kbps: u32,
        /// Video codec: h264, hevc, av1
        #[arg(long, default_value = "hevc")]
        codec: String,
        /// Moonlight RTP packetSize negotiated in RTSP ANNOUNCE
        #[arg(long, default_value_t = 1392)]
        packet_size: usize,
        /// Moonlight FEC repair percentage negotiated in RTSP ANNOUNCE
        #[arg(long, default_value_t = 20)]
        fec_percent: u8,
        /// Minimum FEC parity packets per block
        #[arg(long, default_value_t = 2)]
        min_fec_packets: usize,
        /// Optional path to dump reassembled video elementary stream for ffmpeg decode check
        #[arg(long)]
        dump_bitstream: Option<PathBuf>,
        /// Output JSON report path
        #[arg(long)]
        output: Option<PathBuf>,
    },

    /// Benchmark hardware encoders at low bitrates with VMAF / SSIM / PSNR on deterministic test clips.
    CodecBench {
        /// Working directory for temporary clips and encoded outputs
        #[arg(long, default_value = "results/codec-bench")]
        work_dir: PathBuf,
        /// DRM render node for VAAPI encoders
        #[arg(long, default_value = "/dev/dri/renderD128")]
        drm_device: String,
        /// Test clip duration in seconds
        #[arg(long, default_value_t = 6)]
        duration_secs: u32,
        /// Video width
        #[arg(long, default_value_t = 1920)]
        width: u32,
        /// Video height
        #[arg(long, default_value_t = 1080)]
        height: u32,
        /// Video FPS
        #[arg(long, default_value_t = 60)]
        fps: u32,
        /// Bitrates in kbps (comma-separated, e.g. 4000,6000,8000)
        #[arg(long, default_value = "4000,6000,8000")]
        bitrates: String,
        /// Output JSON report path
        #[arg(long)]
        output: PathBuf,
    },

    /// Compare two benchmark JSON reports (baseline vs optimized) and emit a Markdown delta table.
    Compare {
        baseline: PathBuf,
        optimized: PathBuf,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Command::WanClient {
            host,
            http_port,
            pin,
            profile,
            duration_secs,
            width,
            height,
            fps,
            bitrate_kbps,
            codec,
            packet_size,
            fec_percent,
            min_fec_packets,
            dump_bitstream,
            output,
        } => {
            let cfg = moonlight_client::WanClientConfig {
                host,
                http_port,
                pin,
                profile,
                duration_secs,
                width,
                height,
                fps,
                bitrate_kbps,
                codec,
                packet_size,
                fec_percent,
                min_fec_packets,
                dump_bitstream,
            };
            let report = moonlight_client::run_wan_client(cfg)?;
            let json = serde_json::to_string_pretty(&report)?;
            if let Some(out) = output {
                if let Some(p) = out.parent() {
                    std::fs::create_dir_all(p)?;
                }
                std::fs::write(&out, &json)?;
            }
            println!("{json}");
        }
        Command::CodecBench {
            work_dir,
            drm_device,
            duration_secs,
            width,
            height,
            fps,
            bitrates,
            output,
        } => {
            let rates: Vec<u32> = bitrates
                .split(',')
                .filter_map(|s| s.trim().parse::<u32>().ok())
                .collect();
            let cfg = codec_bench::CodecBenchConfig {
                work_dir,
                drm_device,
                duration_secs,
                width,
                height,
                fps,
                bitrates_kbps: rates,
            };
            let report = codec_bench::run_codec_bench(cfg)?;
            let json = serde_json::to_string_pretty(&report)?;
            if let Some(p) = output.parent() {
                std::fs::create_dir_all(p)?;
            }
            std::fs::write(&output, &json)?;
            println!("{json}");
        }
        Command::Compare {
            baseline,
            optimized,
        } => {
            compare::print_comparison(&baseline, &optimized)?;
        }
    }
    Ok(())
}
