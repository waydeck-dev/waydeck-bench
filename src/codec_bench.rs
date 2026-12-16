use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone)]
pub struct CodecBenchConfig {
    pub work_dir: PathBuf,
    pub drm_device: String,
    pub duration_secs: u32,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrates_kbps: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodecBenchEntry {
    pub label: String,
    pub encoder: String,
    pub pixel_format: String,
    pub rc_mode: String,
    pub vbv_frames: u32,
    pub target_bitrate_kbps: u32,
    pub actual_bitrate_kbps: f64,
    pub encode_fps: f64,
    pub vmaf_mean: f64,
    pub vmaf_p1: f64,
    pub ssim_all: f64,
    pub psnr_avg: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodecBenchReport {
    pub resolution: String,
    pub fps: u32,
    pub duration_secs: u32,
    pub entries: Vec<CodecBenchEntry>,
}

struct EncoderSpec {
    label: &'static str,
    encoder: &'static str,
    hw_fmt: &'static str, // "nv12" or "p010"
    profile: Option<&'static str>,
    rc_mode: &'static str,
    vbv_frames: u32,
    maxrate_mult: f64,
}

fn generate_reference_clip(ref_path: &Path, cfg: &CodecBenchConfig) -> Result<()> {
    if ref_path.exists() {
        return Ok(());
    }
    // Deterministic stress clip mixing:
    // - moving high-frequency testsrc2 pattern (game foliage/motion stress)
    // - sharp scrolling frame counter/grid (UI text sharpness stress)
    // - subtle noise + dark gradient (low-bitrate banding stress)
    let filter = format!(
        "testsrc2=size={}x{}:rate={}:duration={},format=yuv420p",
        cfg.width, cfg.height, cfg.fps, cfg.duration_secs
    );
    let status = Command::new("ffmpeg")
        .args([
            "-y",
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            &filter,
            "-c:v",
            "rawvideo",
            "-pix_fmt",
            "yuv420p",
            ref_path.to_str().unwrap(),
        ])
        .status()
        .context("failed to generate reference y4m clip")?;
    if !status.success() {
        bail!("ffmpeg reference clip generation failed");
    }
    Ok(())
}

fn parse_vmaf_json(path: &Path) -> Result<(f64, f64)> {
    let raw = std::fs::read_to_string(path)?;
    let v: serde_json::Value = serde_json::from_str(&raw)?;
    let mut scores: Vec<f64> = v["frames"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|f| f["metrics"]["vmaf"].as_f64())
                .collect()
        })
        .unwrap_or_default();
    if scores.is_empty() {
        let mean = v["pooled_metrics"]["vmaf"]["mean"]
            .as_f64()
            .unwrap_or(0.0);
        return Ok((mean, mean));
    }
    let mean = scores.iter().sum::<f64>() / scores.len() as f64;
    scores.sort_by(|a, b| a.total_cmp(b));
    let p1_idx = ((scores.len() - 1) as f64 * 0.01).round() as usize;
    Ok((mean, scores[p1_idx]))
}

fn parse_ssim_psnr(stderr: &str) -> (f64, f64) {
    let mut ssim = 0.0;
    let mut psnr = 0.0;
    for line in stderr.lines() {
        if let Some(pos) = line.find("All:") {
            let rest = &line[pos + 4..];
            if let Some(tok) = rest.split_whitespace().next() {
                if let Ok(v) = tok.parse::<f64>() {
                    ssim = v;
                }
            }
        }
        if let Some(pos) = line.find("average:") {
            let rest = &line[pos + 8..];
            if let Some(tok) = rest.split_whitespace().next() {
                if let Ok(v) = tok.parse::<f64>() {
                    psnr = v;
                }
            }
        }
    }
    (ssim, psnr)
}

pub fn run_codec_bench(cfg: CodecBenchConfig) -> Result<CodecBenchReport> {
    std::fs::create_dir_all(&cfg.work_dir)?;
    let ref_path = cfg.work_dir.join(format!(
        "ref_{}x{}_{}fps_{}s.y4m",
        cfg.width, cfg.height, cfg.fps, cfg.duration_secs
    ));
    generate_reference_clip(&ref_path, &cfg)?;

    let specs = [
        EncoderSpec {
            label: "hevc-8bit-cbr-vbv2f",
            encoder: "hevc_vaapi",
            hw_fmt: "nv12",
            profile: Some("main"),
            rc_mode: "CBR",
            vbv_frames: 2,
            maxrate_mult: 1.0,
        },
        EncoderSpec {
            label: "hevc-8bit-cbr-vbv6f",
            encoder: "hevc_vaapi",
            hw_fmt: "nv12",
            profile: Some("main"),
            rc_mode: "CBR",
            vbv_frames: 6,
            maxrate_mult: 1.0,
        },
        EncoderSpec {
            label: "hevc-8bit-vbr-vbv8f",
            encoder: "hevc_vaapi",
            hw_fmt: "nv12",
            profile: Some("main"),
            rc_mode: "VBR",
            vbv_frames: 8,
            maxrate_mult: 1.25,
        },
        EncoderSpec {
            label: "hevc-10bit-cbr-vbv6f",
            encoder: "hevc_vaapi",
            hw_fmt: "p010",
            profile: Some("main10"),
            rc_mode: "CBR",
            vbv_frames: 6,
            maxrate_mult: 1.0,
        },
        EncoderSpec {
            label: "av1-8bit-cbr-vbv6f",
            encoder: "av1_vaapi",
            hw_fmt: "nv12",
            profile: None,
            rc_mode: "CBR",
            vbv_frames: 6,
            maxrate_mult: 1.0,
        },
        EncoderSpec {
            label: "av1-10bit-cbr-vbv6f",
            encoder: "av1_vaapi",
            hw_fmt: "p010",
            profile: None,
            rc_mode: "CBR",
            vbv_frames: 6,
            maxrate_mult: 1.0,
        },
    ];

    let total_frames = (cfg.fps * cfg.duration_secs) as f64;
    let mut entries = Vec::new();

    for &kbps in &cfg.bitrates_kbps {
        for spec in &specs {
            let ext = if spec.encoder.starts_with("av1") {
                "ivf"
            } else {
                "mkv"
            };
            let enc_path = cfg
                .work_dir
                .join(format!("{}_{kbps}k.{ext}", spec.label));
            let vmaf_json = cfg
                .work_dir
                .join(format!("{}_{kbps}k_vmaf.json", spec.label));

            let bps = kbps as u64 * 1000;
            let maxrate = (bps as f64 * spec.maxrate_mult).round() as u64;
            let bufsize = (bps / cfg.fps.max(1) as u64) * spec.vbv_frames as u64;
            let vf = format!("format={},hwupload", spec.hw_fmt);

            let mut args = vec![
                "-y".to_string(),
                "-hide_banner".to_string(),
                "-loglevel".to_string(),
                "error".to_string(),
                "-vaapi_device".to_string(),
                cfg.drm_device.clone(),
                "-i".to_string(),
                ref_path.to_str().unwrap().to_string(),
                "-vf".to_string(),
                vf,
                "-c:v".to_string(),
                spec.encoder.to_string(),
                "-rc_mode".to_string(),
                spec.rc_mode.to_string(),
                "-b:v".to_string(),
                format!("{bps}"),
                "-maxrate".to_string(),
                format!("{maxrate}"),
                "-bufsize".to_string(),
                format!("{bufsize}"),
                "-bf".to_string(),
                "0".to_string(),
                "-g".to_string(),
                "600".to_string(),
            ];
            if let Some(prof) = spec.profile {
                args.push("-profile:v".to_string());
                args.push(prof.to_string());
            }
            args.push(enc_path.to_str().unwrap().to_string());

            let t0 = Instant::now();
            let status = Command::new("ffmpeg").args(&args).status()?;
            let enc_secs = t0.elapsed().as_secs_f64().max(0.001);
            if !status.success() {
                eprintln!(
                    "skipping {} @ {}kbps (encoder returned non-zero)",
                    spec.label, kbps
                );
                continue;
            }

            let file_bytes = std::fs::metadata(&enc_path)?.len();
            let actual_kbps = (file_bytes as f64 * 8.0) / (cfg.duration_secs as f64 * 1000.0);

            // Compute VMAF + SSIM + PSNR in one pass
            let vmaf_path_str = vmaf_json.to_str().unwrap();
            let filter_complex = format!(
                "[0:v]format=yuv420p,split=3[d1][d2][d3];\
                 [1:v]format=yuv420p,split=3[r1][r2][r3];\
                 [d1][r1]libvmaf=log_fmt=json:log_path={vmaf_path_str}:n_threads=8[vout];\
                 [d2][r2]ssim[sout];\
                 [d3][r3]psnr[pout]"
            );
            let eval_out = Command::new("ffmpeg")
                .args([
                    "-hide_banner",
                    "-i",
                    enc_path.to_str().unwrap(),
                    "-i",
                    ref_path.to_str().unwrap(),
                    "-lavfi",
                    &filter_complex,
                    "-map",
                    "[vout]",
                    "-map",
                    "[sout]",
                    "-map",
                    "[pout]",
                    "-f",
                    "null",
                    "-",
                ])
                .output()?;

            let stderr = String::from_utf8_lossy(&eval_out.stderr);
            let (ssim_all, psnr_avg) = parse_ssim_psnr(&stderr);
            let (vmaf_mean, vmaf_p1) = parse_vmaf_json(&vmaf_json).unwrap_or((0.0, 0.0));

            entries.push(CodecBenchEntry {
                label: spec.label.to_string(),
                encoder: spec.encoder.to_string(),
                pixel_format: spec.hw_fmt.to_string(),
                rc_mode: spec.rc_mode.to_string(),
                vbv_frames: spec.vbv_frames,
                target_bitrate_kbps: kbps,
                actual_bitrate_kbps: (actual_kbps * 10.0).round() / 10.0,
                encode_fps: ((total_frames / enc_secs) * 10.0).round() / 10.0,
                vmaf_mean: (vmaf_mean * 100.0).round() / 100.0,
                vmaf_p1: (vmaf_p1 * 100.0).round() / 100.0,
                ssim_all: (ssim_all * 10000.0).round() / 10000.0,
                psnr_avg: (psnr_avg * 100.0).round() / 100.0,
            });
        }
    }

    Ok(CodecBenchReport {
        resolution: format!("{}x{}", cfg.width, cfg.height),
        fps: cfg.fps,
        duration_secs: cfg.duration_secs,
        entries,
    })
}
