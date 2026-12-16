use std::path::Path;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::moonlight_client::WanReport;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SuiteSummary {
    tag: String,
    profiles: Vec<WanReport>,
}

pub fn print_comparison(baseline_path: &Path, optimized_path: &Path) -> Result<()> {
    let base_raw = std::fs::read_to_string(baseline_path)?;
    let opt_raw = std::fs::read_to_string(optimized_path)?;

    if let (Ok(base), Ok(opt)) = (
        serde_json::from_str::<SuiteSummary>(&base_raw),
        serde_json::from_str::<SuiteSummary>(&opt_raw),
    ) {
        println!("# Waydeck WAN Benchmark Comparison (`{}` → `{}`)\n", base.tag, opt.tag);
        println!("| Profile | FPS (Base → Opt) | Lost Frames | Freeze % | Max Freeze (ms) | IDR Req | P99 Jitter (ms) | Wire Mbps |");
        println!("| --- | --- | --- | --- | --- | --- | --- | --- |");
        for b in &base.profiles {
            if let Some(o) = opt.profiles.iter().find(|p| p.profile == b.profile) {
                println!(
                    "| `{}` | {:.1} → {:.1} | {} → {} | {:.2}% → {:.2}% | {:.1} → {:.1} | {} → {} | {:.2} → {:.2} | {:.2} → {:.2} |",
                    b.profile,
                    b.effective_fps,
                    o.effective_fps,
                    b.frames_lost_unrecoverable,
                    o.frames_lost_unrecoverable,
                    b.freeze_ratio_pct,
                    o.freeze_ratio_pct,
                    b.max_freeze_ms,
                    o.max_freeze_ms,
                    b.idr_requests_sent,
                    o.idr_requests_sent,
                    b.inter_frame_p99_ms,
                    o.inter_frame_p99_ms,
                    b.total_wire_mbps,
                    o.total_wire_mbps,
                );
            }
        }
        return Ok(());
    }

    let b: WanReport = serde_json::from_str(&base_raw)?;
    let o: WanReport = serde_json::from_str(&opt_raw)?;
    println!("# Single Profile Comparison (`{}`)\n", b.profile);
    println!("| Metric | Baseline | Optimized |");
    println!("| --- | --- | --- |");
    println!("| Effective FPS | {:.2} | {:.2} |", b.effective_fps, o.effective_fps);
    println!("| Unrecoverable Lost Frames | {} | {} |", b.frames_lost_unrecoverable, o.frames_lost_unrecoverable);
    println!("| FEC Recovery Rate | {:.2}% | {:.2}% |", b.fec_recovery_rate_pct, o.fec_recovery_rate_pct);
    println!("| Freeze Events | {} | {} |", b.freeze_events, o.freeze_events);
    println!("| Freeze Ratio | {:.2}% | {:.2}% |", b.freeze_ratio_pct, o.freeze_ratio_pct);
    println!("| Max Freeze (ms) | {:.1} | {:.1} |", b.max_freeze_ms, o.max_freeze_ms);
    println!("| IDR Requests Sent | {} | {} |", b.idr_requests_sent, o.idr_requests_sent);
    println!("| Inter-frame P99 (ms) | {:.2} | {:.2} |", b.inter_frame_p99_ms, o.inter_frame_p99_ms);
    println!("| Wire Bitrate (Mbps) | {:.2} | {:.2} |", b.total_wire_mbps, o.total_wire_mbps);
    Ok(())
}
