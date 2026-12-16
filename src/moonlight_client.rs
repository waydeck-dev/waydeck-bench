use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use openssl::pkey::{PKey, Private};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use openssl::x509::X509;
use reed_solomon_erasure::galois_8::ReedSolomon;
use rusty_enet::{Event, Host, HostSettings, Packet, PacketKind, PeerID};
use serde::{Deserialize, Serialize};

use crate::crypto::{
    aes_ecb_decrypt, aes_ecb_encrypt, aes_gcm_encrypt, generate_client_cert, hex_decode,
    hex_encode, rsa_sign_sha256, rsa_verify_sha256, sha256, x509_signature_bytes,
};

const RTP_HEADER_LEN: usize = 16;
const NV_VIDEO_PACKET_LEN: usize = 16;
const FRAME_HEADER_LEN: usize = 8;

const PTYPE_ENCRYPTED_V2: u16 = 0x0001;
const PTYPE_PERIODIC_PING: u16 = 0x0200;
const PTYPE_REQUEST_IDR_FRAME: u16 = 0x0302;
const PTYPE_START_B: u16 = 0x0307;
const PTYPE_FRAME_FEC_STATUS: u16 = 0x5502;

#[derive(Debug, Clone)]
pub struct WanClientConfig {
    pub host: String,
    pub http_port: u16,
    pub pin: String,
    pub profile: String,
    pub duration_secs: u64,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_kbps: u32,
    pub codec: String,
    pub packet_size: usize,
    pub fec_percent: u8,
    pub min_fec_packets: usize,
    pub dump_bitstream: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WanReport {
    pub profile: String,
    pub codec: String,
    pub resolution: String,
    pub fps_target: u32,
    pub target_bitrate_kbps: u32,
    pub packet_size: usize,
    pub fec_percent_requested: u8,
    pub duration_actual_secs: f64,

    // Packet-level stats
    pub packets_received: u64,
    pub data_packets_received: u64,
    pub fec_packets_received: u64,
    pub out_of_order_packets: u64,
    pub total_wire_mbps: f64,
    pub effective_video_mbps: f64,
    pub fec_overhead_pct: f64,

    // Frame-level stats
    pub frames_expected: u64,
    pub frames_delivered: u64,
    pub frames_direct_complete: u64,
    pub frames_fec_recovered: u64,
    pub frames_lost_unrecoverable: u64,
    pub fec_recovery_rate_pct: f64,
    pub effective_fps: f64,

    // IDR & Freeze stats
    pub idr_frames_received: u64,
    pub idr_requests_sent: u64,
    pub fec_status_reports_sent: u64,
    pub avg_p_frame_bytes: f64,
    pub avg_idr_frame_bytes: f64,
    pub idr_to_p_ratio: f64,
    pub freeze_events: u64,
    pub total_freeze_ms: f64,
    pub max_freeze_ms: f64,
    pub freeze_ratio_pct: f64,

    // Timing / jitter stats (ms)
    pub inter_frame_p50_ms: f64,
    pub inter_frame_p95_ms: f64,
    pub inter_frame_p99_ms: f64,
    pub inter_frame_max_ms: f64,
    pub frame_reassembly_p50_ms: f64,
    pub frame_reassembly_p99_ms: f64,
    pub enet_rtt_ms: f64,

    // Per-second received wire bitrate trajectory (Mbps)
    pub per_sec_wire_mbps: Vec<f64>,
    // Optional ffmpeg decode error count (if dump_bitstream set)
    pub ffmpeg_decode_errors: Option<u64>,
}

struct Ports {
    http: u16,
    https: u16,
    video: u16,
    control: u16,
    rtsp: u16,
}

impl Ports {
    fn from_http(http: u16) -> Self {
        Self {
            http,
            https: http - 5,
            video: http + 9,
            control: http + 10,
            rtsp: http + 21,
        }
    }
}

fn http_get(host: &str, port: u16, path_and_query: &str) -> Result<String> {
    let mut s = TcpStream::connect((host, port))
        .with_context(|| format!("HTTP connect {host}:{port}"))?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    let req = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes())?;
    let mut resp = String::new();
    s.read_to_string(&mut resp)?;
    Ok(resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or(resp))
}

fn https_get(
    host: &str,
    port: u16,
    path_and_query: &str,
    cert: &X509,
    key: &PKey<Private>,
) -> Result<String> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    builder.set_verify(SslVerifyMode::NONE);
    builder.set_certificate(cert)?;
    builder.set_private_key(key)?;
    let connector = builder.build();
    let tcp = TcpStream::connect((host, port))
        .with_context(|| format!("HTTPS connect {host}:{port}"))?;
    tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut tls = connector.connect(host, tcp)?;
    let req = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes())?;
    let mut resp = String::new();
    tls.read_to_string(&mut resp)?;
    Ok(resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or(resp))
}

fn xml_tag<'a>(xml: &'a str, tag: &str) -> Result<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml
        .find(&open)
        .with_context(|| format!("missing <{tag}> in XML: {xml}"))?
        + open.len();
    let end = xml[start..]
        .find(&close)
        .with_context(|| format!("missing </{tag}> in XML"))?
        + start;
    Ok(&xml[start..end])
}

fn rtsp_exchange(host: &str, port: u16, raw_req: &str) -> Result<String> {
    let mut s = TcpStream::connect((host, port))
        .with_context(|| format!("RTSP connect {host}:{port}"))?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    s.write_all(raw_req.as_bytes())?;
    let mut resp = String::new();
    s.read_to_string(&mut resp)?;
    Ok(resp)
}

fn extract_header_value(resp: &str, name: &str) -> Option<String> {
    let prefix = format!("{}:", name.to_ascii_lowercase());
    for line in resp.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with(&prefix) {
            return Some(line[prefix.len()..].trim().to_string());
        }
    }
    None
}

fn encode_control_v2(
    ptype: u16,
    payload: &[u8],
    rikey: &[u8; 16],
    tx_seq: &mut u32,
) -> Result<Vec<u8>> {
    let mut pt = Vec::with_capacity(4 + payload.len());
    pt.extend_from_slice(&ptype.to_le_bytes());
    pt.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    pt.extend_from_slice(payload);

    let seq = *tx_seq;
    *tx_seq = tx_seq.wrapping_add(1);
    let mut iv = [0u8; 12];
    iv[0..4].copy_from_slice(&seq.to_le_bytes());
    iv[10] = b'C';
    iv[11] = b'C';

    let (tag, ct) = aes_gcm_encrypt(rikey, &iv, &pt)?;
    let enc_len = (4 + 16 + ct.len()) as u16;
    let mut out = Vec::with_capacity(8 + 16 + ct.len());
    out.extend_from_slice(&PTYPE_ENCRYPTED_V2.to_le_bytes());
    out.extend_from_slice(&enc_len.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ct);
    Ok(out)
}

struct FecBlockState {
    k: usize,
    m: usize,
    shard_len: usize,
    shards: Vec<Option<Vec<u8>>>,
    wire_lens: Vec<usize>,
    data_received: usize,
    total_received: usize,
    recovered_via_fec: bool,
    complete: bool,
}

impl FecBlockState {
    fn new(k: usize, m: usize, shard_len: usize) -> Self {
        Self {
            k,
            m,
            shard_len,
            shards: vec![None; k + m],
            wire_lens: vec![0; k],
            data_received: 0,
            total_received: 0,
            recovered_via_fec: false,
            complete: false,
        }
    }

    fn insert(&mut self, fec_idx: usize, raw_pkt: &[u8]) {
        if self.complete || fec_idx >= self.shards.len() || self.shards[fec_idx].is_some() {
            return;
        }
        let mut padded = vec![0u8; self.shard_len];
        let copy_len = raw_pkt.len().min(self.shard_len);
        padded[..copy_len].copy_from_slice(&raw_pkt[..copy_len]);
        self.shards[fec_idx] = Some(padded);
        self.total_received += 1;
        if fec_idx < self.k {
            self.wire_lens[fec_idx] = copy_len;
            self.data_received += 1;
        }
        if self.data_received == self.k {
            self.complete = true;
            return;
        }
        if self.m > 0 && self.total_received >= self.k {
            if let Ok(rs) = ReedSolomon::new(self.k, self.m) {
                if rs.reconstruct_data(&mut self.shards).is_ok() {
                    for i in 0..self.k {
                        if self.wire_lens[i] == 0 {
                            self.wire_lens[i] = self.shard_len;
                        }
                    }
                    self.data_received = self.k;
                    self.recovered_via_fec = true;
                    self.complete = true;
                }
            }
        }
    }
}

struct FrameAssembly {
    first_seen: Instant,
    blocks: Vec<Option<FecBlockState>>,
    completed: bool,
}

impl FrameAssembly {
    fn new(now: Instant, last_block_idx: usize) -> Self {
        let n = (last_block_idx + 1).min(4);
        let mut blocks = Vec::with_capacity(n);
        for _ in 0..n {
            blocks.push(None);
        }
        Self {
            first_seen: now,
            blocks,
            completed: false,
        }
    }

    fn is_complete(&self) -> bool {
        self.blocks
            .iter()
            .all(|b| b.as_ref().map(|x| x.complete).unwrap_or(false))
    }

    fn used_fec(&self) -> bool {
        self.blocks
            .iter()
            .any(|b| b.as_ref().map(|x| x.recovered_via_fec).unwrap_or(false))
    }

    fn missing_data_packets(&self) -> u32 {
        let mut missing = 0u32;
        for b in &self.blocks {
            if let Some(blk) = b {
                missing += blk.k.saturating_sub(blk.data_received) as u32;
            } else {
                missing += 1;
            }
        }
        missing
    }

    /// Reassemble `[frame_hdr || bitstream]`, returning `(is_idr, bitstream_bytes)`.
    fn extract_frame(&self) -> Option<(bool, Vec<u8>)> {
        let mut raw = Vec::new();
        let mut last_pkt_payload_len: Option<usize> = None;
        let total_blocks = self.blocks.len();
        for (bi, blk_opt) in self.blocks.iter().enumerate() {
            let blk = blk_opt.as_ref()?;
            let data_per_pkt = blk
                .shard_len
                .saturating_sub(RTP_HEADER_LEN + NV_VIDEO_PACKET_LEN);
            for i in 0..blk.k {
                let shard = blk.shards[i].as_ref()?;
                let payload_start = RTP_HEADER_LEN + NV_VIDEO_PACKET_LEN;
                let is_last = bi == total_blocks - 1 && i == blk.k - 1;
                let take = if is_last {
                    if let Some(lp) = last_pkt_payload_len {
                        lp.min(data_per_pkt)
                    } else {
                        blk.wire_lens[i]
                            .saturating_sub(payload_start)
                            .min(data_per_pkt)
                    }
                } else {
                    data_per_pkt
                };
                if payload_start + take <= shard.len() {
                    raw.extend_from_slice(&shard[payload_start..payload_start + take]);
                }
                if bi == 0 && i == 0 && raw.len() >= FRAME_HEADER_LEN {
                    let lp = u16::from_le_bytes([raw[4], raw[5]]) as usize;
                    if lp > 0 && lp <= data_per_pkt {
                        last_pkt_payload_len = Some(lp);
                    }
                }
            }
        }
        if raw.len() <= FRAME_HEADER_LEN {
            return None;
        }
        let is_idr = raw[3] == 2;
        Some((is_idr, raw[FRAME_HEADER_LEN..].to_vec()))
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

pub fn run_wan_client(cfg: WanClientConfig) -> Result<WanReport> {
    let ports = Ports::from_http(cfg.http_port);

    // 1. Pair with server using auto-pin
    let (client_cert, client_key) = generate_client_cert()?;
    let client_cert_pem = client_cert.to_pem()?;
    let salt = [0x11u8; 16];
    let mut km = Vec::new();
    km.extend_from_slice(&salt);
    km.extend_from_slice(cfg.pin.as_bytes());
    let aes_key: [u8; 16] = sha256(&km)[..16].try_into().unwrap();
    let uid = "WAYDECKBENCH01";

    let p1 = http_get(
        &cfg.host,
        ports.http,
        &format!(
            "/pair?uniqueid={uid}&devicename=waydeck-bench&phrase=getservercert&salt={}&clientcert={}",
            hex_encode(&salt),
            hex_encode(&client_cert_pem),
        ),
    )?;
    if xml_tag(&p1, "paired")? != "1" {
        bail!("pairing phase 1 failed: {p1}");
    }
    let server_cert_pem = hex_decode(xml_tag(&p1, "plaincert")?)?;
    let server_cert = X509::from_pem(&server_cert_pem)?;

    let client_challenge = [0x22u8; 16];
    let enc_challenge = aes_ecb_encrypt(&aes_key, &client_challenge)?;
    let p2 = http_get(
        &cfg.host,
        ports.http,
        &format!(
            "/pair?uniqueid={uid}&clientchallenge={}",
            hex_encode(&enc_challenge)
        ),
    )?;
    let dec_resp = aes_ecb_decrypt(&aes_key, &hex_decode(xml_tag(&p2, "challengeresponse")?)?)?;
    let server_challenge = &dec_resp[32..48];

    let client_secret = [0x33u8; 16];
    let mut c_hash_in = Vec::new();
    c_hash_in.extend_from_slice(server_challenge);
    c_hash_in.extend_from_slice(&x509_signature_bytes(&client_cert));
    c_hash_in.extend_from_slice(&client_secret);
    let c_hash = sha256(&c_hash_in);
    let enc_c_hash = aes_ecb_encrypt(&aes_key, &c_hash)?;
    let p3 = http_get(
        &cfg.host,
        ports.http,
        &format!(
            "/pair?uniqueid={uid}&serverchallengeresp={}",
            hex_encode(&enc_c_hash)
        ),
    )?;
    let pairing_secret = hex_decode(xml_tag(&p3, "pairingsecret")?)?;
    let server_secret = &pairing_secret[0..16];
    let server_sig = &pairing_secret[16..];
    if !rsa_verify_sha256(&server_cert.public_key()?, server_secret, server_sig)? {
        bail!("server pairing signature verification failed");
    }

    let client_sig = rsa_sign_sha256(&client_key, &client_secret)?;
    let mut cps = Vec::new();
    cps.extend_from_slice(&client_secret);
    cps.extend_from_slice(&client_sig);
    let p4 = http_get(
        &cfg.host,
        ports.http,
        &format!(
            "/pair?uniqueid={uid}&clientpairingsecret={}",
            hex_encode(&cps)
        ),
    )?;
    if xml_tag(&p4, "paired")? != "1" {
        bail!("pairing phase 4 failed: {p4}");
    }

    let p5 = https_get(
        &cfg.host,
        ports.https,
        "/pair?phrase=pairchallenge",
        &client_cert,
        &client_key,
    )?;
    if xml_tag(&p5, "paired")? != "1" {
        bail!("pairing phase 5 failed: {p5}");
    }

    // 2. Launch test-pattern (appid=1)
    let rikey = [0xAAu8; 16];
    let rikeyid = 0x1234_5678u32;
    let launch = https_get(
        &cfg.host,
        ports.https,
        &format!(
            "/launch?appid=1&mode={}x{}x{}&rikey={}&rikeyid={}",
            cfg.width,
            cfg.height,
            cfg.fps,
            hex_encode(&rikey),
            rikeyid
        ),
        &client_cert,
        &client_key,
    )?;
    if xml_tag(&launch, "gamesession")? != "1" {
        bail!("launch failed: {launch}");
    }

    // 3. RTSP handshake
    let _ = rtsp_exchange(
        &cfg.host,
        ports.rtsp,
        &format!(
            "OPTIONS rtsp://{}:{} RTSP/1.0\r\nCSeq: 1\r\n\r\n",
            cfg.host, ports.rtsp
        ),
    )?;
    let _ = rtsp_exchange(
        &cfg.host,
        ports.rtsp,
        &format!(
            "DESCRIBE rtsp://{}:{} RTSP/1.0\r\nCSeq: 2\r\n\r\n",
            cfg.host, ports.rtsp
        ),
    )?;
    let _ = rtsp_exchange(
        &cfg.host,
        ports.rtsp,
        "SETUP streamid=audio/0/0 RTSP/1.0\r\nCSeq: 3\r\n\r\n",
    )?;
    let r_setup_v = rtsp_exchange(
        &cfg.host,
        ports.rtsp,
        "SETUP streamid=video/0/0 RTSP/1.0\r\nCSeq: 4\r\n\r\n",
    )?;
    let ping_payload: Vec<u8> = extract_header_value(&r_setup_v, "X-SS-Ping-Payload")
        .map(|s| s.into_bytes())
        .filter(|b| b.len() >= 16)
        .unwrap_or_else(|| b"PING".to_vec());

    let _ = rtsp_exchange(
        &cfg.host,
        ports.rtsp,
        "SETUP streamid=control/13/0 RTSP/1.0\r\nCSeq: 5\r\n\r\n",
    )?;

    let bitstream_fmt = match cfg.codec.to_ascii_lowercase().as_str() {
        "h264" => 0,
        "av1" => 2,
        _ => 1,
    };
    let sdp = format!(
        "a=x-nv-video[0].clientViewportWd:{} \r\n\
         a=x-nv-video[0].clientViewportHt:{} \r\n\
         a=x-nv-video[0].maxFPS:{} \r\n\
         a=x-nv-vqos[0].bitStreamFormat:{} \r\n\
         a=x-nv-vqos[0].bw.maximumBitrateKbps:{} \r\n\
         a=x-nv-video[0].packetSize:{} \r\n\
         a=x-nv-vqos[0].fec.repairPercent:{} \r\n\
         a=x-nv-vqos[0].fec.minRequiredFecPackets:{} \r\n\
         a=x-nv-general.featureFlags:39 \r\n\
         a=x-ss-general.encryptionEnabled:1 \r\n",
        cfg.width,
        cfg.height,
        cfg.fps,
        bitstream_fmt,
        cfg.bitrate_kbps,
        cfg.packet_size,
        cfg.fec_percent,
        cfg.min_fec_packets,
    );
    let r_ann = rtsp_exchange(
        &cfg.host,
        ports.rtsp,
        &format!(
            "ANNOUNCE streamid=control/13/0 RTSP/1.0\r\nCSeq: 6\r\nContent-Length: {}\r\n\r\n{sdp}",
            sdp.len()
        ),
    )?;
    if !r_ann.starts_with("RTSP/1.0 200 OK") {
        bail!("RTSP ANNOUNCE failed: {r_ann}");
    }
    let r_play = rtsp_exchange(
        &cfg.host,
        ports.rtsp,
        "PLAY / RTSP/1.0\r\nCSeq: 7\r\n\r\n",
    )?;
    if !r_play.starts_with("RTSP/1.0 200 OK") {
        bail!("RTSP PLAY failed: {r_play}");
    }

    // 4. Bind UDP video socket & connect ENet control channel
    let video_target: SocketAddr = format!("{}:{}", cfg.host, ports.video)
        .to_socket_addrs()?
        .next()
        .context("resolve video addr")?;
    let ctrl_target: SocketAddr = format!("{}:{}", cfg.host, ports.control)
        .to_socket_addrs()?
        .next()
        .context("resolve control addr")?;

    let vid_sock = UdpSocket::bind("0.0.0.0:0")?;
    vid_sock.set_nonblocking(true)?;
    // Enlarge receive buffer to avoid artificial client-side OS socket drops
    let _ = vid_sock.set_read_timeout(Some(Duration::from_millis(5)));

    let ctrl_sock = UdpSocket::bind("0.0.0.0:0")?;
    ctrl_sock.set_nonblocking(true)?;
    let mut enet_host = Host::new(
        ctrl_sock,
        HostSettings {
            peer_limit: 2,
            channel_limit: 8,
            ..Default::default()
        },
    )
    .map_err(|e| anyhow::anyhow!("enet host init: {e:?}"))?;
    let mut enet_peer: Option<PeerID> = None;
    let _ = enet_host.connect(ctrl_target, 4, 0);

    // Send initial video pings
    for _ in 0..3 {
        let _ = vid_sock.send_to(&ping_payload, video_target);
    }

    let mut dump_file = match &cfg.dump_bitstream {
        Some(path) => {
            if let Some(p) = path.parent() {
                std::fs::create_dir_all(p)?;
            }
            Some(File::create(path)?)
        }
        None => None,
    };

    let test_duration = Duration::from_secs(cfg.duration_secs);
    let mut stream_started_at: Option<Instant> = None;
    let loop_start = Instant::now();
    let mut last_ping = Instant::now();
    let mut last_vid_ping = Instant::now();
    let mut tx_seq: u32 = 0;

    // Metrics accumulators
    let mut packets_received: u64 = 0;
    let mut data_packets_received: u64 = 0;
    let mut fec_packets_received: u64 = 0;
    let mut out_of_order_packets: u64 = 0;
    let mut last_rtp_seq: Option<u16> = None;
    let mut total_wire_bytes: u64 = 0;
    let mut effective_video_bytes: u64 = 0;

    let mut assemblies: BTreeMap<u32, FrameAssembly> = BTreeMap::new();
    let mut min_frame_idx: Option<u32> = None;
    let mut max_frame_idx: u32 = 0;
    let mut highest_delivered_frame: u32 = 0;

    let mut frames_direct_complete: u64 = 0;
    let mut frames_fec_recovered: u64 = 0;
    let mut frames_lost_unrecoverable: u64 = 0;
    let mut idr_frames_received: u64 = 0;
    let mut idr_requests_sent: u64 = 0;
    let mut fec_status_reports_sent: u64 = 0;

    let mut p_frame_bytes_sum: u64 = 0;
    let mut p_frame_count: u64 = 0;
    let mut idr_frame_bytes_sum: u64 = 0;

    let mut last_delivered_instant: Option<Instant> = None;
    let mut inter_frame_ms: Vec<f64> = Vec::new();
    let mut reassembly_ms: Vec<f64> = Vec::new();

    // Freeze tracking: enters freeze when an unrecoverable frame is lost, exits on next IDR
    let mut frozen_since: Option<Instant> = None;
    let mut freeze_events: u64 = 0;
    let mut total_freeze_ms: f64 = 0.0;
    let mut max_freeze_ms: f64 = 0.0;
    let mut last_idr_req_sent: Option<Instant> = None;

    // Per-second wire bytes
    let mut sec_bytes: Vec<u64> = vec![0; (cfg.duration_secs as usize) + 2];
    let mut enet_rtt_samples: Vec<f64> = Vec::new();

    let mut buf = [0u8; 2048];
    let frame_timeout = Duration::from_millis((1000 / cfg.fps.max(1) as u64) * 4 + 40);

    loop {
        let now = Instant::now();
        if let Some(st) = stream_started_at {
            if now.duration_since(st) >= test_duration {
                break;
            }
        } else if now.duration_since(loop_start) > Duration::from_secs(12) {
            bail!("timed out waiting for first video RTP packet from {video_target}");
        }

        // Keep video ping alive until packets arrive
        if stream_started_at.is_none() && now.duration_since(last_vid_ping) > Duration::from_millis(200) {
            let _ = vid_sock.send_to(&ping_payload, video_target);
            last_vid_ping = now;
        }

        // Service ENet control channel
        while let Ok(Some(ev)) = enet_host.service() {
            match ev {
                Event::Connect { peer, .. } => {
                    enet_peer = Some(peer.id());
                    if let Ok(wire) = encode_control_v2(PTYPE_START_B, &[], &rikey, &mut tx_seq) {
                        let _ = peer.send(0, &Packet::new(wire, PacketKind::Reliable));
                    }
                }
                Event::Disconnect { .. } => {
                    enet_peer = None;
                }
                Event::Receive { .. } => {}
            }
        }

        if let Some(pid) = enet_peer {
            if now.duration_since(last_ping) >= Duration::from_millis(500) {
                last_ping = now;
                let rtt_ms = enet_host.peer(pid).round_trip_time().as_secs_f64() * 1000.0;
                if rtt_ms > 0.0 {
                    enet_rtt_samples.push(rtt_ms);
                }
                if let Ok(wire) = encode_control_v2(PTYPE_PERIODIC_PING, &[], &rikey, &mut tx_seq) {
                    let _ = enet_host
                        .peer_mut(pid)
                        .send(0, &Packet::new(wire, PacketKind::Reliable));
                }
            }
            // If frozen for >400ms waiting on an IDR (e.g. initial IDR lost before ENet connected),
            // re-request IDR just like moonlight-common-c.
            if let Some(fs) = frozen_since {
                let stale_req = last_idr_req_sent
                    .map(|t| now.duration_since(t) >= Duration::from_millis(400))
                    .unwrap_or(true);
                if now.duration_since(fs) >= Duration::from_millis(300) && stale_req {
                    if let Ok(wire) =
                        encode_control_v2(PTYPE_REQUEST_IDR_FRAME, &[], &rikey, &mut tx_seq)
                    {
                        let _ = enet_host
                            .peer_mut(pid)
                            .send(0, &Packet::new(wire, PacketKind::Reliable));
                        idr_requests_sent += 1;
                        last_idr_req_sent = Some(now);
                    }
                }
            }
        }

        // Drain all available UDP video packets
        let mut received_any = false;
        while let Ok((n, _src)) = vid_sock.recv_from(&mut buf) {
            if n < RTP_HEADER_LEN + NV_VIDEO_PACKET_LEN {
                continue;
            }
            received_any = true;
            let rx_now = Instant::now();
            let started = *stream_started_at.get_or_insert(rx_now);
            let sec_idx = rx_now.duration_since(started).as_secs() as usize;
            if sec_idx < sec_bytes.len() {
                sec_bytes[sec_idx] += n as u64;
            }

            packets_received += 1;
            total_wire_bytes += n as u64;

            let rtp_seq = u16::from_be_bytes([buf[2], buf[3]]);
            if let Some(prev) = last_rtp_seq {
                let diff = rtp_seq.wrapping_sub(prev) as i16;
                if diff <= 0 {
                    out_of_order_packets += 1;
                }
            }
            last_rtp_seq = Some(rtp_seq);

            let nv = &buf[RTP_HEADER_LEN..RTP_HEADER_LEN + NV_VIDEO_PACKET_LEN];
            let frame_index = u32::from_le_bytes([nv[4], nv[5], nv[6], nv[7]]);
            let multi_fec_blocks = nv[11];
            let last_block_idx = ((multi_fec_blocks >> 6) & 0x03) as usize;
            let block_idx = ((multi_fec_blocks >> 4) & 0x03) as usize;
            let fec_info = u32::from_le_bytes([nv[12], nv[13], nv[14], nv[15]]);
            let block_k = ((fec_info >> 22) & 0x3ff) as usize;
            let fec_idx = ((fec_info >> 12) & 0x3ff) as usize;
            let fec_pct = ((fec_info >> 4) & 0xff) as usize;

            if block_k == 0 || block_idx > last_block_idx {
                continue;
            }
            let block_m = if fec_pct > 0 {
                (block_k * fec_pct).div_ceil(100)
            } else {
                0
            };

            if fec_idx < block_k {
                data_packets_received += 1;
            } else {
                fec_packets_received += 1;
            }

            if min_frame_idx.is_none() {
                min_frame_idx = Some(frame_index);
            }
            if frame_index > max_frame_idx {
                max_frame_idx = frame_index;
            }
            if frame_index <= highest_delivered_frame {
                continue;
            }

            // Compute shard_len from packet_size (parity packets are always full shard_len)
            let shard_len = (RTP_HEADER_LEN + (cfg.packet_size.clamp(512, 1456) & !0x0f)).max(n);

            let asm = assemblies
                .entry(frame_index)
                .or_insert_with(|| FrameAssembly::new(rx_now, last_block_idx));
            if block_idx < asm.blocks.len() {
                let blk = asm.blocks[block_idx]
                    .get_or_insert_with(|| FecBlockState::new(block_k, block_m, shard_len));
                blk.insert(fec_idx, &buf[..n]);
            }

            if !asm.completed && asm.is_complete() {
                asm.completed = true;
                let used_fec = asm.used_fec();
                let reasm_ms = rx_now.duration_since(asm.first_seen).as_secs_f64() * 1000.0;
                reassembly_ms.push(reasm_ms);

                if let Some((is_idr, bitstream)) = asm.extract_frame() {
                    effective_video_bytes += bitstream.len() as u64;
                    if used_fec {
                        frames_fec_recovered += 1;
                        // Report FEC recovery status (Moonlight sends PTYPE_FRAME_FEC_STATUS)
                        if let Some(pid) = enet_peer {
                            let mut payload = [0u8; 10];
                            payload[0..4].copy_from_slice(&frame_index.to_be_bytes());
                            payload[8..10].copy_from_slice(&1u16.to_be_bytes());
                            if let Ok(wire) = encode_control_v2(
                                PTYPE_FRAME_FEC_STATUS,
                                &payload,
                                &rikey,
                                &mut tx_seq,
                            ) {
                                let _ = enet_host
                                    .peer_mut(pid)
                                    .send(0, &Packet::new(wire, PacketKind::Reliable));
                                fec_status_reports_sent += 1;
                            }
                        }
                    } else {
                        frames_direct_complete += 1;
                    }

                    if is_idr {
                        idr_frames_received += 1;
                        idr_frame_bytes_sum += bitstream.len() as u64;
                        if let Some(fs) = frozen_since.take() {
                            let fms = rx_now.duration_since(fs).as_secs_f64() * 1000.0;
                            total_freeze_ms += fms;
                            if fms > max_freeze_ms {
                                max_freeze_ms = fms;
                            }
                        }
                    } else {
                        p_frame_count += 1;
                        p_frame_bytes_sum += bitstream.len() as u64;
                    }

                    // Only count inter-frame interval when not frozen
                    if frozen_since.is_none() {
                        if let Some(prev_t) = last_delivered_instant {
                            inter_frame_ms.push(rx_now.duration_since(prev_t).as_secs_f64() * 1000.0);
                        }
                        last_delivered_instant = Some(rx_now);
                    }

                    if let Some(ref mut f) = dump_file {
                        let _ = f.write_all(&bitstream);
                    }
                    highest_delivered_frame = highest_delivered_frame.max(frame_index);
                }
            }
        }

        // Evict completed or expired/superseded frames
        let mut to_remove = Vec::new();
        for (&fid, asm) in &assemblies {
            if asm.completed {
                to_remove.push((fid, false, 0u32));
            } else if max_frame_idx > fid + 3 || now.duration_since(asm.first_seen) > frame_timeout {
                to_remove.push((fid, true, asm.missing_data_packets().max(1)));
            }
        }
        for (fid, is_lost, missing_pkts) in to_remove {
            assemblies.remove(&fid);
            if is_lost {
                frames_lost_unrecoverable += 1;
                if frozen_since.is_none() {
                    frozen_since = Some(now);
                    freeze_events += 1;
                }
                if let Some(pid) = enet_peer {
                    // Report FEC loss status
                    let mut payload = [0u8; 10];
                    payload[0..4].copy_from_slice(&fid.to_be_bytes());
                    payload[8..10].copy_from_slice(&(missing_pkts.min(u16::MAX as u32) as u16).to_be_bytes());
                    if let Ok(wire) = encode_control_v2(
                        PTYPE_FRAME_FEC_STATUS,
                        &payload,
                        &rikey,
                        &mut tx_seq,
                    ) {
                        let _ = enet_host
                            .peer_mut(pid)
                            .send(0, &Packet::new(wire, PacketKind::Reliable));
                        fec_status_reports_sent += 1;
                    }
                    // Request IDR (realistic Moonlight behavior: throttle slightly on client side at ~50ms)
                    let should_req = last_idr_req_sent
                        .map(|t| now.duration_since(t) >= Duration::from_millis(50))
                        .unwrap_or(true);
                    if should_req {
                        if let Ok(wire) = encode_control_v2(
                            PTYPE_REQUEST_IDR_FRAME,
                            &[],
                            &rikey,
                            &mut tx_seq,
                        ) {
                            let _ = enet_host
                                .peer_mut(pid)
                                .send(0, &Packet::new(wire, PacketKind::Reliable));
                            idr_requests_sent += 1;
                            last_idr_req_sent = Some(now);
                        }
                    }
                }
            }
        }

        if !received_any {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    // Close open freeze if still frozen at end of test
    if let Some(fs) = frozen_since.take() {
        let fms = Instant::now().duration_since(fs).as_secs_f64() * 1000.0;
        total_freeze_ms += fms;
        if fms > max_freeze_ms {
            max_freeze_ms = fms;
        }
    }

    drop(dump_file);

    let ffmpeg_decode_errors = if let Some(ref path) = cfg.dump_bitstream {
        let fmt = match cfg.codec.to_ascii_lowercase().as_str() {
            "h264" => "h264",
            "av1" => "av1",
            _ => "hevc",
        };
        let out = Command::new("ffmpeg")
            .args([
                "-hide_banner",
                "-v",
                "error",
                "-f",
                fmt,
                "-i",
                path.to_str().unwrap_or(""),
                "-f",
                "null",
                "-",
            ])
            .output();
        match out {
            Ok(o) => {
                let stderr = String::from_utf8_lossy(&o.stderr);
                let errs = stderr.lines().filter(|l| !l.trim().is_empty()).count() as u64;
                Some(errs)
            }
            Err(_) => None,
        }
    } else {
        None
    };

    let dur_secs = stream_started_at
        .map(|st| Instant::now().duration_since(st).as_secs_f64())
        .unwrap_or(cfg.duration_secs as f64)
        .max(0.001);

    let frames_delivered = frames_direct_complete + frames_fec_recovered;
    let frames_expected = min_frame_idx
        .map(|mn| (max_frame_idx.saturating_sub(mn) + 1) as u64)
        .unwrap_or(0)
        .max(frames_delivered + frames_lost_unrecoverable);

    let fec_needed = frames_fec_recovered + frames_lost_unrecoverable;
    let fec_recovery_rate_pct = if fec_needed > 0 {
        (frames_fec_recovered as f64 / fec_needed as f64) * 100.0
    } else {
        100.0
    };

    let total_wire_mbps = (total_wire_bytes as f64 * 8.0) / (dur_secs * 1_000_000.0);
    let effective_video_mbps = (effective_video_bytes as f64 * 8.0) / (dur_secs * 1_000_000.0);
    let fec_overhead_pct = if data_packets_received > 0 {
        (fec_packets_received as f64 / data_packets_received as f64) * 100.0
    } else {
        0.0
    };

    inter_frame_ms.sort_by(|a, b| a.total_cmp(b));
    reassembly_ms.sort_by(|a, b| a.total_cmp(b));

    let avg_p = if p_frame_count > 0 {
        p_frame_bytes_sum as f64 / p_frame_count as f64
    } else {
        0.0
    };
    let avg_idr = if idr_frames_received > 0 {
        idr_frame_bytes_sum as f64 / idr_frames_received as f64
    } else {
        0.0
    };
    let idr_to_p_ratio = if avg_p > 0.0 { avg_idr / avg_p } else { 0.0 };

    let enet_rtt_ms = if enet_rtt_samples.is_empty() {
        0.0
    } else {
        enet_rtt_samples.iter().sum::<f64>() / enet_rtt_samples.len() as f64
    };

    let per_sec_wire_mbps: Vec<f64> = sec_bytes
        .into_iter()
        .take(cfg.duration_secs as usize)
        .map(|b| ((b as f64 * 8.0) / 1_000_000.0 * 100.0).round() / 100.0)
        .collect();

    Ok(WanReport {
        profile: cfg.profile,
        codec: cfg.codec,
        resolution: format!("{}x{}", cfg.width, cfg.height),
        fps_target: cfg.fps,
        target_bitrate_kbps: cfg.bitrate_kbps,
        packet_size: cfg.packet_size,
        fec_percent_requested: cfg.fec_percent,
        duration_actual_secs: (dur_secs * 100.0).round() / 100.0,
        packets_received,
        data_packets_received,
        fec_packets_received,
        out_of_order_packets,
        total_wire_mbps: (total_wire_mbps * 100.0).round() / 100.0,
        effective_video_mbps: (effective_video_mbps * 100.0).round() / 100.0,
        fec_overhead_pct: (fec_overhead_pct * 100.0).round() / 100.0,
        frames_expected,
        frames_delivered,
        frames_direct_complete,
        frames_fec_recovered,
        frames_lost_unrecoverable,
        fec_recovery_rate_pct: (fec_recovery_rate_pct * 100.0).round() / 100.0,
        effective_fps: ((frames_delivered as f64 / dur_secs) * 100.0).round() / 100.0,
        idr_frames_received,
        idr_requests_sent,
        fec_status_reports_sent,
        avg_p_frame_bytes: avg_p.round(),
        avg_idr_frame_bytes: avg_idr.round(),
        idr_to_p_ratio: (idr_to_p_ratio * 100.0).round() / 100.0,
        freeze_events,
        total_freeze_ms: (total_freeze_ms * 10.0).round() / 10.0,
        max_freeze_ms: (max_freeze_ms * 10.0).round() / 10.0,
        freeze_ratio_pct: ((total_freeze_ms / (dur_secs * 1000.0)) * 10000.0).round() / 100.0,
        inter_frame_p50_ms: (percentile(&inter_frame_ms, 0.50) * 100.0).round() / 100.0,
        inter_frame_p95_ms: (percentile(&inter_frame_ms, 0.95) * 100.0).round() / 100.0,
        inter_frame_p99_ms: (percentile(&inter_frame_ms, 0.99) * 100.0).round() / 100.0,
        inter_frame_max_ms: (inter_frame_ms.last().copied().unwrap_or(0.0) * 100.0).round() / 100.0,
        frame_reassembly_p50_ms: (percentile(&reassembly_ms, 0.50) * 100.0).round() / 100.0,
        frame_reassembly_p99_ms: (percentile(&reassembly_ms, 0.99) * 100.0).round() / 100.0,
        enet_rtt_ms: (enet_rtt_ms * 100.0).round() / 100.0,
        per_sec_wire_mbps,
        ffmpeg_decode_errors,
    })
}
