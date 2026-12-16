use anyhow::{Context, Result, bail};
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::{MessageDigest, hash};
use openssl::pkey::{PKey, Private, Public};
use openssl::rsa::Rsa;
use openssl::sign::{Signer, Verifier};
use openssl::symm::{Cipher, Crypter, Mode, decrypt_aead, encrypt_aead};
use openssl::x509::{X509, X509NameBuilder};

pub fn generate_client_cert() -> Result<(X509, PKey<Private>)> {
    let rsa = Rsa::generate(2048)?;
    let pkey = PKey::from_rsa(rsa)?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", "Waydeck Bench Client")?;
    let name = name.build();
    let mut b = X509::builder()?;
    b.set_version(2)?;
    let mut serial = BigNum::new()?;
    serial.rand(64, MsbOption::MAYBE_ZERO, false)?;
    let s = serial.to_asn1_integer()?;
    b.set_serial_number(&s)?;
    b.set_subject_name(&name)?;
    b.set_issuer_name(&name)?;
    b.set_pubkey(&pkey)?;
    let nb = Asn1Time::days_from_now(0)?;
    let na = Asn1Time::days_from_now(365)?;
    b.set_not_before(&nb)?;
    b.set_not_after(&na)?;
    b.sign(&pkey, MessageDigest::sha256())?;
    Ok((b.build(), pkey))
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = hash(MessageDigest::sha256(), data).expect("sha256");
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        bail!("odd hex length");
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().chunks_exact(2) {
        let hex_str = std::str::from_utf8(chunk)?;
        out.push(u8::from_str_radix(hex_str, 16)?);
    }
    Ok(out)
}

pub fn aes_ecb_encrypt(key: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
    let mut c = Crypter::new(Cipher::aes_128_ecb(), Mode::Encrypt, key, None)?;
    c.pad(false);
    let mut out = vec![0u8; data.len() + 16];
    let mut n = c.update(data, &mut out)?;
    n += c.finalize(&mut out[n..])?;
    out.truncate(n);
    Ok(out)
}

pub fn aes_ecb_decrypt(key: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
    let mut c = Crypter::new(Cipher::aes_128_ecb(), Mode::Decrypt, key, None)?;
    c.pad(false);
    let mut out = vec![0u8; data.len() + 16];
    let mut n = c.update(data, &mut out)?;
    n += c.finalize(&mut out[n..])?;
    out.truncate(n);
    Ok(out)
}

pub fn aes_gcm_encrypt(key: &[u8; 16], iv: &[u8], plaintext: &[u8]) -> Result<([u8; 16], Vec<u8>)> {
    let mut tag = [0u8; 16];
    let ct = encrypt_aead(Cipher::aes_128_gcm(), key, Some(iv), &[], plaintext, &mut tag)
        .context("aes_128_gcm encrypt")?;
    Ok((tag, ct))
}

#[allow(dead_code)]
pub fn aes_gcm_decrypt(
    key: &[u8; 16],
    iv: &[u8],
    tag: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    decrypt_aead(Cipher::aes_128_gcm(), key, Some(iv), &[], ciphertext, tag)
        .context("aes_128_gcm decrypt")
}

pub fn rsa_sign_sha256(key: &PKey<Private>, data: &[u8]) -> Result<Vec<u8>> {
    let mut signer = Signer::new(MessageDigest::sha256(), key)?;
    signer.update(data)?;
    Ok(signer.sign_to_vec()?)
}

pub fn rsa_verify_sha256(key: &PKey<Public>, data: &[u8], sig: &[u8]) -> Result<bool> {
    let mut verifier = Verifier::new(MessageDigest::sha256(), key)?;
    verifier.update(data)?;
    Ok(verifier.verify(sig)?)
}

pub fn x509_signature_bytes(cert: &X509) -> Vec<u8> {
    cert.signature().as_slice().to_vec()
}
