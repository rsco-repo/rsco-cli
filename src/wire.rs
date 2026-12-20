use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use p256::ecdh::EphemeralSecret;
use p256::ecdsa::{signature::Signer, Signature as EcdsaSig, SigningKey};
use p256::{EncodedPoint, PublicKey};
use rand_core::OsRng;
use reqwest::header::{COOKIE, ORIGIN, SET_COOKIE, USER_AGENT};
use rsco_proto::{
    derive_wire_key, open_wire_aes_gcm, seal_wire_aes_gcm, BinVal, Opcode,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Credentials {
    pub endpoint: String,
    pub fp_hex: String,
    #[serde(default)]
    pub dev_priv_hex: String,
    pub sid_cookie: String,
    pub email: String,
    pub workspace_id: String,
    pub workspace_slug: String,
}

pub fn creds_path() -> PathBuf {
    let base = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
    base.join(".rsco").join("credentials.json")
}

pub fn default_fp_hex() -> String {
    let mut h = Sha256::new();
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "rsco-terminal".to_string());
    h.update(format!("rsco-cli|{}|{}", std::env::consts::OS, host).as_bytes());
    hex::encode(h.finalize())
}

pub fn load_creds(endpoint_override: Option<&str>) -> Credentials {
    let p = creds_path();
    let mut c: Credentials = fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    if let Some(ep) = endpoint_override {
        c.endpoint = ep.trim_end_matches('/').to_string();
    } else if c.endpoint.is_empty() {
        c.endpoint = std::env::var("RSCO_ENDPOINT")
            .unwrap_or_else(|_| "https://rsco.cc.cd".to_string())
            .trim_end_matches('/')
            .to_string();
    }
    if c.fp_hex.is_empty() {
        c.fp_hex = default_fp_hex();
    }
    if c.dev_priv_hex.is_empty() {
        let sk = SigningKey::random(&mut OsRng);
        c.dev_priv_hex = hex::encode(sk.to_bytes());
    }
    c
}

pub fn save_creds(creds: &Credentials) -> Result<(), String> {
    let p = creds_path();
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(creds).map_err(|e| e.to_string())?;
    fs::write(&p, json).map_err(|e| format!("write {}: {e}", p.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn clear_creds() -> Result<(), String> {
    let p = creds_path();
    if p.exists() {
        fs::remove_file(&p).map_err(|e| format!("remove {}: {e}", p.display()))?;
    }
    Ok(())
}

pub struct WireClient {
    http: reqwest::Client,
    pub creds: Credentials,
    aes_key: Option<[u8; 32]>,
    epoch: u32,
    wk_cookie: String,
    seq: u64,
}

impl WireClient {
    pub fn new(creds: Credentials) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            http,
            creds,
            aes_key: None,
            epoch: 0,
            wk_cookie: String::new(),
            seq: 1,
        })
    }

    fn now_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    fn fp_prefix(&self) -> &str {
        let n = self.creds.fp_hex.len().min(24);
        &self.creds.fp_hex[..n]
    }

    async fn handshake(&mut self) -> Result<(), String> {
        let secret = EphemeralSecret::random(&mut OsRng);
        let pub_pt = EncodedPoint::from(secret.public_key());
        let pub_bytes = pub_pt.as_bytes();
        let mut body = Vec::with_capacity(pub_bytes.len() + self.creds.fp_hex.len());
        body.extend_from_slice(pub_bytes);
        body.extend_from_slice(self.creds.fp_hex.as_bytes());

        let res = self
            .http
            .post(format!("{}/k", self.creds.endpoint))
            .header(USER_AGENT, "rsco-cli/0.2.0")
            .header(ORIGIN, &self.creds.endpoint)
            .header("Content-Type", "application/octet-stream")
            .header("X-F", self.fp_prefix())
            .body(body)
            .send()
            .await
            .map_err(|e| format!("handshake request failed: {e}"))?;

        if !res.status().is_success() {
            return Err(format!("handshake HTTP {}", res.status()));
        }

        for val in res.headers().get_all(SET_COOKIE) {
            if let Ok(s) = val.to_str() {
                let first = s.split(';').next().unwrap_or("");
                if first.starts_with("__Host-rsco_wk=") {
                    self.wk_cookie = first.to_string();
                }
            }
        }

        let bytes = res.bytes().await.map_err(|e| e.to_string())?;
        if bytes.len() < 89 || &bytes[0..4] != b"RK1\x01" {
            return Err("invalid handshake frame from server".into());
        }
        self.epoch = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let salt = &bytes[8..24];
        let server_pub_raw = &bytes[24..89];
        let server_pk =
            PublicKey::from_sec1_bytes(server_pub_raw).map_err(|_| "bad server public key")?;
        let shared = secret.diffie_hellman(&server_pk);
        let derived = derive_wire_key(shared.raw_secret_bytes(), salt, b"rsco-wire-v1")
            .map_err(|e| format!("key derivation error: {e:?}"))?;
        let mut key = [0u8; 32];
        key.copy_from_slice(&*derived);
        self.aes_key = Some(key);
        self.seq = 1;
        Ok(())
    }

    fn signing_key(&self) -> Result<SigningKey, String> {
        let bytes = hex::decode(&self.creds.dev_priv_hex)
            .map_err(|e| format!("bad device key hex: {e}"))?;
        SigningKey::from_slice(&bytes).map_err(|e| format!("invalid P-256 key: {e}"))
    }

    pub async fn call(&mut self, opcode: Opcode, payload: BinVal) -> Result<BinVal, String> {
        let dev_sk = self.signing_key()?;
        let dev_pub_pt = EncodedPoint::from(dev_sk.verifying_key());
        let dev_pub_b64 = URL_SAFE_NO_PAD.encode(dev_pub_pt.as_bytes());

        for attempt in 0..2 {
            if self.aes_key.is_none() {
                self.handshake().await?;
            }
            let key = self.aes_key.ok_or_else(|| "wire key missing".to_string())?;
            let mut nonce = [0u8; 12];
            getrandom::getrandom(&mut nonce).map_err(|e| e.to_string())?;
            let seq = self.seq;
            self.seq = self.seq.wrapping_add(1);
            let now = Self::now_secs();
            let frame = seal_wire_aes_gcm(
                &key,
                opcode as u16,
                self.epoch,
                nonce,
                seq,
                now,
                &payload,
            )
            .map_err(|e| format!("encrypt failed: {e:?}"))?;

            let sig: EcdsaSig = dev_sk.sign(&frame);
            let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());

            let mut cookie_hdr = self.wk_cookie.clone();
            if !self.creds.sid_cookie.is_empty() {
                if !cookie_hdr.is_empty() {
                    cookie_hdr.push_str("; ");
                }
                cookie_hdr.push_str(&self.creds.sid_cookie);
            }

            let mut req = self
                .http
                .post(format!("{}/x", self.creds.endpoint))
                .header(USER_AGENT, "rsco-cli/0.2.0")
                .header(ORIGIN, &self.creds.endpoint)
                .header("Sec-Fetch-Site", "same-origin")
                .header("Sec-Fetch-Mode", "cors")
                .header("Content-Type", "application/octet-stream")
                .header("X-F", self.fp_prefix())
                .header("X-DP", &dev_pub_b64)
                .header("X-D", &sig_b64)
                .body(frame);
            if !cookie_hdr.is_empty() {
                req = req.header(COOKIE, cookie_hdr);
            }

            let res = req.send().await.map_err(|e| format!("rpc failed: {e}"))?;
            if res.status().as_u16() == 428 && attempt == 0 {
                self.aes_key = None;
                continue;
            }
            if !res.status().is_success() {
                let st = res.status();
                let txt = res.text().await.unwrap_or_default();
                return Err(format!("HTTP {st}: {txt}"));
            }

            for val in res.headers().get_all(SET_COOKIE) {
                if let Ok(s) = val.to_str() {
                    let first = s.split(';').next().unwrap_or("");
                    if first.starts_with("__Secure-rsco_sid=") {
                        self.creds.sid_cookie = first.to_string();
                        let _ = save_creds(&self.creds);
                    }
                }
            }

            let resp_bytes = res.bytes().await.map_err(|e| e.to_string())?;
            let (_, _, _, val) = open_wire_aes_gcm(&key, &resp_bytes)
                .map_err(|e| format!("decrypt failed: {e:?}"))?;
            if val.get_bool("ok") == Some(false) {
                return Err(val.get_str("err").unwrap_or("request failed").to_string());
            }
            return Ok(val);
        }
        Err("wire call failed after handshake retry".into())
    }
}

pub fn empty_map() -> BinVal {
    BinVal::Map(BTreeMap::new())
}

pub fn map_val<I, K>(pairs: I) -> BinVal
where
    I: IntoIterator<Item = (K, BinVal)>,
    K: Into<String>,
{
    let mut m = BTreeMap::new();
    for (k, v) in pairs {
        m.insert(k.into(), v);
    }
    BinVal::Map(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fp_hex_is_64_chars() {
        let fp = default_fp_hex();
        assert_eq!(fp.len(), 64);
    }
}
