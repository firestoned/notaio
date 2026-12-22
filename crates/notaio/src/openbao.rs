// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The production signer (ADR-0004): signatures from a non-exportable ed25519 key in OpenBao
//! transit. notaio never holds the key: it logs in with its ServiceAccount (Kubernetes auth,
//! projected token, audience `openbao`) and asks for one signature at a time.
//!
//! The signer is chosen from the environment by [`choose_signer`]:
//!
//! | Variable | Meaning | Default |
//! | --- | --- | --- |
//! | `NOTAIO_OPENBAO_ADDR` | OpenBao's address, `https://` only | none: OpenBao signer off |
//! | `NOTAIO_OPENBAO_CA_FILE` | CA that signed OpenBao's certificate, the only root trusted | required with the address |
//! | `NOTAIO_OPENBAO_ROLE` | Kubernetes auth role | `notaio` |
//! | `NOTAIO_OPENBAO_KEY` | transit key | `notaio` |
//! | `NOTAIO_OPENBAO_AUTH_PATH` | Kubernetes auth mount | `kubernetes` |
//! | `NOTAIO_OPENBAO_TOKEN_FILE` | projected ServiceAccount token | `/var/run/secrets/openbao/token` |
//! | `NOTAIO_SIGNING_KEY_FILE`, `NOTAIO_KEY_ID` | development seed, opt-in for local experiments (`deploy/signer/development-patch.yaml`) | none, `dev` |
//!
//! Setting both the OpenBao address and the development key is refused.

use std::path::PathBuf;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::CertificateDer;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tokio::time::Instant;

pub const ENV_ADDR: &str = "NOTAIO_OPENBAO_ADDR";
pub const ENV_CA_FILE: &str = "NOTAIO_OPENBAO_CA_FILE";
pub const ENV_ROLE: &str = "NOTAIO_OPENBAO_ROLE";
pub const ENV_KEY: &str = "NOTAIO_OPENBAO_KEY";
pub const ENV_AUTH_PATH: &str = "NOTAIO_OPENBAO_AUTH_PATH";
pub const ENV_TOKEN_FILE: &str = "NOTAIO_OPENBAO_TOKEN_FILE";
/// Pins the transit key version notaio signs with, so a rotation can be staged at every consumer
/// before notaio uses the new version (ADR-0004, amended). Unset signs with the latest.
pub const ENV_KEY_VERSION: &str = "NOTAIO_OPENBAO_KEY_VERSION";
pub const ENV_DEV_KEY_FILE: &str = "NOTAIO_SIGNING_KEY_FILE";
pub const ENV_DEV_KEY_ID: &str = "NOTAIO_KEY_ID";
/// The transit key of type `mldsa-65` that signs the second half of a hybrid (ADR-0030). Unset,
/// bundles carry the Ed25519 signature alone.
pub const ENV_ML_DSA_KEY: &str = "NOTAIO_OPENBAO_ML_DSA_KEY";
/// Pins the ML-DSA key's version, as `NOTAIO_OPENBAO_KEY_VERSION` pins the Ed25519 one.
pub const ENV_ML_DSA_KEY_VERSION: &str = "NOTAIO_OPENBAO_ML_DSA_KEY_VERSION";
/// A development ML-DSA-65 seed, with `NOTAIO_SIGNING_KEY_FILE` only (ADR-0030).
pub const ENV_DEV_ML_DSA_KEY_FILE: &str = "NOTAIO_SIGNING_ML_DSA_KEY_FILE";
pub const ENV_DEV_ML_DSA_KEY_ID: &str = "NOTAIO_ML_DSA_KEY_ID";

pub const DEFAULT_ROLE: &str = "notaio";
pub const DEFAULT_KEY: &str = "notaio";
pub const DEFAULT_AUTH_PATH: &str = "kubernetes";
pub const DEFAULT_TOKEN_FILE: &str = "/var/run/secrets/openbao/token";
pub const DEFAULT_DEV_KEY_ID: &str = "dev";
pub const DEFAULT_DEV_ML_DSA_KEY_ID: &str = "dev-mldsa";

/// Length of an ed25519 signature.
const ED25519_SIGNATURE_LEN: usize = 64;
/// Attempts per signature, for transport errors and 5xx (a sealed OpenBao answers 503).
const MAX_ATTEMPTS: u32 = 3;
/// First retry delay; doubles each time.
const FIRST_BACKOFF: Duration = Duration::from_millis(500);
/// The most OpenBao may answer with. A login or a signature is a few hundred bytes; an answer
/// beyond this is refused instead of buffered.
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// Bound on one request and its response body, so a hung OpenBao cannot stall a reconcile.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Log in again once this share of the token's lease has passed (four fifths).
const REFRESH_NUMERATOR: u64 = 4;
const REFRESH_DENOMINATOR: u64 = 5;

#[derive(Debug, thiserror::Error)]
pub enum SignError {
    #[error("signer configuration: {0}")]
    Config(String),
    #[error("cannot reach OpenBao: {0}")]
    Transport(String),
    #[error("OpenBao answered {status}: {body}")]
    Status { status: u16, body: String },
    #[error("OpenBao refused the token")]
    Forbidden,
    #[error("unexpected response from OpenBao: {0}")]
    Response(String),
}

impl SignError {
    /// Worth another attempt: OpenBao unreachable, sealed or overloaded, not a refusal.
    fn retryable(&self) -> bool {
        match self {
            SignError::Transport(_) => true,
            SignError::Status { status, .. } => {
                *status >= StatusCode::INTERNAL_SERVER_ERROR.as_u16()
                    || *status == StatusCode::TOO_MANY_REQUESTS.as_u16()
            }
            _ => false,
        }
    }
}

/// How to reach the transit key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitConfig {
    pub addr: String,
    pub ca_file: PathBuf,
    pub role: String,
    pub key: String,
    pub auth_path: String,
    pub token_file: PathBuf,
    /// The key version to sign with; None for the latest.
    pub key_version: Option<u32>,
    /// The `mldsa-65` key for the second half of the hybrid. Required since release N+1: notaio
    /// never signs with an Ed25519 key alone (ADR-0030, decision 7, step 4).
    pub ml_dsa: TransitKey,
}

/// A transit key by name, and the version notaio signs with (None for the latest).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitKey {
    pub name: String,
    pub version: Option<u32>,
}

/// Which signer the environment asks for.
#[derive(Debug)]
pub enum SignerChoice {
    /// None configured: notaio validates and reports, and publishes nothing.
    None,
    /// A seed on disk, opt-in for local experiments only (ADR-0004), and the ML-DSA-65 seed and
    /// key id for the second half of the hybrid (ADR-0030).
    Development {
        key_file: PathBuf,
        key_id: String,
        ml_dsa: (PathBuf, String),
    },
    /// OpenBao transit, the production signer.
    OpenBao(TransitConfig),
}

/// The signer `lookup` (the process environment, or a map in tests) configures.
///
/// # Errors
/// `SignError::Config` when both signers are configured, when the OpenBao address is not
/// `https://`, when it has no CA file, or when a signer has no ML-DSA-65 key: an Ed25519 key alone
/// is refused, never signed with (ADR-0030, decision 7, step 4).
pub fn choose_signer(lookup: impl Fn(&str) -> Option<String>) -> Result<SignerChoice, SignError> {
    let dev = lookup(ENV_DEV_KEY_FILE);
    let addr = lookup(ENV_ADDR);
    // An ML-DSA seed is the development signer's second half, never a signer of its own, and never
    // beside OpenBao: one custody per hybrid (ADR-0030, decision 3).
    if lookup(ENV_DEV_ML_DSA_KEY_FILE).is_some() && dev.is_none() {
        return Err(SignError::Config(format!(
            "{ENV_DEV_ML_DSA_KEY_FILE} needs {ENV_DEV_KEY_FILE}, and is never used with {ENV_ADDR}"
        )));
    }
    let or = |name: &str, default: &str| lookup(name).unwrap_or_else(|| default.to_string());
    match (dev, addr) {
        (None, None) => Ok(SignerChoice::None),
        (Some(_), Some(_)) => Err(SignError::Config(format!(
            "both {ENV_DEV_KEY_FILE} and {ENV_ADDR} are set; configure one signer"
        ))),
        (Some(key_file), None) => {
            let Some(ml_dsa_file) = lookup(ENV_DEV_ML_DSA_KEY_FILE) else {
                return Err(ed25519_alone(ENV_DEV_ML_DSA_KEY_FILE));
            };
            Ok(SignerChoice::Development {
                key_file: key_file.into(),
                key_id: or(ENV_DEV_KEY_ID, DEFAULT_DEV_KEY_ID),
                ml_dsa: (
                    ml_dsa_file.into(),
                    or(ENV_DEV_ML_DSA_KEY_ID, DEFAULT_DEV_ML_DSA_KEY_ID),
                ),
            })
        }
        (None, Some(addr)) => {
            if !addr.starts_with("https://") {
                return Err(SignError::Config(format!(
                    "{ENV_ADDR} must be https://, got {addr:?}"
                )));
            }
            let Some(ca_file) = lookup(ENV_CA_FILE) else {
                return Err(SignError::Config(format!(
                    "{ENV_CA_FILE} is required with {ENV_ADDR}"
                )));
            };
            let key_version = parse_key_version(ENV_KEY_VERSION, lookup(ENV_KEY_VERSION))?;
            let key = or(ENV_KEY, DEFAULT_KEY);
            let ml_dsa_version =
                parse_key_version(ENV_ML_DSA_KEY_VERSION, lookup(ENV_ML_DSA_KEY_VERSION))?;
            let Some(ml_dsa_name) = lookup(ENV_ML_DSA_KEY) else {
                return Err(ed25519_alone(ENV_ML_DSA_KEY));
            };
            if ml_dsa_name == key {
                return Err(SignError::Config(format!(
                    "{ENV_ML_DSA_KEY} names the Ed25519 key {key:?}: a hybrid needs two keys"
                )));
            }
            let ml_dsa = TransitKey {
                name: ml_dsa_name,
                version: ml_dsa_version,
            };
            Ok(SignerChoice::OpenBao(TransitConfig {
                key_version,
                ml_dsa,
                addr: addr.trim_end_matches('/').to_string(),
                ca_file: ca_file.into(),
                role: or(ENV_ROLE, DEFAULT_ROLE),
                key,
                auth_path: or(ENV_AUTH_PATH, DEFAULT_AUTH_PATH),
                token_file: or(ENV_TOKEN_FILE, DEFAULT_TOKEN_FILE).into(),
            }))
        }
    }
}

/// The refusal of a signer with no ML-DSA-65 key, naming the variable `missing` that supplies it.
/// A bundle signed by Ed25519 alone can be forged from the public key by a quantum attacker, and
/// consumers refuse it by default, so notaio does not start that way (ADR-0030, decision 7, step
/// 4).
fn ed25519_alone(missing: &str) -> SignError {
    SignError::Config(format!(
        "{missing} is required: notaio signs hybrid, Ed25519 and ML-DSA-65, never with an \
         Ed25519 key alone (ADR-0030)"
    ))
}

/// A key version from `env`: unset is None, anything but a whole number of 1 or more is refused.
fn parse_key_version(env: &str, value: Option<String>) -> Result<Option<u32>, SignError> {
    let Some(v) = value else {
        return Ok(None);
    };
    match v.trim().parse::<u32>() {
        Ok(n) if n >= 1 => Ok(Some(n)),
        _ => Err(SignError::Config(format!(
            "{env} must be a key version, 1 or more, got {v:?}"
        ))),
    }
}

/// The body of a transit sign request for `message`, naming `key_version` when one is pinned.
pub fn sign_request(message: &[u8], key_version: Option<u32>) -> Value {
    let mut body = json!({ "input": STANDARD.encode(message) });
    if let Some(v) = key_version {
        body["key_version"] = json!(v);
    }
    body
}

/// Refuses a signature made with any version but the pinned one: a bundle signed by a version
/// consumers may not trust yet is never published.
pub fn ensure_version(key: &str, key_id: &str, pinned: Option<u32>) -> Result<(), SignError> {
    ensure_version_of(key, key_id, pinned, ENV_KEY_VERSION)
}

/// [`ensure_version`] for a key whose pin is the variable `env`.
pub fn ensure_version_of(
    key: &str,
    key_id: &str,
    pinned: Option<u32>,
    env: &str,
) -> Result<(), SignError> {
    match pinned {
        Some(v) if key_id != format!("{key}:v{v}") => Err(SignError::Response(format!(
            "OpenBao signed with {key_id}, but {env} pins v{v}"
        ))),
        _ => Ok(()),
    }
}

/// A transit signature, `vault:v<N>:<base64>`, as the key id `<key>:v<N>` (ADR-0004, decision 3)
/// and the raw signature.
///
/// # Errors
/// `SignError::Response` for anything else, including a signature of the wrong length.
pub fn parse_signature(key: &str, raw: &str) -> Result<(String, Vec<u8>), SignError> {
    parse_signature_of(key, raw, ED25519_SIGNATURE_LEN)
}

/// [`parse_signature`] for a key whose signatures are `len` bytes: 3309 for `mldsa-65`.
///
/// # Errors
/// As [`parse_signature`].
pub fn parse_signature_of(
    key: &str,
    raw: &str,
    len: usize,
) -> Result<(String, Vec<u8>), SignError> {
    let bad = |why: &str| SignError::Response(format!("transit signature {why}"));
    let rest = raw
        .strip_prefix("vault:v")
        .ok_or_else(|| bad("lacks the vault:v<N>: prefix"))?;
    let (version, b64) = rest.split_once(':').ok_or_else(|| bad("lacks a version"))?;
    let version: u32 = version.parse().map_err(|_| bad("has a bad version"))?;
    let sig = STANDARD.decode(b64).map_err(|_| bad("is not base64"))?;
    if sig.len() != len {
        return Err(bad(&format!("is {} bytes, not {len}", sig.len())));
    }
    Ok((format!("{key}:v{version}"), sig))
}

/// The client token and its lease in seconds, from a Kubernetes auth login response.
///
/// # Errors
/// `SignError::Response` for a response without a token.
pub fn parse_login(body: &[u8]) -> Result<(String, u64), SignError> {
    #[derive(Deserialize)]
    struct Login {
        auth: Option<Auth>,
    }
    #[derive(Deserialize)]
    struct Auth {
        client_token: String,
        lease_duration: u64,
    }
    let login: Login =
        serde_json::from_slice(body).map_err(|e| SignError::Response(format!("login: {e}")))?;
    match login.auth {
        Some(a) if !a.client_token.is_empty() => Ok((a.client_token, a.lease_duration)),
        _ => Err(SignError::Response("login returned no token".into())),
    }
}

/// One transit key to sign with: its name, pinned version, signature length and the variable that
/// pins it, for the error.
struct KeyToSign<'a> {
    name: &'a str,
    version: Option<u32>,
    signature_len: usize,
    version_env: &'static str,
}

struct Token {
    value: String,
    refresh_at: Instant,
}

/// Signs through OpenBao transit.
pub struct TransitSigner {
    cfg: TransitConfig,
    /// The CA from `cfg.ca_file`, kept for the startup TLS probe.
    roots: rustls::RootCertStore,
    http: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
    token: Mutex<Option<Token>>,
}

impl TransitSigner {
    /// A signer for `cfg`. TLS 1.3 only, and only `cfg.ca_file` is trusted.
    ///
    /// # Errors
    /// `SignError::Config` when the CA file cannot be read or holds no certificate.
    pub fn new(cfg: TransitConfig) -> Result<Self, SignError> {
        let ca = cfg.ca_file.display().to_string();
        let config = |why: String| SignError::Config(why);
        let pem = std::fs::read(&cfg.ca_file).map_err(|e| config(format!("{ca}: {e}")))?;
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let cert = cert.map_err(|e| config(format!("{ca}: {e}")))?;
            roots.add(cert).map_err(|e| config(format!("{ca}: {e}")))?;
        }
        if roots.is_empty() {
            return Err(config(format!("{ca}: no certificate")));
        }
        // The process provider: aws-lc-rs, X25519MLKEM768 first (ADR-0031).
        let tls = rustls::ClientConfig::builder_with_provider(crate::tls::current())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| config(e.to_string()))?
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_http1()
            .build();
        Ok(TransitSigner {
            cfg,
            roots,
            http: Client::builder(TokioExecutor::new()).build(https),
            token: Mutex::new(None),
        })
    }

    /// The key exchange group OpenBao negotiates with the controller's provider, for the startup
    /// log (ADR-0031, decision 2).
    ///
    /// # Errors
    /// As [`crate::tls::probe_uri`], and `TlsError::Config` for an address that is not a URI.
    pub async fn probe_tls(&self) -> Result<rustls::NamedGroup, crate::tls::TlsError> {
        let uri: http::Uri = self
            .cfg
            .addr
            .parse()
            .map_err(|e: http::uri::InvalidUri| crate::tls::TlsError::Config(e.to_string()))?;
        crate::tls::probe_uri(&uri, None, self.roots.clone(), crate::tls::current()).await
    }

    /// The transit key this signer uses.
    pub fn key(&self) -> &str {
        &self.cfg.key
    }

    /// The pinned key version, or None for the latest.
    pub fn key_version(&self) -> Option<u32> {
        self.cfg.key_version
    }

    /// The key id and the raw ed25519 signature of `message`. Retries an unreachable, sealed or
    /// overloaded OpenBao with backoff, and logs in again once if the token is refused.
    ///
    /// # Errors
    /// The last `SignError` when every attempt fails. Nothing is ever signed any other way.
    pub async fn sign(&self, message: &[u8]) -> Result<(String, Vec<u8>), SignError> {
        let key = KeyToSign {
            name: &self.cfg.key,
            version: self.cfg.key_version,
            signature_len: ED25519_SIGNATURE_LEN,
            version_env: ENV_KEY_VERSION,
        };
        self.sign_with(&key, message).await
    }

    /// The `mldsa-65` key's id and signature of `message`, the second half of the hybrid
    /// (ADR-0030). Retries, re-logs in and refuses an unpinned version as
    /// [`TransitSigner::sign`] does.
    ///
    /// # Errors
    /// As [`TransitSigner::sign`].
    pub async fn sign_ml_dsa(&self, message: &[u8]) -> Result<(String, Vec<u8>), SignError> {
        let ml = &self.cfg.ml_dsa;
        let key = KeyToSign {
            name: &ml.name,
            version: ml.version,
            signature_len: sandboxpolicy_bundle::ML_DSA_65_SIGNATURE_LEN,
            version_env: ENV_ML_DSA_KEY_VERSION,
        };
        self.sign_with(&key, message).await
    }

    /// The ML-DSA-65 transit key.
    pub fn ml_dsa_key(&self) -> &TransitKey {
        &self.cfg.ml_dsa
    }

    async fn sign_with(
        &self,
        key: &KeyToSign<'_>,
        message: &[u8],
    ) -> Result<(String, Vec<u8>), SignError> {
        let mut backoff = FIRST_BACKOFF;
        let mut fresh_login = false;
        let mut attempt = 1;
        loop {
            match self.sign_once(key, message, fresh_login).await {
                Ok(signed) => return Ok(signed),
                // The token may have expired or been revoked early: log in again, once.
                Err(SignError::Forbidden) if !fresh_login => fresh_login = true,
                Err(e) if e.retryable() && attempt < MAX_ATTEMPTS => {
                    // Inside the caller's span, which names the object (ADR-0040).
                    tracing::warn!(error = %e, attempt, key = key.name, "OpenBao signing failed, retrying");
                    tokio::time::sleep(backoff).await;
                    backoff *= 2;
                    attempt += 1;
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn sign_once(
        &self,
        key: &KeyToSign<'_>,
        message: &[u8],
        fresh_login: bool,
    ) -> Result<(String, Vec<u8>), SignError> {
        #[derive(Deserialize)]
        struct Signed {
            data: SignedData,
        }
        #[derive(Deserialize)]
        struct SignedData {
            signature: String,
        }
        let token = self.token(fresh_login).await?;
        let path = format!("transit/sign/{}", key.name);
        let body = sign_request(message, key.version);
        let (status, bytes) = self.post(&path, Some(&token), &body).await?;
        if status == StatusCode::FORBIDDEN {
            return Err(SignError::Forbidden);
        }
        if !status.is_success() {
            return Err(status_error(status, &bytes));
        }
        let signed: Signed = serde_json::from_slice(&bytes)
            .map_err(|e| SignError::Response(format!("sign: {e}")))?;
        let (key_id, sig) =
            parse_signature_of(key.name, &signed.data.signature, key.signature_len)?;
        ensure_version_of(key.name, &key_id, key.version, key.version_env)?;
        Ok((key_id, sig))
    }

    /// A client token, from the cache unless it is due for refresh or `fresh` is set.
    async fn token(&self, fresh: bool) -> Result<String, SignError> {
        let mut cached = self.token.lock().await;
        if let Some(t) = cached
            .as_ref()
            .filter(|t| !fresh && Instant::now() < t.refresh_at)
        {
            return Ok(t.value.clone());
        }
        let t = self.login().await?;
        let value = t.value.clone();
        *cached = Some(t);
        Ok(value)
    }

    async fn login(&self) -> Result<Token, SignError> {
        // Read every time: the kubelet rotates the projected token.
        let jwt = tokio::fs::read_to_string(&self.cfg.token_file)
            .await
            .map_err(|e| SignError::Config(format!("{}: {e}", self.cfg.token_file.display())))?;
        let path = format!("auth/{}/login", self.cfg.auth_path);
        let body = json!({ "role": self.cfg.role, "jwt": jwt.trim() });
        let (status, bytes) = self.post(&path, None, &body).await?;
        if !status.is_success() {
            return Err(status_error(status, &bytes));
        }
        let (value, lease) = parse_login(&bytes)?;
        let refresh_in = Duration::from_secs(lease * REFRESH_NUMERATOR / REFRESH_DENOMINATOR);
        Ok(Token {
            value,
            refresh_at: Instant::now() + refresh_in,
        })
    }

    async fn post(
        &self,
        path: &str,
        token: Option<&str>,
        body: &Value,
    ) -> Result<(StatusCode, Bytes), SignError> {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri(format!("{}/v1/{path}", self.cfg.addr))
            .header(http::header::CONTENT_TYPE, "application/json");
        if let Some(t) = token {
            req = req.header("X-Vault-Token", t);
        }
        let payload = serde_json::to_vec(body).map_err(|e| SignError::Response(e.to_string()))?;
        let req = req
            .body(Full::new(Bytes::from(payload)))
            .map_err(|e| SignError::Config(e.to_string()))?;
        // The whole exchange, body included, is bounded in time and the body in size: the future
        // of `request` resolves at the response head, so a body that never ends would otherwise
        // stall the reconcile (and, during a login, every other signature behind the token lock).
        let exchange = async {
            let resp = self
                .http
                .request(req)
                .await
                .map_err(|e| SignError::Transport(e.to_string()))?;
            let status = resp.status();
            let bytes = Limited::new(resp.into_body(), MAX_RESPONSE_BYTES)
                .collect()
                .await
                .map_err(|e| SignError::Transport(format!("reading the response: {e}")))?
                .to_bytes();
            Ok::<_, SignError>((status, bytes))
        };
        let (status, bytes) = tokio::time::timeout(REQUEST_TIMEOUT, exchange)
            .await
            .map_err(|_| SignError::Transport(format!("no answer within {REQUEST_TIMEOUT:?}")))??;
        Ok((status, bytes))
    }
}

/// A non-2xx answer. The body is OpenBao's error list, never a secret.
fn status_error(status: StatusCode, body: &[u8]) -> SignError {
    SignError::Status {
        status: status.as_u16(),
        body: String::from_utf8_lossy(body).trim().to_string(),
    }
}

#[cfg(test)]
#[path = "openbao_tests.rs"]
mod openbao_tests;
