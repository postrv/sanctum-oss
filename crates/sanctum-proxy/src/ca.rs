//! Certificate Authority (CA) management for MITM TLS interception.
//!
//! Generates and loads a local CA certificate used by the proxy to issue
//! per-site TLS certificates on the fly.
//!
//! # Security properties
//!
//! - The CA private key is zeroized in memory on drop and redacted in `Debug`.
//! - Private keys are written with `sanctum_types::fs_safety::write_private_file`
//!   (0o600 + `O_NOFOLLOW` on Unix, current-user ACLs on Windows).
//! - `load_ca()` verifies non-symlink and owner-only permissions on the key file,
//!   and preserves the original CA certificate DER/PEM bytes without re-self-signing.
//! - Generated CAs enforce X.509 **Name Constraints** restricting permitted DNS
//!   subtrees to known + configured LLM API domains, plus `pathLenConstraint = 0`.
//! - Site certificates have exact 24-hour timestamps (no midnight truncation) and
//!   a single deduplicated SAN.

use std::fmt;
use std::path::Path;
use std::time::{Duration, SystemTime};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa,
    KeyPair, KeyUsagePurpose, NameConstraints,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use zeroize::Zeroize;

use crate::error::ProxyError;
use crate::provider::normalize_hostname;

/// A loaded CA identity (certificate + private key).
///
/// Sensitive private key fields are redacted in [`fmt::Debug`] and zeroized on [`Drop`].
#[derive(Clone)]
pub struct CaIdentity {
    /// The CA certificate in DER format.
    pub cert_der: CertificateDer<'static>,
    /// The CA key DER bytes (zeroized on drop).
    pub key_der_bytes: Vec<u8>,
    /// The CA certificate in PEM format.
    pub cert_pem: String,
    /// The CA key in PEM format (zeroized on drop).
    pub key_pem: String,
}

impl fmt::Debug for CaIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaIdentity")
            .field("cert_der_len", &self.cert_der.len())
            .field("cert_pem_len", &self.cert_pem.len())
            .field("key_der_bytes", &"[REDACTED]")
            .field("key_pem", &"[REDACTED]")
            .finish()
    }
}

impl Drop for CaIdentity {
    fn drop(&mut self) {
        self.key_der_bytes.zeroize();
        self.key_pem.zeroize();
    }
}

impl CaIdentity {
    /// Get the private key as a `PrivateKeyDer`.
    #[must_use]
    pub fn private_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der_bytes.clone()))
    }
}

/// Maximum allowed domain label length (RFC 1035).
const MAX_DOMAIN_LABEL_LEN: usize = 63;
/// Maximum allowed total domain length (RFC 1035).
const MAX_DOMAIN_LEN: usize = 253;

/// Site certificate validity in seconds (exact 24 hours).
pub const SITE_CERT_VALIDITY_SECS: u64 = 24 * 60 * 60;

/// Small backdate skew applied to `not_before` (5 minutes) to tolerate minor clock skew.
const CLOCK_SKEW_SECS: u64 = 5 * 60;

/// Default DNS subtrees permitted by Sanctum CA X.509 Name Constraints.
///
/// Restricting the CA to known LLM API domains ensures that even if the local CA
/// private key were ever compromised, it cannot be used to MITM banking, email,
/// or unrelated websites.
pub const DEFAULT_PERMITTED_DNS_SUBTREES: &[&str] = &[
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com",
    "api.mistral.ai",
    "api.groq.com",
    "api.cohere.com",
    "api.deepseek.com",
    "api.x.ai",
    "openrouter.ai",
    "openai.azure.com",
    "bedrock-runtime.us-east-1.amazonaws.com",
    "bedrock-runtime.us-west-2.amazonaws.com",
    "bedrock-runtime.eu-west-1.amazonaws.com",
    "bedrock-runtime.eu-central-1.amazonaws.com",
    "bedrock-runtime.ap-northeast-1.amazonaws.com",
    "bedrock-runtime.ap-southeast-1.amazonaws.com",
];

// Regional model endpoints listed at https://cloud.google.com/vertex-ai/generative-ai/docs/learn/locations.
// Additional regions can be explicitly configured in proxy.custom_hosts.
const VERTEX_REGIONS: &[&str] = &[
    "us",
    "eu",
    "us-central1",
    "us-east1",
    "us-east4",
    "us-east5",
    "us-south1",
    "us-west1",
    "us-west4",
    "northamerica-northeast1",
    "southamerica-east1",
    "europe-west1",
    "europe-west2",
    "europe-west3",
    "europe-west4",
    "europe-west6",
    "europe-west8",
    "europe-west9",
    "europe-north1",
    "europe-central2",
    "europe-southwest1",
    "asia-south1",
    "asia-southeast1",
    "asia-east1",
    "asia-east2",
    "asia-northeast1",
    "asia-northeast3",
    "australia-southeast1",
    "me-central1",
    "me-central2",
    "me-west1",
];

/// Generate a new CA certificate and private key with X.509 Name Constraints
/// restricting signing to built-in LLM API domains.
///
/// # Errors
///
/// Returns `ProxyError::CaGeneration` if certificate generation fails.
pub fn generate_ca(validity_days: u32) -> Result<CaIdentity, ProxyError> {
    generate_ca_with_domains(validity_days, &[])
}

/// Generate a new CA certificate and private key with X.509 Name Constraints
/// permitting built-in LLM API domains plus any additional configured domains
/// (e.g. from `ProxyConfig.custom_hosts`).
///
/// # Errors
///
/// Returns `ProxyError::CaGeneration` if certificate generation fails or an
/// extra domain is syntactically invalid.
pub fn generate_ca_with_domains(
    validity_days: u32,
    extra_domains: &[String],
) -> Result<CaIdentity, ProxyError> {
    let key_pair = KeyPair::generate().map_err(|e| ProxyError::CaGeneration {
        reason: format!("failed to generate CA key pair: {e}"),
    })?;

    let now = SystemTime::now();
    let not_before = now
        .checked_sub(Duration::from_secs(CLOCK_SKEW_SECS))
        .unwrap_or(now);
    let validity_secs = u64::from(validity_days).saturating_mul(86_400);
    let not_after = now
        .checked_add(Duration::from_secs(validity_secs))
        .unwrap_or(now);

    let mut permitted_subtrees: Vec<GeneralSubtree> = DEFAULT_PERMITTED_DNS_SUBTREES
        .iter()
        .map(|d| GeneralSubtree::DnsName((*d).to_owned()))
        .collect();

    // A DNS subtree cannot express "<region>-aiplatform" within a DNS label.
    // Include individual endpoints so the CA does not also cover unrelated Google APIs.
    for region in VERTEX_REGIONS {
        permitted_subtrees.push(GeneralSubtree::DnsName(format!(
            "{region}-aiplatform.googleapis.com"
        )));
    }

    for raw in extra_domains {
        let stripped = raw.trim().trim_start_matches("*.");
        let normalized = normalize_hostname(stripped);
        validate_domain(&normalized)?;
        let subtree = GeneralSubtree::DnsName(normalized);
        if !permitted_subtrees.contains(&subtree) {
            permitted_subtrees.push(subtree);
        }
    }

    let mut params = CertificateParams::default();
    // Constrained(0): leaf certificates only; prevents signing intermediate CAs.
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params
        .distinguished_name
        .push(DnType::CommonName, "Sanctum Proxy CA");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Sanctum");
    params.not_before = not_before.into();
    params.not_after = not_after.into();
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.name_constraints = Some(NameConstraints {
        permitted_subtrees,
        excluded_subtrees: Vec::new(),
    });

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| ProxyError::CaGeneration {
            reason: format!("failed to self-sign CA certificate: {e}"),
        })?;

    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der_bytes = key_pair.serialize_der();

    Ok(CaIdentity {
        cert_der,
        key_der_bytes,
        cert_pem,
        key_pem,
    })
}

/// Write the CA certificate and key to files.
///
/// The private key file is written via `sanctum_types::fs_safety::write_private_file`
/// with 0o600 permissions, `O_NOFOLLOW` symlink rejection, and Windows current-user ACLs.
///
/// # Errors
///
/// Returns `ProxyError::CaKeyFile` if file operations fail.
pub fn write_ca_files(
    ca: &CaIdentity,
    cert_path: &Path,
    key_path: &Path,
) -> Result<(), ProxyError> {
    if let Some(parent) = cert_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| ProxyError::CaKeyFile { source: e })?;
        }
    }
    if let Some(parent) = key_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| ProxyError::CaKeyFile { source: e })?;
            let _ = sanctum_types::fs_safety::ensure_secure_dir(parent);
        }
    }

    // Reject symlink at cert_path before writing.
    if let Ok(meta) = std::fs::symlink_metadata(cert_path) {
        if meta.file_type().is_symlink() {
            return Err(ProxyError::CaKeyFile {
                source: std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "refusing symlink at CA certificate path",
                ),
            });
        }
    }

    // Write the certificate (not secret).
    sanctum_types::fs_safety::write_private_file(cert_path, ca.cert_pem.as_bytes(), 0o600)
        .map_err(|e| ProxyError::CaKeyFile { source: e })?;

    // Write the private key with strict owner-only permissions and O_NOFOLLOW.
    sanctum_types::fs_safety::write_private_file(key_path, ca.key_pem.as_bytes(), 0o600)
        .map_err(|e| ProxyError::CaKeyFile { source: e })?;

    Ok(())
}

/// Check permissions on the opened file and read from the same descriptor.
fn read_ca_file(path: &Path, require_private_mode: bool) -> Result<String, ProxyError> {
    use std::io::Read;
    const MAX_PEM_BYTES: u64 = 1024 * 1024;
    let file = sanctum_types::fs_safety::open_regular_file(path)
        .map_err(|source| ProxyError::CaKeyFile { source })?;
    #[cfg(unix)]
    if require_private_mode {
        use std::os::unix::fs::PermissionsExt;
        let mode = file
            .metadata()
            .map_err(|source| ProxyError::CaKeyFile { source })?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            return Err(ProxyError::CaKeyFile {
                source: std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "CA private key {} has overly permissive mode {mode:04o} (must be 0600 or stricter)",
                        path.display()
                    ),
                ),
            });
        }
    }

    #[cfg(not(unix))]
    let _ = require_private_mode;

    let mut data = String::new();
    file.take(MAX_PEM_BYTES + 1)
        .read_to_string(&mut data)
        .map_err(|source| ProxyError::CaKeyFile { source })?;
    if data.len() as u64 > MAX_PEM_BYTES {
        data.zeroize();
        return Err(ProxyError::CaKeyFile {
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, "oversized CA PEM file"),
        });
    }
    Ok(data)
}

/// Load a CA identity from PEM files on disk, preserving the original certificate
/// DER/PEM bytes without re-self-signing.
///
/// # Security
///
/// Rejects symlinks for both certificate and key files, and on Unix refuses
/// private keys readable by group or other (`mode & 0o077 != 0`).
///
/// # Errors
///
/// Returns `ProxyError::CaKeyFile` if files cannot be read or fail security checks.
/// Returns `ProxyError::CaGeneration` if PEM parsing fails or the certificate is not a CA.
pub fn load_ca(cert_path: &Path, key_path: &Path) -> Result<CaIdentity, ProxyError> {
    let cert_pem = read_ca_file(cert_path, false)?;
    let key_pem = read_ca_file(key_path, true)?;

    // Parse exact DER directly from PEM so the original serial number, signature,
    // and Name Constraints extensions are preserved bit-for-bit.
    let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(|e| {
        ProxyError::CaGeneration {
            reason: format!("failed to parse CA certificate PEM: {e}"),
        }
    })?;

    // Validate CA BasicConstraints using rcgen's x509-parser integration.
    let cert_params =
        CertificateParams::from_ca_cert_der(&cert_der).map_err(|e| ProxyError::CaGeneration {
            reason: format!("failed to parse CA certificate DER: {e}"),
        })?;

    if !matches!(cert_params.is_ca, IsCa::Ca(_)) {
        return Err(ProxyError::CaGeneration {
            reason: "loaded certificate is not a CA certificate".to_string(),
        });
    }

    if !matches!(
        cert_params.is_ca,
        IsCa::Ca(BasicConstraints::Constrained(0))
    ) || cert_params
        .name_constraints
        .as_ref()
        .is_none_or(|c| c.permitted_subtrees.is_empty())
    {
        return Err(ProxyError::CaGeneration { reason: "CA requires DNS name constraints and a zero path length; untrust and rotate the old CA".to_owned() });
    }

    // Parse and validate the private key from PEM.
    let key_pair = KeyPair::from_pem(&key_pem).map_err(|e| ProxyError::CaGeneration {
        reason: format!("failed to parse CA key PEM: {e}"),
    })?;
    let key_der_bytes = key_pair.serialize_der();

    rustls::sign::CertifiedKey::from_der(
        vec![cert_der.clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der_bytes.clone())),
        &rustls::crypto::aws_lc_rs::default_provider(),
    )
    .map_err(|e| ProxyError::CaGeneration {
        reason: format!("CA certificate and key mismatch: {e}"),
    })?;

    Ok(CaIdentity {
        cert_der,
        key_der_bytes,
        cert_pem,
        key_pem,
    })
}

/// Default CA key file path within the Sanctum data directory.
#[must_use]
pub fn default_key_path(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("ca").join("sanctum-ca.key")
}

/// Default CA certificate file path within the Sanctum data directory.
#[must_use]
pub fn default_cert_path(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("ca").join("sanctum-ca.pem")
}

/// Validate that a domain name is syntactically valid (RFC 1035).
fn validate_domain(domain: &str) -> Result<(), ProxyError> {
    if domain.is_empty() {
        return Err(ProxyError::CaGeneration {
            reason: "domain name is empty".to_string(),
        });
    }

    if domain.len() > MAX_DOMAIN_LEN {
        return Err(ProxyError::CaGeneration {
            reason: format!(
                "domain name too long ({} chars, max {MAX_DOMAIN_LEN})",
                domain.len()
            ),
        });
    }

    for label in domain.split('.') {
        if label.is_empty() {
            return Err(ProxyError::CaGeneration {
                reason: format!("domain '{domain}' has empty label"),
            });
        }
        if label.len() > MAX_DOMAIN_LABEL_LEN {
            return Err(ProxyError::CaGeneration {
                reason: format!(
                    "domain label '{label}' too long ({} chars, max {MAX_DOMAIN_LABEL_LEN})",
                    label.len()
                ),
            });
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(ProxyError::CaGeneration {
                reason: format!("domain label '{label}' has leading or trailing hyphen"),
            });
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(ProxyError::CaGeneration {
                reason: format!("domain label '{label}' contains invalid characters"),
            });
        }
    }

    Ok(())
}

/// Generate a site certificate signed by the CA for MITM interception.
///
/// The certificate is valid for an exact 24-hour window (`now - 5m` to `now + 24h`)
/// and includes:
/// - `KeyUsage: DigitalSignature`
/// - `ExtendedKeyUsage: ServerAuth`
/// - Exactly one SAN matching the normalized domain name (no duplicates)
///
/// # Errors
///
/// Returns `ProxyError::CaGeneration` if certificate generation fails or
/// the domain format is invalid.
pub fn generate_site_cert(
    ca: &CaIdentity,
    domain: &str,
) -> Result<(CertificateDer<'static>, Vec<u8>), ProxyError> {
    let normalized = normalize_hostname(domain);
    validate_domain(&normalized)?;

    let site_key = KeyPair::generate().map_err(|e| ProxyError::CaGeneration {
        reason: format!("failed to generate site key pair: {e}"),
    })?;

    let now = SystemTime::now();
    let not_before = now
        .checked_sub(Duration::from_secs(CLOCK_SKEW_SECS))
        .unwrap_or(now);
    let not_after = now
        .checked_add(Duration::from_secs(SITE_CERT_VALIDITY_SECS))
        .unwrap_or(now);

    // CertificateParams::new already populates `subject_alt_names` with the domain;
    // do NOT push a duplicate SAN entry.
    let mut params =
        CertificateParams::new(vec![normalized.clone()]).map_err(|e| ProxyError::CaGeneration {
            reason: format!("failed to create site cert params: {e}"),
        })?;

    params
        .distinguished_name
        .push(DnType::CommonName, normalized);
    params.not_before = not_before.into();
    params.not_after = not_after.into();
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let ca_key = KeyPair::from_pem(&ca.key_pem).map_err(|e| ProxyError::CaGeneration {
        reason: format!("failed to parse CA key for signing: {e}"),
    })?;

    let ca_cert_params = CertificateParams::from_ca_cert_der(&ca.cert_der).map_err(|e| {
        ProxyError::CaGeneration {
            reason: format!("failed to parse CA cert DER for signing: {e}"),
        }
    })?;

    let ca_cert = ca_cert_params
        .self_signed(&ca_key)
        .map_err(|e| ProxyError::CaGeneration {
            reason: format!("failed to reconstruct CA issuer for signing: {e}"),
        })?;

    let site_cert = params
        .signed_by(&site_key, &ca_cert, &ca_key)
        .map_err(|e| ProxyError::CaGeneration {
            reason: format!("failed to sign site certificate: {e}"),
        })?;

    let cert_der = CertificateDer::from(site_cert.der().to_vec());
    let key_der_bytes = site_key.serialize_der();

    Ok((cert_der, key_der_bytes))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_ca_produces_valid_cert() {
        let ca = generate_ca(365).expect("CA generation should succeed");
        assert!(!ca.cert_pem.is_empty());
        assert!(!ca.key_pem.is_empty());
        assert!(!ca.cert_der.is_empty());
        assert!(ca.cert_pem.contains("BEGIN CERTIFICATE"));
    }

    #[test]
    fn test_ca_identity_debug_redacts_private_key() {
        let ca = generate_ca(365).expect("CA generation");
        let debug_str = format!("{ca:?}");
        assert!(debug_str.contains("[REDACTED]"));
        assert!(
            !debug_str.contains("PRIVATE KEY"),
            "Debug output must never expose private key PEM: {debug_str}"
        );
        assert!(
            !debug_str.contains(&ca.key_pem),
            "Debug output must not contain key_pem"
        );
    }

    #[test]
    fn test_write_and_load_ca_preserves_exact_der() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_path = dir.path().join("ca.crt");
        let key_path = dir.path().join("ca.key");

        let original = generate_ca(365).expect("generate");
        write_ca_files(&original, &cert_path, &key_path).expect("write");

        let loaded = load_ca(&cert_path, &key_path).expect("load");

        assert_eq!(original.cert_pem, loaded.cert_pem);
        assert_eq!(original.key_pem, loaded.key_pem);
        assert_eq!(
            original.cert_der.as_ref(),
            loaded.cert_der.as_ref(),
            "load_ca must preserve original CA cert DER bit-for-bit without re-self-signing"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_key_file_permissions_atomic_and_load_rejects_world_readable() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let dir = tempfile::tempdir().expect("tempdir");
        let cert_path = dir.path().join("ca.crt");
        let key_path = dir.path().join("ca.key");

        let ca = generate_ca(365).expect("generate");
        write_ca_files(&ca, &cert_path, &key_path).expect("write");

        let metadata = std::fs::metadata(&key_path).expect("metadata");
        let mode = metadata.mode() & 0o777;
        assert_eq!(mode, 0o600, "key file should have 0o600 permissions");

        // Widening key permissions must cause load_ca to fail closed.
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let res = load_ca(&cert_path, &key_path);
        assert!(
            res.is_err(),
            "load_ca must reject group/world-readable private key"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_load_ca_rejects_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_path = dir.path().join("ca.crt");
        let real_key = dir.path().join("real.key");
        let link_key = dir.path().join("link.key");

        let ca = generate_ca(365).expect("generate");
        write_ca_files(&ca, &cert_path, &real_key).expect("write");
        std::os::unix::fs::symlink(&real_key, &link_key).expect("symlink");

        let res = load_ca(&cert_path, &link_key);
        assert!(res.is_err(), "load_ca must reject symlinked key file");
    }

    #[test]
    fn test_generate_ca_name_constraints_restrict_signing() {
        use rustls::client::danger::ServerCertVerifier;
        use rustls::pki_types::{ServerName, UnixTime};
        use std::sync::Arc;

        let ca = generate_ca(365).expect("CA generation");

        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(ca.cert_der.clone()).expect("add CA root");

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(root_store),
            provider,
        )
        .build()
        .expect("build webpki verifier");

        let now = UnixTime::now();

        // Allowed LLM domain MUST verify successfully against the Name-Constrained CA.
        let (openai_cert, _) = generate_site_cert(&ca, "api.openai.com").expect("openai cert");
        let openai_name = ServerName::try_from("api.openai.com").expect("server name");
        let verified_ok = verifier.verify_server_cert(&openai_cert, &[], &openai_name, &[], now);
        assert!(
            verified_ok.is_ok(),
            "api.openai.com cert should verify against Sanctum CA: {verified_ok:?}"
        );

        for (host, expected) in [
            ("us-central1-aiplatform.googleapis.com", true),
            ("storage.googleapis.com", false),
        ] {
            let (leaf, _) = generate_site_cert(&ca, host).expect("site cert");
            let name = ServerName::try_from(host).expect("server name");
            assert_eq!(
                verifier
                    .verify_server_cert(&leaf, &[], &name, &[], now)
                    .is_ok(),
                expected
            );
        }

        // Unrelated banking domain MUST be rejected by X.509 Name Constraints!
        let (bank_cert, _) = generate_site_cert(&ca, "evil-bank.example").expect("bank cert");
        let bank_name = ServerName::try_from("evil-bank.example").expect("server name");
        let verified_bank = verifier.verify_server_cert(&bank_cert, &[], &bank_name, &[], now);
        assert!(
            verified_bank.is_err(),
            "non-LLM domain MUST be rejected by CA Name Constraints"
        );
    }

    #[test]
    fn test_generate_site_cert_valid_domain_and_no_duplicate_sans() {
        let ca = generate_ca(365).expect("CA generation");
        let (cert_der, key_der_bytes) =
            generate_site_cert(&ca, "api.openai.com").expect("site cert");
        assert!(!cert_der.is_empty());
        assert!(!key_der_bytes.is_empty());

        // Count occurrences of "api.openai.com" inside DER (CN + 1 SAN = 2, NOT 3).
        let needle = b"api.openai.com";
        let occurrences = cert_der
            .as_ref()
            .windows(needle.len())
            .filter(|w| *w == needle)
            .count();
        assert_eq!(
            occurrences, 2,
            "site cert should have 1 CN + 1 SAN (no duplicate SAN)"
        );
    }

    #[test]
    fn test_generate_site_cert_empty_domain_rejected() {
        let ca = generate_ca(365).expect("CA generation");
        let err = generate_site_cert(&ca, "").unwrap_err();
        assert!(err.to_string().contains("empty"));
    }

    #[test]
    fn test_generate_site_cert_invalid_domain_rejected() {
        let ca = generate_ca(365).expect("CA generation");
        assert!(generate_site_cert(&ca, "-bad.com").is_err());
        assert!(generate_site_cert(&ca, "bad-.com").is_err());
        assert!(generate_site_cert(&ca, "bad domain.com").is_err());
        assert!(generate_site_cert(&ca, "bad..com").is_err());
    }

    #[test]
    fn test_generate_site_cert_long_domain_rejected() {
        let ca = generate_ca(365).expect("CA generation");
        let domain = format!("{}.com", "a".repeat(64));
        assert!(generate_site_cert(&ca, &domain).is_err());
    }

    #[test]
    fn test_validate_domain() {
        assert!(validate_domain("example.com").is_ok());
        assert!(validate_domain("api.openai.com").is_ok());
        assert!(validate_domain("sub-domain.example.org").is_ok());
        assert!(validate_domain("").is_err());
        assert!(validate_domain("-bad.com").is_err());
        assert!(validate_domain("bad-.com").is_err());
        assert!(validate_domain("bad..com").is_err());
        assert!(validate_domain("bad domain.com").is_err());
    }

    #[test]
    fn test_default_paths() {
        let data_dir = Path::new("/tmp/sanctum-test");
        assert!(default_key_path(data_dir).ends_with("ca/sanctum-ca.key"));
        assert!(default_cert_path(data_dir).ends_with("ca/sanctum-ca.pem"));
    }

    #[test]
    fn test_load_nonexistent_key_returns_error() {
        let result = load_ca(
            Path::new("/nonexistent/ca.pem"),
            Path::new("/nonexistent/ca.key"),
        );
        assert!(matches!(result.unwrap_err(), ProxyError::CaKeyFile { .. }));
    }

    #[test]
    fn test_save_creates_parent_directories() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("nested").join("deep").join("ca.key");
        let cert_path = dir.path().join("nested").join("deep").join("ca.pem");

        let ca = generate_ca(365).expect("generate CA");
        assert!(write_ca_files(&ca, &cert_path, &key_path).is_ok());
        assert!(key_path.exists());
        assert!(cert_path.exists());
    }
}
