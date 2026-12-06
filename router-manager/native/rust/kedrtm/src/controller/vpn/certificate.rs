mod der;

use super::owner;
use crate::{catalog::storage, policy, transport::profiles::invalid};
use base64::{Engine, engine::general_purpose::STANDARD};
use rustls::{
    RootCertStore,
    client::{verify_server_cert_signed_by_trust_anchor, verify_server_name},
    crypto::ring::default_provider,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
    server::ParsedCertificate,
    sign::CertifiedKey,
};
use serde::Deserialize;
use std::{
    fs,
    io::{self, Write},
    os::{fd::AsRawFd, unix::fs::PermissionsExt},
    path::Path,
};

const BUNDLE: &str = "tls.pem";
const MAX_BUNDLE: u64 = 32 << 10;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Upload {
    pub domain: String,
    pub port: Option<u16>,
    certificate: Input,
    chain: Option<Input>,
    key: Input,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Input {
    Text(String),
    Binary { der: String },
}

fn pem_certificates(pem: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid("Invalid PEM certificate chain"))
}

fn decode(text: &str) -> io::Result<Vec<u8>> {
    STANDARD.decode(text).map_err(|_| invalid("Invalid Base64 certificate or key"))
}

fn der_certificates(bytes: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    der::certificates(bytes).ok_or_else(|| invalid("Invalid DER or PKCS#7 certificate file"))
}

impl Input {
    fn certificates(self) -> io::Result<Vec<CertificateDer<'static>>> {
        match self {
            Self::Binary { der } => der_certificates(&decode(&der)?),
            Self::Text(text) => {
                if let Some((_, tail)) = text.split_once("-----BEGIN PKCS7-----") {
                    let (body, _) = tail.split_once("-----END PKCS7-----")
                        .ok_or_else(|| invalid("Invalid PEM PKCS#7 certificate file"))?;
                    return der_certificates(&decode(&body.split_ascii_whitespace().collect::<String>())?);
                }
                pem_certificates(text.as_bytes())
            }
        }
    }

    fn key(self) -> io::Result<PrivateKeyDer<'static>> {
        match self {
            Self::Binary { der } => PrivateKeyDer::try_from(decode(&der)?)
                .map_err(|_| invalid("Invalid DER private key")),
            Self::Text(text) => PrivateKeyDer::from_pem_slice(text.as_bytes())
                .map_err(|_| invalid("Enter a private key without a passphrase")),
        }
    }
}

pub(super) fn installed(root: &Path) -> bool {
    root.join(BUNDLE).is_file()
        || root.join("certificate.pem").is_file() && root.join("key.pem").is_file()
}

fn validate(certs: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>, domain: &str) -> io::Result<()> {
    let Some((leaf, intermediates)) = certs.split_first() else {
        return Err(invalid("Missing PEM certificate"));
    };
    let provider = default_provider();
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .map_err(|_| invalid("Unsupported or invalid private key"))?;
    let leaf = ParsedCertificate::try_from(leaf)
        .map_err(|_| invalid("Invalid leaf certificate"))?;
    let name = ServerName::try_from(domain).map_err(|_| invalid("Invalid subscription domain"))?;
    verify_server_name(&leaf, &name)
        .map_err(|_| invalid("The certificate does not cover the subscription domain"))?;

    let mut roots: RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    verify_server_cert_signed_by_trust_anchor(
        &leaf,
        &roots,
        intermediates,
        UnixTime::now(),
        provider.signature_verification_algorithms.all,
    )
    .map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Invalid HTTPS certificate chain: {error}"),
        )
    })?;
    CertifiedKey::new(certs, signing_key)
        .keys_match()
        .map_err(|_| invalid("The HTTPS certificate and private key do not match"))
}

fn pem_block(output: &mut String, label: &str, der: &[u8]) {
    output.push_str(&format!("-----BEGIN {label}-----\n"));
    let encoded = STANDARD.encode(der);
    for start in (0..encoded.len()).step_by(64) {
        output.push_str(&encoded[start..(start + 64).min(encoded.len())]);
        output.push('\n');
    }
    output.push_str(&format!("-----END {label}-----\n"));
}

pub(super) fn check_domain(root: &Path, domain: &str) -> io::Result<()> {
    if domain.is_empty() {
        return Ok(());
    }
    match fs::File::open(root.join(BUNDLE)) {
        Ok(file) => {
            let pem = policy::read_bounded(file, MAX_BUNDLE)?;
            let key = PrivateKeyDer::from_pem_slice(&pem)
                .map_err(|_| invalid("Invalid installed private key"))?;
            validate(pem_certificates(&pem)?, key, domain)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

pub(super) fn prepare(root: &Path, gid: u32, input: Upload, domain: &str) -> io::Result<tempfile::NamedTempFile> {
    let mut certs = input.certificate.certificates()?;
    if certs.is_empty() {
        return Err(invalid("Select the server certificate or fullchain"));
    }
    if let Some(chain) = input.chain {
        let extra = chain.certificates()?;
        if extra.is_empty() {
            return Err(invalid("The certificate chain file has no certificates"));
        }
        for cert in extra {
            if !certs.contains(&cert) {
                certs.push(cert);
            }
        }
    }
    let key = input.key.key()?;
    let mut bundle = String::new();
    for cert in &certs {
        ParsedCertificate::try_from(cert).map_err(|_| invalid("Invalid X.509 certificate"))?;
        pem_block(&mut bundle, "CERTIFICATE", cert.as_ref());
    }
    let label = match &key {
        PrivateKeyDer::Pkcs1(_) => "RSA PRIVATE KEY",
        PrivateKeyDer::Sec1(_) => "EC PRIVATE KEY",
        PrivateKeyDer::Pkcs8(_) => "PRIVATE KEY",
        _ => return Err(invalid("Unsupported private key format")),
    };
    pem_block(&mut bundle, label, key.secret_der());
    if bundle.len() > MAX_BUNDLE as usize {
        return Err(invalid("HTTPS certificate chain and key exceed 32 KiB"));
    }
    validate(certs, key, domain)?;
    let mut file = tempfile::NamedTempFile::new_in(root)?;
    owner(file.as_file().as_raw_fd(), gid)?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(0o640))?;
    file.write_all(bundle.as_bytes())?;
    file.as_file().sync_all()?;
    Ok(file)
}

pub(super) fn publish(root: &Path, file: tempfile::NamedTempFile) -> io::Result<()> {
    file.persist(root.join(BUNDLE)).map_err(|error| error.error)?;
    storage::sync_dir(root)
}
