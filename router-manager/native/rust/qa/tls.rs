use super::process;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{fs, io, path::Path, process::Command};

pub(crate) fn server(root: &Path, names: &[&str]) -> io::Result<ServerConfig> {
    let openssl =
        |args: &[&str]| process::run(Command::new("openssl").current_dir(root).args(args), 20);
    openssl(&[
        "req",
        "-x509",
        "-nodes",
        "-days",
        "2",
        "-newkey",
        "rsa:2048",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
        "-subj",
        "/CN=KedrTM fixture CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
    ])?;
    openssl(&[
        "req",
        "-nodes",
        "-newkey",
        "rsa:2048",
        "-keyout",
        "key.pem",
        "-out",
        "server.csr",
        "-subj",
        "/CN=local.test",
    ])?;
    let sans = names
        .iter()
        .map(|name| format!("DNS:{name}"))
        .chain(["IP:127.0.0.1".into()])
        .collect::<Vec<_>>()
        .join(",");
    fs::write(
        root.join("leaf.cnf"),
        format!("subjectAltName={sans}\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n"),
    )?;
    openssl(&[
        "x509",
        "-req",
        "-in",
        "server.csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca.key",
        "-CAcreateserial",
        "-out",
        "cert.pem",
        "-days",
        "2",
        "-extfile",
        "leaf.cnf",
    ])?;
    ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_file(root.join("cert.pem")).map_err(io::Error::other)?],
            PrivateKeyDer::from_pem_file(root.join("key.pem")).map_err(io::Error::other)?,
        )
        .map_err(io::Error::other)
}
