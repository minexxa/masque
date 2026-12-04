//! TLS 证书工具：支持自签名证书（本地测试）与真实 PEM 证书

use anyhow::{Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::path::Path;
use std::sync::Arc;

/// 生成自签名证书和私钥（返回 rustls 所需的 DER 格式）
pub fn generate_self_signed(hostname: &str) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cert = rcgen::generate_simple_self_signed(vec![hostname.to_string()])?;
    let cert_der = CertificateDer::from(cert.cert);
    let key_der = PrivateKeyDer::try_from(cert.signing_key.serialize_der())
        .map_err(|e| anyhow::anyhow!("私钥 DER 转换失败: {e}"))?;
    Ok((vec![cert_der], key_der))
}

/// 从 PEM 文件加载证书链与私钥（真实证书模式）
///
/// cert_path: PEM 证书链（leaf 在前，可含中间证书）
/// key_path:  PEM 私钥（PKCS8 / PKCS1 / SEC1 均可）
pub fn load_server_identity(cert_path: &Path, key_path: &Path) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let certs = load_certs(cert_path)
        .with_context(|| format!("加载证书失败: {}", cert_path.display()))?;
    if certs.is_empty() {
        anyhow::bail!("证书文件为空: {}", cert_path.display());
    }
    let key = load_key(key_path)
        .with_context(|| format!("加载私钥失败: {}", key_path.display()))?;
    Ok((certs, key))
}

/// 读取 PEM 证书文件为 DER 列表
fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let mut reader = std::io::BufReader::new(std::fs::File::open(path)?);
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader).collect::<std::result::Result<_, _>>()?;
    Ok(certs)
}

/// 读取 PEM 私钥（自动识别 PKCS8 / PKCS1 / SEC1）
fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let mut reader = std::io::BufReader::new(std::fs::File::open(path)?);
    rustls_pemfile::private_key(&mut reader)?.context("未找到私钥")
}

/// 从 PEM 文件加载 CA 证书集合（用于客户端真实验证）
pub fn load_ca_roots(ca_path: &Path) -> Result<rustls::RootCertStore> {
    let certs = load_certs(ca_path).with_context(|| format!("加载 CA 失败: {}", ca_path.display()))?;
    let mut roots = rustls::RootCertStore::empty();
    let (added, ignored) = roots.add_parsable_certificates(certs);
    if added == 0 {
        anyhow::bail!("CA 文件中没有有效证书: {}", ca_path.display());
    }
    if ignored > 0 {
        log::warn!("[TLS] {ignored} 张证书无法解析，已忽略");
    }
    Ok(roots)
}

/// 构造服务端 rustls ServerConfig（使用给定证书）
pub fn server_config(cert: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Result<rustls::ServerConfig> {
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert, key)?;
    // HTTP/3 要求 ALPN = h3
    config.alpn_protocols = vec![b"h3".to_vec()];
    Ok(config)
}

/// 构造客户端 rustls ClientConfig：使用给定 CA 根证书做真实验证
pub fn client_config_with_ca(roots: rustls::RootCertStore) -> Result<rustls::ClientConfig> {
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h3".to_vec()];
    Ok(config)
}

/// 构造客户端 rustls ClientConfig（跳过证书校验，⚠️ 仅限本地测试）
pub fn insecure_client_config() -> Result<rustls::ClientConfig> {
    let mut config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipVerify))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h3".to_vec()];
    Ok(config)
}

/// 跳过证书校验的 verifier（⚠️ 仅限本地测试）
#[derive(Debug)]
struct SkipVerify;

impl rustls::client::danger::ServerCertVerifier for SkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
        ]
    }
}
