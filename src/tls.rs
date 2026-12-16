//! 服务端 mTLS：多租户 agent CA 信任锚 + center 服务 CA 信任锚。
//!
//! 同一监听同时服务 center 与 agent 两类调用方，但验链严格按证书主体分派：
//! - agent 证书（URI SAN `spiffe://<tenant>/<env>/agent/<id>`）只能验到该租户的 CA；
//! - center 服务证书（URI SAN `wist://service/<name>`）只能验到内部服务 CA（CA-I）；
//! - 都没有 / 未知租户 / 链不对，在握手期直接被拒。

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, bail};
use rustls::RootCertStore;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, UnixTime};

use crate::config::IdentityConfig;
use crate::identity::{ClientIdentity, identity_from_certificate_der};

#[allow(deprecated)]
fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

pub fn install_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_some() {
        return;
    }
    let _ = crypto_provider().install_default();
}

/// 按配置构建 mTLS 服务端配置；材料缺失/链不对在启动期直接失败。
pub fn build_server_config(identity: &IdentityConfig) -> anyhow::Result<rustls::ServerConfig> {
    install_crypto_provider();
    let certs = load_certs(&identity.server_cert_path)?;
    let key = load_key(&identity.server_key_path)?;

    let center_ca_pem = std::fs::read_to_string(&identity.center_ca_path)
        .with_context(|| format!("read center CA {}", identity.center_ca_path.display()))?;
    let center = strict_verifier(&center_ca_pem).with_context(|| {
        format!(
            "build center verifier {}",
            identity.center_ca_path.display()
        )
    })?;

    let mut agents: HashMap<String, Arc<dyn ClientCertVerifier>> = HashMap::new();
    for ca in &identity.tenant_agent_cas {
        let pem = std::fs::read_to_string(&ca.ca_path)
            .with_context(|| format!("read tenant agent CA {}", ca.ca_path.display()))?;
        let verifier = strict_verifier(&pem)
            .with_context(|| format!("build tenant verifier {}", ca.ca_path.display()))?;
        agents.insert(ca.tenant_id.trim().to_string(), verifier);
    }

    let representative = agents
        .values()
        .next()
        .cloned()
        .unwrap_or_else(|| center.clone());
    let verifier = TenantAwareVerifier {
        center,
        agents,
        representative,
    };

    let builder = rustls::ServerConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|err| anyhow::anyhow!("build TLS provider: {err}"))?;
    builder
        .with_client_cert_verifier(Arc::new(verifier))
        .with_single_cert(certs, key)
        .map_err(|err| anyhow::anyhow!("invalid TLS certificate or private key: {err}"))
}

/// 从已完成握手的连接里取已验证的客户端身份。
pub fn peer_identity(conn: &rustls::server::ServerConnection) -> Result<ClientIdentity, String> {
    let leaf = conn
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or_else(|| "client presented no certificate".to_string())?;
    identity_from_certificate_der(leaf.as_ref())
}

struct TenantAwareVerifier {
    center: Arc<dyn ClientCertVerifier>,
    agents: HashMap<String, Arc<dyn ClientCertVerifier>>,
    representative: Arc<dyn ClientCertVerifier>,
}

impl std::fmt::Debug for TenantAwareVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantAwareVerifier")
            .field("tenants", &self.agents.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl ClientCertVerifier for TenantAwareVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        // 空列表：要求客户端自行选择并出示证书（多租户 CA 不逐个提示）。
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        let identity = identity_from_certificate_der(end_entity.as_ref())
            .map_err(|_| RustlsError::InvalidCertificate(CertificateError::UnknownIssuer))?;
        match identity {
            ClientIdentity::Agent(agent) => {
                let verifier =
                    self.agents
                        .get(&agent.tenant_id)
                        .ok_or(RustlsError::InvalidCertificate(
                            CertificateError::UnknownIssuer,
                        ))?;
                verifier.verify_client_cert(end_entity, intermediates, now)
            }
            ClientIdentity::Center(_) => {
                self.center
                    .verify_client_cert(end_entity, intermediates, now)
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.representative
            .verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.representative
            .verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.representative.supported_verify_schemes()
    }
}

fn strict_verifier(ca_pem: &str) -> anyhow::Result<Arc<dyn ClientCertVerifier>> {
    let roots = root_store_from_pem(ca_pem)?;
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::new(crypto_provider()))
            .build()
            .map_err(|err| anyhow::anyhow!("build client verifier: {err}"))?;
    Ok(verifier)
}

fn root_store_from_pem(ca_pem: &str) -> anyhow::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    let mut count = 0usize;
    for anchor in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        let anchor = anchor.map_err(|err| anyhow::anyhow!("invalid CA PEM: {err}"))?;
        roots
            .add(anchor)
            .map_err(|err| anyhow::anyhow!("add CA trust anchor: {err}"))?;
        count += 1;
    }
    if count == 0 {
        bail!("CA PEM contains no CERTIFICATE block");
    }
    Ok(roots)
}

fn load_certs(path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let pem = std::fs::read_to_string(path)
        .with_context(|| format!("read TLS certificate {}", path.display()))?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|err| anyhow::anyhow!("invalid TLS certificate PEM {}: {err}", path.display()))?;
    if certs.is_empty() {
        bail!(
            "TLS certificate {} contains no CERTIFICATE block",
            path.display()
        );
    }
    Ok(certs)
}

fn load_key(path: &Path) -> anyhow::Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path)
        .map_err(|err| anyhow::anyhow!("invalid TLS private key {}: {err}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CenterServiceConfig, TenantAgentCaConfig};
    use crate::identity::AgentIdentity;

    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
    use rustls::pki_types::ServerName;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "wist-light-tls-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn make_ca(name: &str) -> (rcgen::Certificate, KeyPair) {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().expect("key");
        let cert = params.self_signed(&key).expect("ca cert");
        (cert, key)
    }

    fn make_client_cert(ca: &rcgen::Certificate, ca_key: &KeyPair, uri: &str) -> (String, String) {
        let key = KeyPair::generate().expect("key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        params.distinguished_name.push(DnType::CommonName, "client");
        params.is_ca = IsCa::ExplicitNoCa;
        params.subject_alt_names = vec![SanType::URI(uri.to_string().try_into().expect("uri"))];
        params.use_authority_key_identifier_extension = true;
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let cert = params.signed_by(&key, ca, ca_key).expect("client cert");
        (cert.pem(), key.serialize_pem())
    }

    struct Fixture {
        dir: std::path::PathBuf,
        identity: IdentityConfig,
        server_ca_pem: String,
        trust_center_cert: (String, String),
        trust_tenant_a_cert: (String, String),
        foreign_tenant_a_cert: (String, String),
        unknown_tenant_cert: (String, String),
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn fixture() -> Fixture {
        let dir = temp_dir("cfg");
        let (server_ca, server_ca_key) = make_ca("server ca");
        let (agent_ca_a, agent_ca_a_key) = make_ca("agent ca a");
        let (agent_ca_b, agent_ca_b_key) = make_ca("agent ca b");
        let (center_ca, center_ca_key) = make_ca("center ca");

        let server_key = KeyPair::generate().expect("server key");
        let mut server_params = CertificateParams::new(vec!["localhost".to_string()]).expect("p");
        server_params
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        let server_cert = server_params
            .signed_by(&server_key, &server_ca, &server_ca_key)
            .expect("server cert");

        let write = |name: &str, content: &str| {
            let path = dir.join(name);
            std::fs::write(&path, content).expect("write");
            path
        };
        let server_cert_path = write("server.crt.pem", &server_cert.pem());
        let server_key_path = write("server.key.pem", &server_key.serialize_pem());
        let center_ca_path = write("center-ca.pem", &center_ca.pem());
        let agent_ca_a_path = write("agent-ca-a.pem", &agent_ca_a.pem());

        let identity = IdentityConfig {
            server_cert_path,
            server_key_path,
            center_ca_path,
            centers: vec![CenterServiceConfig {
                service: "wist-center".into(),
                tenant_id: "tenant-a".into(),
                scopes: vec!["probe:write".into()],
            }],
            tenant_agent_cas: vec![TenantAgentCaConfig {
                tenant_id: "tenant-a".into(),
                ca_path: agent_ca_a_path,
            }],
        };

        Fixture {
            dir,
            identity,
            server_ca_pem: server_ca.pem(),
            trust_center_cert: make_client_cert(
                &center_ca,
                &center_ca_key,
                "wist://service/wist-center",
            ),
            trust_tenant_a_cert: make_client_cert(
                &agent_ca_a,
                &agent_ca_a_key,
                "spiffe://tenant-a/env-dev/agent/agent-1",
            ),
            // 声称是 tenant-a，但由另一个 CA 签：应被拒。
            foreign_tenant_a_cert: make_client_cert(
                &agent_ca_b,
                &agent_ca_b_key,
                "spiffe://tenant-a/env-dev/agent/agent-1",
            ),
            // 未登记的租户：应被拒。
            unknown_tenant_cert: make_client_cert(
                &agent_ca_b,
                &agent_ca_b_key,
                "spiffe://tenant-b/env-dev/agent/agent-1",
            ),
        }
    }

    fn client_config(server_ca_pem: &str, identity: Option<(&str, &str)>) -> rustls::ClientConfig {
        install_crypto_provider();
        let mut roots = RootCertStore::empty();
        for anchor in CertificateDer::pem_slice_iter(server_ca_pem.as_bytes()) {
            roots.add(anchor.expect("anchor")).expect("add anchor");
        }
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(roots);
        match identity {
            Some((cert_pem, key_pem)) => {
                let certs: Vec<CertificateDer<'static>> =
                    CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                        .collect::<Result<_, _>>()
                        .expect("cert pem");
                let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("key pem");
                builder
                    .with_client_auth_cert(certs, key)
                    .expect("client config")
            }
            None => builder.with_no_client_auth(),
        }
    }

    async fn handshake(
        server: rustls::ServerConfig,
        client: rustls::ClientConfig,
    ) -> Result<ClientIdentity, String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server_task = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(Arc::new(server));
            let (stream, _) = listener.accept().await.expect("accept");
            let tls = acceptor
                .accept(stream)
                .await
                .map_err(|err| err.to_string())?;
            peer_identity(tls.get_ref().1)
        });
        let stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|err| err.to_string())?;
        let client_result = TlsConnector::from(Arc::new(client))
            .connect(
                ServerName::try_from("localhost").expect("server name"),
                stream,
            )
            .await
            .map(|_| ())
            .map_err(|err| err.to_string());
        let server_result = server_task.await.expect("join");
        match (client_result, server_result) {
            (Ok(()), Ok(identity)) => Ok(identity),
            (Err(err), _) => Err(format!("client: {err}")),
            (_, Err(err)) => Err(format!("server: {err}")),
        }
    }

    #[test]
    fn builds_server_config_and_rejects_empty_ca() {
        let f = fixture();
        assert!(build_server_config(&f.identity).is_ok());
        let empty = f.dir.join("empty.pem");
        std::fs::write(&empty, "").expect("write");
        let mut bad = f.identity.clone();
        bad.center_ca_path = empty;
        assert!(build_server_config(&bad).is_err());
    }

    #[tokio::test]
    async fn verified_agent_and_center_certificates_identify_correctly() {
        let f = fixture();
        let server = build_server_config(&f.identity).expect("server config");

        let agent = handshake(
            server.clone(),
            client_config(
                &f.server_ca_pem,
                Some((&f.trust_tenant_a_cert.0, &f.trust_tenant_a_cert.1)),
            ),
        )
        .await
        .expect("agent handshake");
        assert_eq!(
            agent,
            ClientIdentity::Agent(AgentIdentity::new("tenant-a", "env-dev", "agent-1"))
        );

        let center = handshake(
            server.clone(),
            client_config(
                &f.server_ca_pem,
                Some((&f.trust_center_cert.0, &f.trust_center_cert.1)),
            ),
        )
        .await
        .expect("center handshake");
        assert_eq!(
            center,
            ClientIdentity::Center(crate::identity::CenterIdentity::new("wist-center"))
        );
    }

    #[tokio::test]
    async fn tenant_ca_isolation_and_missing_cert_are_enforced() {
        let f = fixture();
        let server = build_server_config(&f.identity).expect("server config");

        // 声称 tenant-a 但由别的 CA 签 → 握手失败。
        assert!(
            handshake(
                server.clone(),
                client_config(
                    &f.server_ca_pem,
                    Some((&f.foreign_tenant_a_cert.0, &f.foreign_tenant_a_cert.1,)),
                ),
            )
            .await
            .is_err()
        );

        // 未登记租户 → 握手失败。
        assert!(
            handshake(
                server.clone(),
                client_config(
                    &f.server_ca_pem,
                    Some((&f.unknown_tenant_cert.0, &f.unknown_tenant_cert.1,)),
                ),
            )
            .await
            .is_err()
        );

        // 没有客户端证书 → 强制 mTLS 拒绝。
        assert!(
            handshake(server, client_config(&f.server_ca_pem, None))
                .await
                .is_err()
        );
    }
}
