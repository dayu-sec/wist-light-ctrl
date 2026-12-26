//! 服务端 mTLS：按租户的 agent CA 信任锚。
//!
//! 入站只服务 agent 认领（URI SAN `spiffe://<tenant>/<env>/agent/<id>`）：
//! 只能验到该租户的 CA；都不是 / 未知租户 / 链不对，握手期直接拒。
//! 灯塔向中心拉许可走的出站 mTLS 在 `[center]` / `center_pull` 里。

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
use crate::identity::{
    AgentIdentity, gateway_id_from_certificate_der, identity_from_certificate_der,
};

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

    // A 方案（中心 CA 根）：只信中心 CA-G；客户端必须带完整链
    // `agent leaf → 网关 agent CA（中心 CA-G 签发）→ CA-G 根`。
    let verifier: Arc<dyn ClientCertVerifier> = match identity
        .gateway_agent_ca_root_path
        .as_deref()
        .filter(|path| !path.as_os_str().is_empty())
    {
        Some(root_path) => {
            let pem = std::fs::read_to_string(root_path)
                .with_context(|| format!("read gateway agent CA root {}", root_path.display()))?;
            strict_verifier(&pem).with_context(|| {
                format!(
                    "build gateway agent CA root verifier {}",
                    root_path.display()
                )
            })?
        }
        None => {
            let mut agents: HashMap<String, Arc<dyn ClientCertVerifier>> = HashMap::new();
            for ca in &identity.tenant_agent_cas {
                let pem = std::fs::read_to_string(&ca.ca_path)
                    .with_context(|| format!("read tenant agent CA {}", ca.ca_path.display()))?;
                let verifier = strict_verifier(&pem)
                    .with_context(|| format!("build tenant verifier {}", ca.ca_path.display()))?;
                agents.insert(ca.tenant_id.trim().to_string(), verifier);
            }
            if agents.is_empty() {
                bail!("identity.tenant_agent_cas must contain at least one tenant CA");
            }
            let representative = agents
                .values()
                .next()
                .cloned()
                .expect("agents is not empty");
            Arc::new(TenantAwareVerifier {
                agents,
                representative,
            })
        }
    };

    let builder = rustls::ServerConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|err| anyhow::anyhow!("build TLS provider: {err}"))?;
    builder
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|err| anyhow::anyhow!("invalid TLS certificate or private key: {err}"))
}

/// 从已完成握手的连接里取已验证的 agent 身份。
///
/// 除了叶证书的 agent URI SAN，还会从链上的中间 CA 证书（中心 CA-G 签发的网关
/// agent CA）取 `gateway_id`（`wist://gateway/<id>`）—— 旧租户 CA 模式没有中间证书，
/// 此时 `gateway_id` 为 `None`。
pub fn peer_identity(conn: &rustls::server::ServerConnection) -> Result<AgentIdentity, String> {
    let chain = conn
        .peer_certificates()
        .ok_or_else(|| "client presented no certificate".to_string())?;
    let leaf = chain
        .first()
        .ok_or_else(|| "client presented no certificate".to_string())?;
    let identity = identity_from_certificate_der(leaf.as_ref())?;
    let gateway_id = chain
        .iter()
        .skip(1)
        .find_map(|cert| gateway_id_from_certificate_der(cert.as_ref()));
    Ok(identity.with_gateway_id(gateway_id))
}

struct TenantAwareVerifier {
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
        let agent = identity_from_certificate_der(end_entity.as_ref())
            .map_err(|_| RustlsError::InvalidCertificate(CertificateError::UnknownIssuer))?;
        let verifier = self
            .agents
            .get(&agent.tenant_id)
            .ok_or(RustlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ))?;
        verifier.verify_client_cert(end_entity, intermediates, now)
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
    use crate::config::TenantAgentCaConfig;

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
        let agent_ca_a_path = write("agent-ca-a.pem", &agent_ca_a.pem());

        let identity = IdentityConfig {
            server_cert_path,
            server_key_path,
            tenant_agent_cas: vec![TenantAgentCaConfig {
                tenant_id: "tenant-a".into(),
                ca_path: agent_ca_a_path,
            }],
            gateway_agent_ca_root_path: None,
        };

        Fixture {
            dir,
            identity,
            server_ca_pem: server_ca.pem(),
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
    ) -> Result<AgentIdentity, String> {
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
    fn builds_server_config_and_rejects_empty_agent_ca() {
        let f = fixture();
        assert!(build_server_config(&f.identity).is_ok());
        let empty = f.dir.join("empty.pem");
        std::fs::write(&empty, "").expect("write");
        let mut bad = f.identity.clone();
        bad.tenant_agent_cas[0].ca_path = empty;
        assert!(build_server_config(&bad).is_err());
        let mut no_agents = f.identity.clone();
        no_agents.tenant_agent_cas.clear();
        assert!(build_server_config(&no_agents).is_err());
    }

    #[tokio::test]
    async fn verified_agent_certificate_identifies_correctly() {
        let f = fixture();
        let server = build_server_config(&f.identity).expect("server config");

        let agent = handshake(
            server,
            client_config(
                &f.server_ca_pem,
                Some((&f.trust_tenant_a_cert.0, &f.trust_tenant_a_cert.1)),
            ),
        )
        .await
        .expect("agent handshake");
        assert_eq!(agent, AgentIdentity::new("tenant-a", "env-dev", "agent-1"));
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

    /// A 方案（中心 CA 根）：只信中心 CA-G；客户端要带 `leaf → 网关 agent CA → CA-G` 链，
    /// 身份从中间 CA 的 `wist://gateway/<id>` URI SAN 取出。
    #[tokio::test]
    async fn gateway_root_mode_verifies_chain_and_reads_gateway_id() {
        use rcgen::KeyUsagePurpose;

        let dir = temp_dir("gwroot");
        let (server_ca, server_ca_key) = make_ca("server ca");
        let (center_root, center_root_key) = make_ca("center gateway client ca");

        // 网关 agent CA：中心 CA 签的中间 CA，带网关 URI SAN。
        let gw_ca_key = KeyPair::generate().expect("key");
        let mut gw_params = CertificateParams::new(Vec::<String>::new()).expect("params");
        gw_params
            .distinguished_name
            .push(DnType::CommonName, "Wist Agent CA");
        gw_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        gw_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        gw_params.subject_alt_names = vec![SanType::URI(
            "wist://gateway/gw-001".try_into().expect("uri"),
        )];
        gw_params.use_authority_key_identifier_extension = true;
        let gw_ca = gw_params
            .signed_by(&gw_ca_key, &center_root, &center_root_key)
            .expect("gateway agent ca");
        let (leaf_pem, leaf_key_pem) = make_client_cert(
            &gw_ca,
            &gw_ca_key,
            "spiffe://tenant-default/env-default/agent/agent-1",
        );
        let chain_pem = format!("{}\n{}", leaf_pem.trim_end(), gw_ca.pem().trim_end());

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
        let root_path = write("center-ca.pem", &center_root.pem());
        let identity = IdentityConfig {
            server_cert_path: write("server.crt.pem", &server_cert.pem()),
            server_key_path: write("server.key.pem", &server_key.serialize_pem()),
            tenant_agent_cas: Vec::new(),
            gateway_agent_ca_root_path: Some(root_path),
        };
        let server = build_server_config(&identity).expect("server config");
        let server_ca_pem = server_ca.pem();

        // 带中间证书的完整链 → 握手成功，gateway_id 从中间 CA 读出。
        let agent = handshake(
            server.clone(),
            client_config(&server_ca_pem, Some((&chain_pem, &leaf_key_pem))),
        )
        .await
        .expect("chain handshake");
        assert_eq!(
            agent,
            AgentIdentity::new("tenant-default", "env-default", "agent-1")
                .with_gateway_id(Some("gw-001".into()))
        );

        // 只给 leaf、不带中间证书 → 链验不过（没有别的信任锚）。
        assert!(
            handshake(
                server,
                client_config(&server_ca_pem, Some((&leaf_pem, &leaf_key_pem))),
            )
            .await
            .is_err()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 旧租户 CA 模式（办公灯塔过渡期）：客户带中心签发的中间 CA 链时，
    /// 仍能按自签 agent CA 锚验通（直接锚路径），并读出 gateway_id。
    #[tokio::test]
    async fn legacy_tenant_anchor_accepts_chain_with_center_signed_intermediate() {
        use rcgen::KeyUsagePurpose;

        let dir = temp_dir("legacy-chain");
        let (server_ca, server_ca_key) = make_ca("server ca");
        let (center_root, center_root_key) = make_ca("center gateway client ca");
        let agent_key = KeyPair::generate().expect("key");
        let mut anchor_params = CertificateParams::new(Vec::<String>::new()).expect("params");
        anchor_params
            .distinguished_name
            .push(DnType::CommonName, "Wist Agent CA");
        anchor_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut inter_params = anchor_params.clone();
        let anchor = anchor_params
            .self_signed(&agent_key)
            .expect("self-signed anchor");

        // 同一个公钥/主体，再签一张中心 CA 发的中间证书。
        inter_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        inter_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        inter_params.subject_alt_names = vec![SanType::URI(
            "wist://gateway/gw-001".try_into().expect("uri"),
        )];
        inter_params.use_authority_key_identifier_extension = true;
        let intermediate = inter_params
            .signed_by(&agent_key, &center_root, &center_root_key)
            .expect("intermediate");
        let (leaf_pem, leaf_key_pem) = make_client_cert(
            &anchor,
            &agent_key,
            "spiffe://tenant-a/env-dev/agent/agent-1",
        );
        let chain_pem = format!("{}\n{}", leaf_pem.trim_end(), intermediate.pem().trim_end());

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
        let identity = IdentityConfig {
            server_cert_path: write("server.crt.pem", &server_cert.pem()),
            server_key_path: write("server.key.pem", &server_key.serialize_pem()),
            tenant_agent_cas: vec![TenantAgentCaConfig {
                tenant_id: "tenant-a".into(),
                ca_path: write("agent-ca.pem", &anchor.pem()),
            }],
            gateway_agent_ca_root_path: None,
        };
        let server = build_server_config(&identity).expect("server config");
        let agent = handshake(
            server,
            client_config(&server_ca.pem(), Some((&chain_pem, &leaf_key_pem))),
        )
        .await
        .expect("legacy anchor accepts chain");
        assert_eq!(
            agent,
            AgentIdentity::new("tenant-a", "env-dev", "agent-1")
                .with_gateway_id(Some("gw-001".into()))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
