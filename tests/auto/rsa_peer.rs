//! Version auto-detection and DTLS 1.3 with peers that have an RSA certificate:
//! OpenSSL for DTLS 1.2, wolfSSL for DTLS 1.3.
//!
//! The combined ClientHello offers RSA PKCS#1 v1.5 (for DTLS 1.2) and RSA-PSS
//! (for DTLS 1.3, but a 1.2 server may pick it as well).

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;

use dimpl::{Config, Dtls, DtlsCertificate, Output, ProtocolVersion};

use crate::ossl_helper::{DtlsCertOptions, DtlsEvent, DtlsPKeyType, OsslDtlsCert, OsslDtlsImpl};

const RSA_PKCS1_SHA256: u16 = 0x0401;
const RSA_PSS_RSAE_SHA256: u16 = 0x0804;

type NewDtls = fn(Arc<Config>, DtlsCertificate, Instant) -> Dtls;

/// What both sides saw.
#[derive(Default, Debug)]
struct Outcome {
    dimpl_connected: bool,
    peer_connected: bool,
    version: Option<ProtocolVersion>,
    dimpl_keying_material: Option<Vec<u8>>,
    peer_keying_material: Option<Vec<u8>>,
    dimpl_received: Vec<u8>,
    peer_received: Vec<u8>,
    ske_signature_algorithm: Option<u16>,
    dimpl_error: Option<String>,
}

fn rsa_cert(pkey_type: DtlsPKeyType) -> OsslDtlsCert {
    OsslDtlsCert::new(DtlsCertOptions {
        common_name: "rsa peer".into(),
        pkey_type,
    })
}

fn new_dimpl(new: NewDtls, client: bool) -> Dtls {
    let cert = OsslDtlsCert::new(DtlsCertOptions::default());
    // Like an app for SIP phones, which may lack Extended Master Secret.
    let config = Config::builder()
        .require_extended_master_secret(false)
        .build()
        .unwrap();
    let certificate = DtlsCertificate {
        certificate: cert.x509.to_der().unwrap(),
        private_key: cert.pkey.private_key_to_der().unwrap(),
    };
    let mut dtls = new(Arc::new(config), certificate, Instant::now());
    dtls.set_active(client);
    dtls
}

/// The signature algorithm of a plaintext ServerKeyExchange in `datagram`.
fn ske_signature_algorithm(datagram: &[u8]) -> Option<u16> {
    let mut rest = datagram;
    while rest.len() >= 13 {
        let len = u16::from_be_bytes([rest[11], rest[12]]) as usize;
        let record = rest.get(13..13 + len)?;
        let (content_type, epoch) = (rest[0], u16::from_be_bytes([rest[3], rest[4]]));
        rest = &rest[13 + len..];
        // Handshake record, ServerKeyExchange, first fragment
        if content_type == 22 && epoch == 0 && record[0] == 12 && record[6..9] == [0, 0, 0] {
            let body = &record[12..];
            // curve type (1), named group (2), public key (1 + n)
            let at = 4 + body[3] as usize;
            // None if the fragment ends before the algorithm.
            let algorithm = body.get(at..at + 2)?;
            return Some(u16::from_be_bytes([algorithm[0], algorithm[1]]));
        }
    }
    None
}

/// A dimpl endpoint with version auto-detection against OpenSSL (DTLS 1.2).
fn against_openssl(mut ossl: OsslDtlsImpl, dimpl_client: bool) -> Outcome {
    env_logger::try_init().ok();
    let mut dimpl = new_dimpl(Dtls::new_auto, dimpl_client);
    ossl.set_active(!dimpl_client);

    let mut outcome = Outcome::default();
    let mut events = VecDeque::new();
    let mut buf = vec![0u8; 2048];
    if !dimpl_client {
        ossl.handle_handshake(&mut events).unwrap();
    }
    for _ in 0..40 {
        while let Some(datagram) = ossl.poll_datagram() {
            if let Some(algorithm) = ske_signature_algorithm(&datagram) {
                outcome.ske_signature_algorithm = Some(algorithm);
            }
            if let Err(e) = dimpl.handle_packet(&datagram) {
                outcome.dimpl_error = Some(format!("{e:?}"));
                return outcome;
            }
        }
        dimpl.handle_timeout(Instant::now()).unwrap();
        loop {
            match dimpl.poll_output(&mut buf) {
                Output::Packet(data) => ossl
                    .handle_receive(data, &mut events)
                    .expect("OpenSSL handles the packet"),
                Output::Connected => outcome.dimpl_connected = true,
                Output::KeyingMaterial(km, _) => {
                    outcome.dimpl_keying_material = Some(km.to_vec());
                    dimpl.send_application_data(b"from dimpl").unwrap();
                }
                Output::ApplicationData(data) => outcome.dimpl_received.extend_from_slice(data),
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        while let Some(event) = events.pop_front() {
            match event {
                DtlsEvent::Connected => outcome.peer_connected = true,
                DtlsEvent::SrtpKeyingMaterial(km, _) => {
                    outcome.peer_keying_material = Some(km.to_vec());
                    ossl.handle_input(b"from peer").unwrap();
                }
                DtlsEvent::Data(data) => outcome.peer_received.extend_from_slice(&data),
                _ => {}
            }
        }
        if !outcome.dimpl_received.is_empty() && !outcome.peer_received.is_empty() {
            break;
        }
    }
    outcome.version = dimpl.protocol_version();
    outcome
}

fn assert_connected(outcome: &Outcome, version: ProtocolVersion) {
    assert_eq!(outcome.dimpl_error, None);
    assert!(
        outcome.dimpl_connected && outcome.peer_connected,
        "{outcome:?}"
    );
    assert_eq!(outcome.version, Some(version));
    assert_eq!(outcome.dimpl_received, b"from peer");
    assert_eq!(outcome.peer_received, b"from dimpl");
}

fn assert_same_srtp_keys(outcome: &Outcome) {
    assert!(outcome.dimpl_keying_material.is_some());
    assert_eq!(outcome.dimpl_keying_material, outcome.peer_keying_material);
}

#[test]
fn auto_client_falls_back_to_a_dtls12_server_with_rsa_pkcs1() {
    // ECDSA is for our own certificate.
    let sigalgs = "RSA+SHA256:ECDSA+SHA256";
    for key in [DtlsPKeyType::Rsa1536, DtlsPKeyType::Rsa2048] {
        let server = OsslDtlsImpl::new_with_sigalgs(rsa_cert(key), sigalgs, true).unwrap();
        let outcome = against_openssl(server, true);
        assert_connected(&outcome, ProtocolVersion::DTLS1_2);
        assert_same_srtp_keys(&outcome);
        assert_eq!(outcome.ske_signature_algorithm, Some(RSA_PKCS1_SHA256));
    }
}

#[test]
fn auto_client_accepts_rsa_pss_from_a_dtls12_server() {
    let cert = rsa_cert(DtlsPKeyType::Rsa2048);
    let sigalgs = "rsa_pss_rsae_sha256:ECDSA+SHA256";
    let server = OsslDtlsImpl::new_with_sigalgs(cert, sigalgs, true).unwrap();
    let outcome = against_openssl(server, true);
    assert_connected(&outcome, ProtocolVersion::DTLS1_2);
    assert_same_srtp_keys(&outcome);
    assert_eq!(outcome.ske_signature_algorithm, Some(RSA_PSS_RSAE_SHA256));
}

#[test]
fn auto_client_connects_to_a_default_openssl_rsa_server() {
    let server = OsslDtlsImpl::new(rsa_cert(DtlsPKeyType::Rsa2048)).unwrap();
    let outcome = against_openssl(server, true);
    assert_connected(&outcome, ProtocolVersion::DTLS1_2);
    assert_same_srtp_keys(&outcome);
}

#[test]
fn auto_server_accepts_a_dtls12_client_with_rsa() {
    for key in [DtlsPKeyType::Rsa1536, DtlsPKeyType::Rsa2048] {
        let client = OsslDtlsImpl::new(rsa_cert(key)).unwrap();
        let outcome = against_openssl(client, false);
        assert_connected(&outcome, ProtocolVersion::DTLS1_2);
        assert_same_srtp_keys(&outcome);
    }
}

#[test]
fn auto_falls_back_to_a_dtls12_peer_without_ems() {
    // The combination of old SIP phones: RSA, PKCS#1 v1.5 and no EMS.
    for dimpl_client in [true, false] {
        for key in [DtlsPKeyType::Rsa2048, DtlsPKeyType::EcDsaP256] {
            let sigalgs = "ECDSA+SHA256:RSA+SHA256";
            let peer = OsslDtlsImpl::new_with_sigalgs(rsa_cert(key), sigalgs, false).unwrap();
            let outcome = against_openssl(peer, dimpl_client);
            assert_connected(&outcome, ProtocolVersion::DTLS1_2);
            assert_same_srtp_keys(&outcome);
        }
    }
}

#[cfg(not(windows))]
mod wolfssl {
    use super::*;
    use crate::wolfssl_helper::{DtlsEvent as WolfEvent, WolfDtlsCert};

    /// A dimpl endpoint against wolfSSL (DTLS 1.3 only) with an RSA key.
    fn against_wolfssl(new: NewDtls, dimpl_client: bool) -> Outcome {
        env_logger::try_init().ok();
        let cert = rsa_cert(DtlsPKeyType::Rsa2048);
        let mut wolf = WolfDtlsCert::new(
            cert.x509.to_der().unwrap(),
            cert.pkey.rsa().unwrap().private_key_to_der().unwrap(),
        )
        .new_dtls13_impl(dimpl_client)
        .expect("wolfSSL takes the RSA certificate");
        let mut dimpl = new_dimpl(new, dimpl_client);

        let mut outcome = Outcome::default();
        let mut events = VecDeque::new();
        let mut buf = vec![0u8; 2048];
        let (mut peer_cert, mut sent) = (false, false);
        if !dimpl_client {
            wolf.initiate().unwrap();
        }
        for _ in 0..50 {
            while let Some(datagram) = wolf.poll_datagram() {
                if let Err(e) = dimpl.handle_packet(&datagram) {
                    outcome.dimpl_error = Some(format!("{e:?}"));
                    return outcome;
                }
            }
            dimpl.handle_timeout(Instant::now()).unwrap();
            loop {
                match dimpl.poll_output(&mut buf) {
                    Output::Packet(data) => wolf
                        .handle_receive(data, &mut events)
                        .expect("wolfSSL handles the packet"),
                    Output::PeerCert(der) => peer_cert = der == cert.x509.to_der().unwrap(),
                    Output::Connected => outcome.dimpl_connected = true,
                    Output::ApplicationData(data) => outcome.dimpl_received.extend_from_slice(data),
                    Output::Timeout(_) => break,
                    _ => {}
                }
            }
            while let Some(event) = events.pop_front() {
                match event {
                    WolfEvent::Connected => outcome.peer_connected = true,
                    WolfEvent::Data(data) => outcome.peer_received.extend_from_slice(&data),
                }
            }
            if outcome.dimpl_connected && outcome.peer_connected && !sent {
                sent = true;
                dimpl.send_application_data(b"from dimpl").unwrap();
                wolf.write(b"from peer").unwrap();
            }
            if !outcome.dimpl_received.is_empty() && !outcome.peer_received.is_empty() {
                break;
            }
        }
        assert!(peer_cert, "dimpl reports the RSA certificate: {outcome:?}");
        outcome.version = dimpl.protocol_version();
        outcome
    }

    #[test]
    fn auto_client_connects_to_a_dtls13_server_with_rsa() {
        assert_connected(
            &against_wolfssl(Dtls::new_auto, true),
            ProtocolVersion::DTLS1_3,
        );
    }

    #[test]
    fn server_accepts_a_dtls13_client_with_rsa() {
        for new in [Dtls::new_13 as NewDtls, Dtls::new_auto] {
            assert_connected(&against_wolfssl(new, false), ProtocolVersion::DTLS1_3);
        }
    }
}

/// The PSS verifier against OpenSSL signatures: right hash and salt only, and
/// PKCS#1 v1.5 is not taken for PSS or the other way round.
#[test]
fn rsa_pss_verification_vectors() {
    use dimpl::crypto::{HashAlgorithm, SignatureAlgorithm};
    use openssl::hash::MessageDigest;
    use openssl::rsa::Padding;
    use openssl::sign::{RsaPssSaltlen, Signer};

    let cert = rsa_cert(DtlsPKeyType::Rsa2048);
    let der = cert.x509.to_der().unwrap();
    let data = b"signed content";
    let sign = |digest: MessageDigest, salt: Option<i32>| {
        let mut signer = Signer::new(digest, &cert.pkey).unwrap();
        if let Some(salt) = salt {
            signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
            signer
                .set_rsa_pss_saltlen(RsaPssSaltlen::custom(salt))
                .unwrap();
        }
        signer.update(data).unwrap();
        signer.sign_to_vec().unwrap()
    };
    let config = Config::default();
    let verifier = config.crypto_provider().signature_verification;
    let pss = |data: &[u8], signature: &[u8], hash| {
        verifier
            .verify_rsa_pss_signature(&der, data, signature, hash)
            .is_ok()
    };
    let (sha256, sha384) = (HashAlgorithm::SHA256, HashAlgorithm::SHA384);

    let good = sign(MessageDigest::sha256(), Some(32));
    assert!(pss(data, &good, sha256));
    assert!(pss(data, &sign(MessageDigest::sha384(), Some(48)), sha384));

    assert!(!pss(b"other content", &good, sha256));
    assert!(!pss(data, &good, sha384));
    assert!(!pss(data, &good, HashAlgorithm::SHA1));
    assert!(!pss(data, &sign(MessageDigest::sha256(), Some(0)), sha256));
    let mut tampered = good.clone();
    tampered[100] ^= 1;
    assert!(!pss(data, &tampered, sha256));
    assert!(!pss(data, &good[1..], sha256));

    let pkcs1 = sign(MessageDigest::sha256(), None);
    assert!(!pss(data, &pkcs1, sha256));
    let as_pkcs1 = |signature: &[u8]| {
        verifier
            .verify_signature(&der, data, signature, sha256, SignatureAlgorithm::RSA)
            .is_ok()
    };
    assert!(as_pkcs1(&pkcs1));
    assert!(!as_pkcs1(&good));
}
