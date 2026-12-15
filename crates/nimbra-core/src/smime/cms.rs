//! The cryptography, on OpenSSL: everything else in `smime` deals in bytes and
//! `Certificate`s. Signatures go through its PKCS#7 functions, which name a signature's
//! signer; encryption through CMS, which also encrypts to elliptic-curve certificates.

use anyhow::{Context, Result, anyhow};
use openssl::cms::{CMSOptions, CmsContentInfo};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
use openssl::stack::Stack;
use openssl::symm::Cipher;
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::{X509, X509Ref};

use super::identity::Identity;
use super::{Certificate, Verdict};

/// What a PKCS#7 structure holds.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Signed,
    Enveloped,
    Other,
}

/// What a ContentInfo (DER) holds, by its content type: the object identifier that opens
/// it (`SEQUENCE { contentType OBJECT IDENTIFIER, ... }`).
pub(super) fn kind(der: &[u8]) -> Kind {
    // pkcs7-signedData and pkcs7-envelopedData: 1.2.840.113549.1.7.2 and .3.
    const PKCS7: [u8; 10] = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07];
    let Some(content) = der.strip_prefix(&[0x30]).and_then(skip_length) else {
        return Kind::Other;
    };
    match content.strip_prefix(&PKCS7).and_then(|rest| rest.first()) {
        Some(2) => Kind::Signed,
        Some(3) => Kind::Enveloped,
        _ => Kind::Other,
    }
}

/// What follows a DER length: short form, or long form in up to four bytes.
fn skip_length(der: &[u8]) -> Option<&[u8]> {
    let (&first, rest) = der.split_first()?;
    match first {
        0..=0x7F => Some(rest),
        0x81..=0x84 => rest.get(usize::from(first - 0x80)..),
        _ => None,
    }
}

/// A detached signature (DER) of `content` by `identity`, carrying its certificate and
/// chain, SHA-256.
pub(super) fn sign(identity: &Identity, content: &[u8]) -> Result<Vec<u8>> {
    let chain = stack(&identity.chain)?;
    let p7 = Pkcs7::sign(
        &identity.cert,
        &identity.key,
        &chain,
        content,
        Pkcs7Flags::DETACHED | Pkcs7Flags::BINARY,
    )
    .context("signing")?;
    Ok(p7.to_der()?)
}

/// `content` encrypted (AES-256-CBC, what every client reads) to each of `certs`.
pub(super) fn encrypt(certs: &[X509], content: &[u8]) -> Result<Vec<u8>> {
    let certs = stack(certs)?;
    let cms = CmsContentInfo::encrypt(&certs, content, Cipher::aes_256_cbc(), CMSOptions::BINARY)
        .context("encrypting")?;
    Ok(cms.to_der()?)
}

/// `der` (enveloped data) decrypted with `identity`'s key.
pub(super) fn decrypt(identity: &Identity, der: &[u8]) -> Result<Vec<u8>> {
    let cms = CmsContentInfo::from_der(der)?;
    Ok(cms.decrypt(&identity.key, &identity.cert)?)
}

/// A signature checked.
pub(super) struct Checked {
    pub verdict: Verdict,
    /// The certificate it was signed with, when it carries one.
    pub signer: Option<X509>,
    /// What was signed: `content` for a detached signature, else what the structure holds
    /// (empty when it could not be read).
    pub content: Vec<u8>,
}

/// Checks a signature (DER): detached over `content`, or holding what it signs. `Trusted`
/// when the system's authorities vouch for its certificate for signing mail, `Untrusted`
/// when the signature holds but they do not, `Invalid` otherwise. Whether the certificate
/// is the sender's is the caller's to say (`Mismatch`).
pub(super) fn verify(der: &[u8], content: Option<&[u8]>) -> Checked {
    let invalid = || Checked {
        verdict: Verdict::Invalid,
        signer: None,
        content: Vec::new(),
    };
    let Ok(p7) = Pkcs7::from_der(der) else {
        return invalid();
    };
    let Ok(none) = Stack::new() else {
        return invalid();
    };
    // Only signer certificates the signature carries: none from anywhere else.
    let signer = p7
        .signers(&none, Pkcs7Flags::empty())
        .ok()
        .and_then(|signers| signers.iter().next().map(X509Ref::to_owned));
    let mut out = Vec::new();
    let trusted = super::trust::store().is_some_and(|store| {
        p7.verify(&none, store, content, Some(&mut out), Pkcs7Flags::BINARY)
            .is_ok()
    });
    let verdict = if trusted {
        Verdict::Trusted
    } else {
        let Ok(empty) = X509StoreBuilder::new().map(X509StoreBuilder::build) else {
            return invalid();
        };
        match p7.verify(
            &none,
            &empty,
            content,
            Some(&mut out),
            Pkcs7Flags::BINARY | Pkcs7Flags::NOVERIFY,
        ) {
            Ok(()) => Verdict::Untrusted,
            Err(_) => return invalid(),
        }
    };
    Checked {
        verdict,
        signer,
        content: match content {
            Some(content) => content.to_vec(),
            None => out,
        },
    }
}

fn stack(certs: &[X509]) -> Result<Stack<X509>> {
    let mut stack = Stack::new()?;
    for cert in certs {
        stack.push(cert.clone())?;
    }
    Ok(stack)
}

/// Whether `cert` may be used for mail: its extended key usage, when it has one, allows
/// email protection.
pub(super) fn for_mail(cert: &X509Ref) -> bool {
    use openssl::x509::X509ExtendedKeyUsage;
    cert.extended_key_usage()
        .is_none_or(|usage| usage.contains(X509ExtendedKeyUsage::SMIME))
}

/// Whether `cert` has expired.
pub(super) fn expired(cert: &X509Ref) -> bool {
    openssl::asn1::Asn1Time::days_from_now(0)
        .ok()
        .and_then(|now| cert.not_after().compare(&now).ok())
        .is_none_or(|order| order.is_lt())
}

impl Certificate {
    /// What the user is shown of `cert`.
    pub(super) fn of(cert: &X509Ref) -> Certificate {
        let entry = |name: &openssl::x509::X509NameRef, nid: Nid| {
            name.entries_by_nid(nid)
                .next()
                .and_then(|entry| entry.data().to_string().ok())
                .map(|text| crate::mail::clean_header(&text))
                .unwrap_or_default()
        };
        let mut addresses: Vec<String> = cert
            .subject_alt_names()
            .into_iter()
            .flatten()
            .filter_map(|name| name.email().map(str::to_string))
            .chain(
                cert.subject_name()
                    .entries_by_nid(Nid::PKCS9_EMAILADDRESS)
                    // Whole, NUL bytes and all: a name cut at one could pass for another.
                    .filter_map(|entry| entry.data().to_string().ok()),
            )
            .map(|address| address.trim().to_lowercase())
            .filter(|address| crate::mail::is_address(address))
            .collect();
        addresses.dedup();
        let issuer = cert.issuer_name();
        let organisation = entry(issuer, Nid::ORGANIZATIONNAME);
        Certificate {
            name: entry(cert.subject_name(), Nid::COMMONNAME),
            addresses,
            issuer: if organisation.is_empty() {
                entry(issuer, Nid::COMMONNAME)
            } else {
                organisation
            },
            expires_ms: expires_ms(cert).unwrap_or_default(),
            fingerprint: fingerprint(cert).unwrap_or_default(),
        }
    }
}

fn expires_ms(cert: &X509Ref) -> Result<i64> {
    let epoch = openssl::asn1::Asn1Time::from_unix(0)?;
    let diff = epoch.diff(cert.not_after())?;
    Ok((i64::from(diff.days) * 86_400 + i64::from(diff.secs)) * 1000)
}

pub(super) fn fingerprint(cert: &X509Ref) -> Result<String> {
    let digest = cert
        .digest(MessageDigest::sha256())
        .map_err(|_| anyhow!("no fingerprint"))?;
    Ok(digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":"))
}
