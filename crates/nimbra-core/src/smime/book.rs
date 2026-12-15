//! The certificates mail can be encrypted to: one for each address, the newest that came
//! in a trusted signature from it (or the user imported as their own). Kept in an app-wide
//! encrypted store, so every account's mail adds to it and can use it.

use std::collections::HashMap;
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use openssl::x509::{X509, X509Ref};
use serde::{Deserialize, Serialize};

use super::MissingCertificates;
use super::cms::{expired, for_mail};
use crate::store::Store;

const RECORD: &str = "certificates";

/// Each address's certificate (lowercase address to DER, base64).
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Book {
    people: HashMap<String, String>,
}

impl Book {
    fn certificate(&self, address: &str) -> Option<X509> {
        let der = STANDARD.decode(self.people.get(address)?).ok()?;
        X509::from_der(&der).ok().filter(|cert| !expired(cert))
    }
}

/// The app-wide store the book is kept in, opened once a run.
fn store() -> Option<&'static Store> {
    static STORE: OnceLock<Option<Store>> = OnceLock::new();
    STORE
        .get_or_init(|| {
            #[cfg(test)]
            return Some(Store::temp());
            #[cfg(not(test))]
            Store::open_shared("smime").ok()
        })
        .as_ref()
}

/// Keeps `cert` for `address` (`learn`), or for each address it is for (`learn_own`),
/// unless the one kept outlives it.
fn keep(cert: &X509Ref, addresses: &[String]) {
    if !for_mail(cert) || expired(cert) {
        return;
    }
    let (Some(store), Ok(der)) = (store(), cert.to_der()) else {
        return;
    };
    let _ = store.update(RECORD, |book: &mut Book| {
        for address in addresses {
            let newer = book.certificate(address).is_none_or(|kept| {
                kept.not_after()
                    .compare(cert.not_after())
                    .is_ok_and(|order| order.is_lt())
            });
            if newer {
                book.people.insert(address.clone(), STANDARD.encode(&der));
            }
        }
    });
}

/// Keeps the certificate a trusted signature from `address` was made with.
pub(crate) fn learn(cert: &X509Ref, address: &str) {
    keep(cert, &[address.trim().to_lowercase()]);
}

/// Keeps the user's own certificate, for each address it is for.
pub(super) fn learn_own(cert: &X509Ref) {
    keep(cert, &super::Certificate::of(cert).addresses);
}

/// The certificate to encrypt to for each of `addresses`, or which have none.
pub(super) fn certificates(addresses: &[String]) -> Result<Vec<X509>, MissingCertificates> {
    let book: Book = store()
        .and_then(|store| store.load(RECORD))
        .unwrap_or_default();
    let mut certs = Vec::new();
    let mut missing = Vec::new();
    for address in addresses {
        let address = address.trim().to_lowercase();
        match book.certificate(&address) {
            Some(cert) => certs.push(cert),
            None => missing.push(address),
        }
    }
    if missing.is_empty() {
        Ok(certs)
    } else {
        Err(MissingCertificates(missing))
    }
}

/// Which of `addresses` mail cannot be encrypted to yet: no trusted signature from them
/// brought a certificate that is still valid. Blocking (disk).
pub fn missing_certificates(addresses: &[String]) -> Vec<String> {
    certificates(addresses)
        .err()
        .map(|missing| missing.0)
        .unwrap_or_default()
}
