//! The certificate authorities a signature is trusted through: the system's own, as the
//! user's other mail apps see them. Gathered once a run.
//!
//! - Linux: OpenSSL's default places, the distribution's bundle (`/etc/ssl/certs`), which
//!   carries the authorities trusted for mail.
//! - macOS: the system's roots and those an administrator or the user added, less any
//!   the user set to never trust.
//! - Windows: the user's trusted roots.
//! - Elsewhere (iOS, Android) none yet: an intact signature is `Untrusted` there.

use std::sync::OnceLock;

use openssl::x509::store::{X509Store, X509StoreBuilder};

/// The system's authorities, or `None` when there are none to be had.
pub(super) fn store() -> Option<&'static X509Store> {
    static STORE: OnceLock<Option<X509Store>> = OnceLock::new();
    STORE.get_or_init(|| build().ok().flatten()).as_ref()
}

fn build() -> anyhow::Result<Option<X509Store>> {
    let mut builder = X509StoreBuilder::new()?;
    // Tests trust their own authority alone, never the machine's.
    #[cfg(test)]
    let added = builder
        .add_cert(super::tests::authority().cert.clone())
        .is_ok();
    #[cfg(not(test))]
    let added = add_system_roots(&mut builder)?;
    Ok(added.then(|| builder.build()))
}

#[cfg(target_os = "linux")]
#[cfg_attr(test, allow(dead_code))]
fn add_system_roots(builder: &mut X509StoreBuilder) -> anyhow::Result<bool> {
    builder.set_default_paths()?;
    Ok(true)
}

#[cfg(target_os = "macos")]
#[cfg_attr(test, allow(dead_code))]
fn add_system_roots(builder: &mut X509StoreBuilder) -> anyhow::Result<bool> {
    use security_framework::trust_settings::{Domain, TrustSettings, TrustSettingsForCertificate};
    let mut added = false;
    for domain in [Domain::System, Domain::Admin, Domain::User] {
        let settings = TrustSettings::new(domain);
        let Ok(certs) = settings.iter() else {
            continue;
        };
        for cert in certs {
            let denied = domain != Domain::System
                && matches!(
                    settings.tls_trust_settings_for_certificate(&cert),
                    Ok(Some(TrustSettingsForCertificate::Deny))
                );
            if denied {
                continue;
            }
            if let Ok(cert) = openssl::x509::X509::from_der(&cert.to_der()) {
                // The same root may be in more than one domain: OpenSSL refuses the second.
                added |= builder.add_cert(cert).is_ok();
            }
        }
    }
    Ok(added)
}

#[cfg(target_os = "windows")]
#[cfg_attr(test, allow(dead_code))]
fn add_system_roots(builder: &mut X509StoreBuilder) -> anyhow::Result<bool> {
    let mut added = false;
    for cert in schannel::cert_store::CertStore::open_current_user("ROOT")?.certs() {
        if let Ok(cert) = openssl::x509::X509::from_der(cert.to_der()) {
            added |= builder.add_cert(cert).is_ok();
        }
    }
    Ok(added)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
#[cfg_attr(test, allow(dead_code))]
fn add_system_roots(_builder: &mut X509StoreBuilder) -> anyhow::Result<bool> {
    Ok(false)
}
