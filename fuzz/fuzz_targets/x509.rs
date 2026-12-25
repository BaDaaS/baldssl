//! Certificate decoding and every printer, in every compatibility profile.
#![no_main]

use baldssl_core::text::Text;
use baldssl_x509::{Certificate, Compat, TextLayout};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(cert) = Certificate::from_der(data) {
        assert_eq!(cert.der, data);
        for compat in Compat::ALL {
            if let Ok(layout) = TextLayout::try_from(compat) {
                let _ = cert.to_text(layout);
                let _ = cert.issuer.to_text(layout.name_layout());
                let _ = cert.subject.to_text(layout.name_layout());
            }
        }
    }
});
