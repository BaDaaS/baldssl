//! The values of the EC options `ec` and `ecparam` share (`apps/ec.c`,
//! `apps/ecparam.c`), each list written once: `-conv_form`
//! ([`Conversion`]) and `-param_enc` ([`ParameterEncoding`]), whose names
//! `opt_string` matches byte for byte ([`crate::args::choice`]).

/// The point conversion forms `-conv_form` takes (`point_format_options`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conversion {
    /// `uncompressed`: `0x04`, then x and y.
    Uncompressed,
    /// `compressed`: `0x02` or `0x03` by the parity of y, then x.
    Compressed,
    /// `hybrid`: `0x06` or `0x07` by the parity of y, then x and y; baldssl
    /// does not write it.
    Hybrid,
}

impl Conversion {
    /// The names `-conv_form` takes, in OpenSSL's order.
    pub const CHOICES: [(&'static str, Conversion); 3] = [
        ("uncompressed", Conversion::Uncompressed),
        ("compressed", Conversion::Compressed),
        ("hybrid", Conversion::Hybrid),
    ];
}

/// The parameter encodings `-param_enc` takes (`asn1_encoding_options`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParameterEncoding {
    /// `named_curve`: the curve's OID, which is how baldssl writes every
    /// curve.
    NamedCurve,
    /// `explicit`: the curve's field, equation, base point and order;
    /// baldssl does not write it.
    Explicit,
}

impl ParameterEncoding {
    /// The names `-param_enc` takes, in OpenSSL's order.
    pub const CHOICES: [(&'static str, ParameterEncoding); 2] = [
        ("named_curve", ParameterEncoding::NamedCurve),
        ("explicit", ParameterEncoding::Explicit),
    ];
}
