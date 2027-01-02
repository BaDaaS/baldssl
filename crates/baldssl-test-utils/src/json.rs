//! Reading the JSON test vectors of NIST's [ACVP] and of [Wycheproof]
//! ([RFC 8259], The JavaScript Object Notation): objects, arrays, strings,
//! numbers, booleans and null. A number keeps the text it was written with,
//! since the vectors' numbers are identifiers and lengths, read as integers.
//! A malformed file is a bug in the fixtures: the reader panics, saying
//! where.
//!
//! [ACVP]: https://github.com/usnistgov/ACVP-Server
//! [Wycheproof]: https://github.com/C2SP/wycheproof
//! [RFC 8259]: https://www.rfc-editor.org/rfc/rfc8259

/// A JSON value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number, as written.
    Number(String),
    /// A string, its escapes resolved.
    String(String),
    /// An array.
    Array(Vec<Value>),
    /// An object, its members in order.
    Object(Vec<(String, Value)>),
}

impl Value {
    /// The member `name` of an object.
    ///
    /// # Panics
    ///
    /// If this is not an object, or it has no such member.
    #[must_use]
    pub fn get(&self, name: &str) -> &Value {
        self.get_opt(name).unwrap_or_else(|| {
            panic!("JSON: no member {name:?} in {self:.80?}")
        })
    }

    /// The member `name` of an object, `None` when there is none or this is
    /// not an object.
    #[must_use]
    pub fn get_opt(&self, name: &str) -> Option<&Value> {
        match self {
            Value::Object(members) => {
                members.iter().find(|(n, _)| n == name).map(|(_, v)| v)
            }
            Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::String(_)
            | Value::Array(_) => None,
        }
    }

    /// The elements of an array.
    ///
    /// # Panics
    ///
    /// If this is not an array.
    #[must_use]
    pub fn array(&self) -> &[Value] {
        match self {
            Value::Array(items) => items,
            Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::String(_)
            | Value::Object(_) => panic!("JSON: not an array: {self:.80?}"),
        }
    }

    /// A string.
    ///
    /// # Panics
    ///
    /// If this is not a string.
    #[must_use]
    pub fn str(&self) -> &str {
        match self {
            Value::String(s) => s,
            Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::Array(_)
            | Value::Object(_) => panic!("JSON: not a string: {self:.80?}"),
        }
    }

    /// A boolean.
    ///
    /// # Panics
    ///
    /// If this is not a boolean.
    #[must_use]
    pub fn bool(&self) -> bool {
        match self {
            Value::Bool(b) => *b,
            Value::Null
            | Value::Number(_)
            | Value::String(_)
            | Value::Array(_)
            | Value::Object(_) => panic!("JSON: not a boolean: {self:.80?}"),
        }
    }

    /// A non-negative integer.
    ///
    /// # Panics
    ///
    /// If this is not a number written as a non-negative integer that fits.
    #[must_use]
    pub fn u64(&self) -> u64 {
        match self {
            Value::Number(n) => {
                n.parse().unwrap_or_else(|_| panic!("JSON: not a u64: {n}"))
            }
            Value::Null
            | Value::Bool(_)
            | Value::String(_)
            | Value::Array(_)
            | Value::Object(_) => panic!("JSON: not a number: {self:.80?}"),
        }
    }
}

/// The value of a whole JSON text.
///
/// # Panics
///
/// If `text` is not one JSON value, with only white space around it.
#[must_use]
pub fn parse(text: &str) -> Value {
    let mut reader = Reader {
        bytes: text.as_bytes(),
        at: 0,
    };
    let value = reader.value();
    reader.space();
    assert!(
        reader.at == reader.bytes.len(),
        "JSON: trailing bytes at {}",
        reader.at
    );
    value
}

/// A position in a JSON text.
struct Reader<'a> {
    /// The text.
    bytes: &'a [u8],
    /// The next byte to read.
    at: usize,
}

impl Reader<'_> {
    /// The next byte, without taking it.
    fn peek(&self) -> u8 {
        *self
            .bytes
            .get(self.at)
            .unwrap_or_else(|| panic!("JSON: unexpected end at {}", self.at))
    }

    /// Takes the next byte, which must be `byte`.
    fn expect(&mut self, byte: u8) {
        let got = self.peek();
        assert!(
            got == byte,
            "JSON: expected {:?} at {}, found {:?}",
            char::from(byte),
            self.at,
            char::from(got)
        );
        self.at += 1;
    }

    /// Skips white space.
    fn space(&mut self) {
        while self
            .bytes
            .get(self.at)
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        {
            self.at += 1;
        }
    }

    /// Takes `word`, which must come next.
    fn word(&mut self, word: &[u8]) {
        for &b in word {
            self.expect(b);
        }
    }

    /// One value.
    fn value(&mut self) -> Value {
        self.space();
        match self.peek() {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Value::String(self.string()),
            b't' => {
                self.word(b"true");
                Value::Bool(true)
            }
            b'f' => {
                self.word(b"false");
                Value::Bool(false)
            }
            b'n' => {
                self.word(b"null");
                Value::Null
            }
            _ => self.number(),
        }
    }

    /// An object, from its `{`.
    fn object(&mut self) -> Value {
        self.expect(b'{');
        let mut members = Vec::new();
        self.space();
        if self.peek() == b'}' {
            self.at += 1;
            return Value::Object(members);
        }
        loop {
            self.space();
            let name = self.string();
            self.space();
            self.expect(b':');
            let value = self.value();
            members.push((name, value));
            self.space();
            if self.peek() == b',' {
                self.at += 1;
            } else {
                self.expect(b'}');
                return Value::Object(members);
            }
        }
    }

    /// An array, from its `[`.
    fn array(&mut self) -> Value {
        self.expect(b'[');
        let mut items = Vec::new();
        self.space();
        if self.peek() == b']' {
            self.at += 1;
            return Value::Array(items);
        }
        loop {
            items.push(self.value());
            self.space();
            if self.peek() == b',' {
                self.at += 1;
            } else {
                self.expect(b']');
                return Value::Array(items);
            }
        }
    }

    /// A string, from its opening quote, its escapes resolved.
    fn string(&mut self) -> String {
        self.expect(b'"');
        let mut out = Vec::new();
        loop {
            let b = self.peek();
            self.at += 1;
            match b {
                b'"' => break,
                b'\\' => {
                    let e = self.peek();
                    self.at += 1;
                    match e {
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.at..self.at + 4)
                                .and_then(|h| core::str::from_utf8(h).ok())
                                .and_then(|h| u32::from_str_radix(h, 16).ok())
                                .unwrap_or_else(|| {
                                    panic!("JSON: bad \\u at {}", self.at)
                                });
                            self.at += 4;
                            let c = char::from_u32(hex)
                                .unwrap_or(char::REPLACEMENT_CHARACTER);
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(
                                c.encode_utf8(&mut buf).as_bytes(),
                            );
                        }
                        _ => panic!("JSON: bad escape at {}", self.at),
                    }
                }
                _ => out.push(b),
            }
        }
        String::from_utf8(out)
            .unwrap_or_else(|_| panic!("JSON: a string is not UTF-8"))
    }

    /// A number, as written: a sign, digits, a fraction and an exponent.
    fn number(&mut self) -> Value {
        let start = self.at;
        while self.bytes.get(self.at).is_some_and(|b| {
            matches!(b, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
        }) {
            self.at += 1;
        }
        assert!(self.at > start, "JSON: unexpected byte at {start}");
        let text = self
            .bytes
            .get(start..self.at)
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or_else(|| panic!("JSON: a number is not ASCII"));
        Value::Number(text.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::{Value, parse};

    #[test]
    fn values() {
        let v = parse(
            r#" { "a": [1, true, null, "x\"\u0041"], "b": {}, "c": [] } "#,
        );
        assert_eq!(v.get("a").array()[0].u64(), 1);
        assert!(v.get("a").array()[1].bool());
        assert_eq!(v.get("a").array()[2], Value::Null);
        assert_eq!(v.get("a").array()[3].str(), "x\"A");
        assert_eq!(v.get("b"), &Value::Object(Vec::new()));
        assert_eq!(v.get("c").array().len(), 0);
        assert_eq!(v.get_opt("d"), None);
    }

    #[test]
    #[should_panic(expected = "trailing bytes")]
    fn trailing_bytes() {
        let _ = parse("[] x");
    }

    #[test]
    #[should_panic(expected = "unexpected end")]
    fn truncated() {
        let _ = parse("{\"a\": [1, 2");
    }
}
