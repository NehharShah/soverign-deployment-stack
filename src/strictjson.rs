#![forbid(unsafe_code)]
//! A strict JSON subset shared by the parsers that must never use
//! serde's derived last-write-wins: objects, arrays, strings and
//! unsigned integers only, bounded depth, and EVERY key unique — a
//! duplicated key refuses with `StrictError::DuplicateKey`, a named
//! class each consuming parser maps onto its own error vocabulary.
//!
//! Consumers walk the value tree with their own schema rules; this
//! module carries no schema knowledge. The depth bound (8) covers the
//! deepest consumer schema (SPDX/SLSA digest maps parse at level 7-8);
//! it is a measured bound, not aspirational.

pub(crate) const MAX_JSON_DEPTH: usize = 8;

/// Why a strict-JSON parse refused. Only two shapes exist: the input is
/// not well-formed JSON within the subset, or an object carried the
/// same key twice (the cross-parser ambiguity that must refuse).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StrictError {
    Malformed,
    DuplicateKey,
}

pub(crate) struct StrictValue {
    pub object: Vec<(String, StrictValue)>,
    pub array: Vec<StrictValue>,
    pub string: Option<String>,
    pub number: Option<u64>,
    pub null: bool,
}

impl StrictValue {
    pub(crate) fn is_null(&self) -> bool {
        self.null
    }

    pub(crate) fn object(&self) -> Option<&[(String, StrictValue)]> {
        if !self.null && self.array.is_empty() && self.string.is_none() && self.number.is_none() {
            Some(&self.object)
        } else {
            None
        }
    }

    pub(crate) fn array(&self) -> Option<&[StrictValue]> {
        if !self.null && self.object.is_empty() && self.string.is_none() && self.number.is_none() {
            Some(&self.array)
        } else {
            None
        }
    }

    pub(crate) fn string(&self) -> Option<&str> {
        self.string.as_deref()
    }

    pub(crate) fn unsigned(&self) -> Option<u64> {
        self.number
    }

    pub(crate) fn field<'v>(&'v self, name: &str) -> Option<&'v StrictValue> {
        self.object
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    }
}

pub(crate) struct StrictParser<'a> {
    bytes: &'a [u8],
    position: usize,
    depth: usize,
}

impl<'a> StrictParser<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            position: 0,
            depth: 0,
        }
    }

    pub(crate) fn parse_document(mut self) -> Result<StrictValue, StrictError> {
        let value = self.parse_value()?;
        self.skip_ws();
        if self.position != self.bytes.len() {
            return Err(StrictError::Malformed);
        }
        Ok(value)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn expect(&mut self, byte: u8) -> Result<(), StrictError> {
        if self.peek() == Some(byte) {
            self.position += 1;
            Ok(())
        } else {
            Err(StrictError::Malformed)
        }
    }

    fn skip_ws(&mut self) {
        while matches!(
            self.peek(),
            Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'\r')
        ) {
            self.position += 1;
        }
    }

    fn parse_unsigned(&mut self) -> Result<u64, StrictError> {
        let start = self.position;
        while matches!(self.peek(), Some(byte) if byte.is_ascii_digit()) {
            self.position += 1;
        }
        if start == self.position {
            return Err(StrictError::Malformed);
        }
        std::str::from_utf8(&self.bytes[start..self.position])
            .map_err(|_| StrictError::Malformed)?
            .parse::<u64>()
            .map_err(|_| StrictError::Malformed)
    }

    fn parse_string(&mut self) -> Result<String, StrictError> {
        self.expect(b'"')?;
        let start = self.position;
        while let Some(byte) = self.peek() {
            match byte {
                b'"' => {
                    let text = std::str::from_utf8(&self.bytes[start..self.position])
                        .map_err(|_| StrictError::Malformed)?
                        .to_owned();
                    self.position += 1;
                    return Ok(text);
                }
                0x00..=0x1f | 0x7f | b'\\' => return Err(StrictError::Malformed),
                _ => self.position += 1,
            }
        }
        Err(StrictError::Malformed)
    }

    fn parse_value(&mut self) -> Result<StrictValue, StrictError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            self.depth -= 1;
            return Err(StrictError::Malformed);
        }
        self.skip_ws();
        let value = match self.peek() {
            Some(b'n') => {
                // The JSON null literal (sigstore's optional map is
                // marshaled without omitempty).
                for expected in b"null" {
                    self.expect(*expected)?;
                }
                StrictValue {
                    object: Vec::new(),
                    array: Vec::new(),
                    string: None,
                    number: None,
                    null: true,
                }
            }
            Some(b'{') => {
                self.expect(b'{')?;
                let mut object: Vec<(String, StrictValue)> = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.position += 1;
                } else {
                    loop {
                        self.skip_ws();
                        let key = self.parse_string()?;
                        self.skip_ws();
                        self.expect(b':')?;
                        let item = self.parse_value()?;
                        if object.iter().any(|(name, _)| name == &key) {
                            self.depth -= 1;
                            return Err(StrictError::DuplicateKey);
                        }
                        object.push((key, item));
                        self.skip_ws();
                        match self.peek() {
                            Some(b',') => self.position += 1,
                            Some(b'}') => {
                                self.position += 1;
                                break;
                            }
                            _ => {
                                self.depth -= 1;
                                return Err(StrictError::Malformed);
                            }
                        }
                    }
                }
                StrictValue {
                    object,
                    array: Vec::new(),
                    string: None,
                    number: None,
                    null: false,
                }
            }
            Some(b'[') => {
                self.expect(b'[')?;
                let mut array = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.position += 1;
                } else {
                    loop {
                        self.skip_ws();
                        array.push(self.parse_value()?);
                        self.skip_ws();
                        match self.peek() {
                            Some(b',') => self.position += 1,
                            Some(b']') => {
                                self.position += 1;
                                break;
                            }
                            _ => {
                                self.depth -= 1;
                                return Err(StrictError::Malformed);
                            }
                        }
                    }
                }
                StrictValue {
                    object: Vec::new(),
                    array,
                    string: None,
                    number: None,
                    null: false,
                }
            }
            Some(b'"') => {
                let string = self.parse_string()?;
                StrictValue {
                    object: Vec::new(),
                    array: Vec::new(),
                    string: Some(string),
                    number: None,
                    null: false,
                }
            }
            Some(byte) if byte.is_ascii_digit() => {
                let number = self.parse_unsigned()?;
                StrictValue {
                    object: Vec::new(),
                    array: Vec::new(),
                    string: None,
                    number: Some(number),
                    null: false,
                }
            }
            _ => {
                self.depth -= 1;
                return Err(StrictError::Malformed);
            }
        };
        self.depth -= 1;
        Ok(value)
    }
}
