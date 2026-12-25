//! Reader for `vectors/codec_vectors.json`, shared with `crates/crypto-diff/tests/codec_digests.rs`,
//! and for `vectors/spend_vectors.json`.
//!
//! Integers are JSON strings there. Byte strings are hex tokens joined by `.`, and `<hex>*<n>`
//! repeats a token `n` times.

pub const VECTORS: &str = include_str!("../../../../vectors/codec_vectors.json");

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Bool(bool),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn vectors() -> Json {
        Json::parse(VECTORS)
    }

    pub fn parse(text: &'static str) -> Json {
        let mut p = Parser {
            rest: text.as_bytes(),
        };
        let value = p.value();
        p.space();
        assert!(p.rest.is_empty(), "data after the JSON value");
        value
    }

    pub fn find(&self, key: &str) -> Option<&Json> {
        let Json::Obj(fields) = self else {
            panic!("not an object: {self:?}")
        };
        fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn get(&self, key: &str) -> &Json {
        self.find(key).unwrap_or_else(|| panic!("no key {key}"))
    }

    pub fn arr(&self) -> &[Json] {
        let Json::Arr(items) = self else {
            panic!("not an array: {self:?}")
        };
        items
    }

    pub fn str(&self) -> &str {
        let Json::Str(s) = self else {
            panic!("not a string: {self:?}")
        };
        s
    }

    pub fn bool(&self) -> bool {
        let Json::Bool(b) = self else {
            panic!("not a boolean: {self:?}")
        };
        *b
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for token in self.str().split('.').filter(|t| !t.is_empty()) {
            let (hex, times) = token.split_once('*').unwrap_or((token, "1"));
            assert_eq!(hex.len() % 2, 0, "odd hex length");
            let part: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            out.extend(part.repeat(times.parse().unwrap()));
        }
        out
    }

    pub fn hash(&self) -> [u8; 32] {
        self.bytes().try_into().expect("32 bytes")
    }
}

struct Parser {
    rest: &'static [u8],
}

impl Parser {
    fn space(&mut self) {
        self.rest = self.rest.trim_ascii_start();
    }

    /// Consumes `token` if it comes next.
    fn eat(&mut self, token: &str) -> bool {
        self.space();
        match self.rest.strip_prefix(token.as_bytes()) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    fn string(&mut self) -> String {
        assert!(self.eat("\""), "expected a string");
        let end = self.rest.iter().position(|&b| b == b'"').unwrap();
        let (text, rest) = self.rest.split_at(end);
        assert!(!text.contains(&b'\\'), "escapes are not supported");
        self.rest = &rest[1..];
        String::from_utf8(text.to_vec()).unwrap()
    }

    fn value(&mut self) -> Json {
        if self.eat("{") {
            let mut fields = Vec::new();
            while !self.eat("}") {
                assert!(fields.is_empty() || self.eat(","), "expected a comma");
                let key = self.string();
                assert!(self.eat(":"), "expected a colon");
                fields.push((key, self.value()));
            }
            Json::Obj(fields)
        } else if self.eat("[") {
            let mut items = Vec::new();
            while !self.eat("]") {
                assert!(items.is_empty() || self.eat(","), "expected a comma");
                items.push(self.value());
            }
            Json::Arr(items)
        } else if self.eat("true") {
            Json::Bool(true)
        } else if self.eat("false") {
            Json::Bool(false)
        } else {
            Json::Str(self.string())
        }
    }
}
