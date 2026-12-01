//! Minimal, zero-dependency ASCII-safe UTF-8 JSON serializer & parser.

#[derive(Debug, Clone, PartialEq)]
pub enum J {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    pub fn obj() -> Self {
        J::Obj(Vec::new())
    }
    pub fn s(v: impl Into<String>) -> Self {
        J::Str(v.into())
    }
    pub fn n(v: u64) -> Self {
        J::Num(v as f64)
    }
    pub fn i(v: i64) -> Self {
        J::Num(v as f64)
    }
    pub fn b(v: bool) -> Self {
        J::Bool(v)
    }
    pub fn get(&self, key: &str) -> Option<&J> {
        match self {
            J::Obj(v) => v.iter().find(|(k, _)| k == key).map(|(_, x)| x),
            _ => None,
        }
    }
    pub fn str_of(&self, key: &str) -> Option<&str> {
        match self.get(key) {
            Some(J::Str(s)) => Some(s),
            _ => None,
        }
    }
    pub fn u64_of(&self, key: &str) -> Option<u64> {
        match self.get(key) {
            // Strictly < 2^64 (18446744073709551616.0) so u64::MAX-rounded 2^64 cannot pass (R4-W01)
            Some(J::Num(n))
                if n.is_finite()
                    && *n >= 0.0
                    && *n < 18_446_744_073_709_551_616.0
                    && n.fract() == 0.0 =>
            {
                Some(*n as u64)
            }
            _ => None,
        }
    }
    pub fn i64_of(&self, key: &str) -> Option<i64> {
        match self.get(key) {
            Some(J::Num(n))
                if n.is_finite()
                    && *n >= -9_223_372_036_854_775_808.0
                    && *n < 9_223_372_036_854_775_808.0
                    && n.fract() == 0.0 =>
            {
                Some(*n as i64)
            }
            _ => None,
        }
    }
    #[allow(dead_code)]
    pub fn f64_of(&self, key: &str) -> Option<f64> {
        match self.get(key) {
            Some(J::Num(n)) => Some(*n),
            _ => None,
        }
    }
    pub fn bool_of(&self, key: &str) -> Option<bool> {
        match self.get(key) {
            Some(J::Bool(b)) => Some(*b),
            _ => None,
        }
    }
    pub fn arr_of(&self, key: &str) -> Option<&[J]> {
        match self.get(key) {
            Some(J::Arr(a)) => Some(a),
            _ => None,
        }
    }
    pub fn obj_of(&self, key: &str) -> Option<&[(String, J)]> {
        match self.get(key) {
            Some(J::Obj(o)) => Some(o),
            _ => None,
        }
    }
    pub fn set(&mut self, key: &str, val: J) {
        if let J::Obj(v) = self {
            if let Some(e) = v.iter_mut().find(|(k, _)| k == key) {
                e.1 = val;
            } else {
                v.push((key.to_string(), val));
            }
        }
    }
    pub fn with(mut self, key: &str, val: J) -> Self {
        self.set(key, val);
        self
    }
    pub fn to_json(&self) -> String {
        let mut o = String::new();
        write_json(self, &mut o);
        o
    }
}

fn write_json(j: &J, o: &mut String) {
    match j {
        J::Null => o.push_str("null"),
        J::Bool(b) => o.push_str(if *b { "true" } else { "false" }),
        J::Num(n) => {
            if !n.is_finite() {
                o.push_str("null");
            } else if n.fract() == 0.0 && n.abs() < 9.0e15 {
                o.push_str(&format!("{}", *n as i64));
            } else {
                o.push_str(&format!("{n}"));
            }
        }
        J::Str(s) => write_str(s, o),
        J::Arr(v) => {
            o.push('[');
            for (i, x) in v.iter().enumerate() {
                if i > 0 {
                    o.push(',');
                }
                write_json(x, o);
            }
            o.push(']');
        }
        J::Obj(v) => {
            o.push('{');
            for (i, (k, x)) in v.iter().enumerate() {
                if i > 0 {
                    o.push(',');
                }
                write_str(k, o);
                o.push(':');
                write_json(x, o);
            }
            o.push('}');
        }
    }
}

fn write_str(s: &str, o: &mut String) {
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    o.push_str(&format!("\\u{:04x}", *u));
                }
            }
            c => o.push(c),
        }
    }
    o.push('"');
}

/// Strict JSON parser limits preventing AST memory amplification bombs (R5-04 + R6-04).
pub const MAX_JSON_DEPTH: usize = 32;
pub const MAX_JSON_NODES: usize = 200_000;
pub const MAX_JSON_STR_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_JSON_MEM_BUDGET_BYTES: usize = 24 * 1024 * 1024;

pub fn parse_json(text: &str) -> Result<J, String> {
    parse_json_bounded(text, DEFAULT_JSON_MEM_BUDGET_BYTES)
}

/// Incrementally charges every AST node, Vec slot growth, and String buffer BEFORE allocation (R6-04).
pub fn parse_json_bounded(text: &str, max_mem_bytes: usize) -> Result<J, String> {
    let mut p = Parser {
        b: text.as_bytes(),
        i: 0,
        nodes: 0,
        str_bytes: 0,
        mem_bytes: 0,
        max_mem_bytes,
    };
    let v = p.value(0)?;
    p.ws();
    if p.i != p.b.len() {
        return Err(format!("JSON trailing bytes at {}", p.i));
    }
    Ok(v)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
    nodes: usize,
    str_bytes: usize,
    mem_bytes: usize,
    max_mem_bytes: usize,
}

impl Parser<'_> {
    fn charge(&mut self, bytes: usize) -> Result<(), String> {
        self.mem_bytes = self.mem_bytes.saturating_add(bytes);
        if self.mem_bytes > self.max_mem_bytes {
            return Err(format!(
                "F-LIMIT: JSON AST memory exceeds {} bytes budget",
                self.max_mem_bytes
            ));
        }
        Ok(())
    }
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\r' | b'\n') {
            self.i += 1;
        }
    }
    fn err<T>(&self, what: &str) -> Result<T, String> {
        Err(format!("JSON error: {what} at {}", self.i))
    }
    fn lit(&mut self, word: &str, v: J) -> Result<J, String> {
        if self.b[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Ok(v)
        } else {
            self.err("unexpected literal")
        }
    }
    fn value(&mut self, depth: usize) -> Result<J, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("F-LIMIT: JSON max depth exceeded".into());
        }
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return Err(format!("F-LIMIT: JSON exceeds {MAX_JSON_NODES} nodes"));
        }
        // Charge 2x size_of::<J>() to account for enum storage + amortized Vec growth headroom
        self.charge(std::mem::size_of::<J>().saturating_mul(2))?;
        self.ws();
        match self.b.get(self.i).copied() {
            None => self.err("unexpected EOF"),
            Some(b'{') => {
                self.i += 1;
                let mut v = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(J::Obj(v));
                }
                loop {
                    self.ws();
                    let k = self.string()?;
                    self.ws();
                    if self.b.get(self.i) != Some(&b':') {
                        return self.err("expected ':'");
                    }
                    self.i += 1;
                    let x = self.value(depth + 1)?;
                    // Charge 2x tuple slot for Vec<(String, J)> growth headroom BEFORE push
                    self.charge(std::mem::size_of::<(String, J)>().saturating_mul(2))?;
                    v.push((k, x));
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(J::Obj(v));
                        }
                        _ => return self.err("expected ',' or '}'"),
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                let mut v = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(J::Arr(v));
                }
                loop {
                    let x = self.value(depth + 1)?;
                    self.charge(std::mem::size_of::<J>().saturating_mul(2))?;
                    v.push(x);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(J::Arr(v));
                        }
                        _ => return self.err("expected ',' or ']'"),
                    }
                }
            }
            Some(b'"') => Ok(J::Str(self.string()?)),
            Some(b't') => self.lit("true", J::Bool(true)),
            Some(b'f') => self.lit("false", J::Bool(false)),
            Some(b'n') => self.lit("null", J::Null),
            Some(_) => self.number(),
        }
    }
    fn number(&mut self) -> Result<J, String> {
        let s = self.i;
        while self.i < self.b.len()
            && matches!(
                self.b[self.i],
                b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
            )
        {
            self.i += 1;
        }
        let t = std::str::from_utf8(&self.b[s..self.i]).unwrap_or("");
        match t.parse::<f64>() {
            Ok(n) if n.is_finite() => Ok(J::Num(n)),
            _ => self.err("invalid or non-finite number"),
        }
    }
    fn hex4(&mut self) -> Result<u32, String> {
        if self.i + 4 > self.b.len() {
            return self.err("short \\u escape");
        }
        let t = std::str::from_utf8(&self.b[self.i..self.i + 4]).unwrap_or("");
        match u32::from_str_radix(t, 16) {
            Ok(v) => {
                self.i += 4;
                Ok(v)
            }
            Err(_) => self.err("invalid hex in \\u"),
        }
    }
    fn string(&mut self) -> Result<String, String> {
        if self.b.get(self.i) != Some(&b'"') {
            return self.err("expected string");
        }
        self.i += 1;
        let mut out = Vec::new();
        let mut charged = 0usize;
        // Charge Vec capacity growth BEFORE pushing bytes (R7-04)
        let ensure_str_cap = |p: &mut Parser<'_>,
                              out: &mut Vec<u8>,
                              charged: &mut usize,
                              add: usize|
         -> Result<(), String> {
            let need = out.len().saturating_add(add);
            if need > out.capacity() {
                let next_cap = need.next_power_of_two().max(32);
                let delta = next_cap.saturating_sub(*charged);
                if delta > 0 {
                    p.charge(delta)?;
                    *charged = next_cap;
                }
                out.reserve_exact(next_cap.saturating_sub(out.len()));
            } else if need > *charged {
                let delta = need.saturating_sub(*charged);
                p.charge(delta)?;
                *charged = need;
            }
            Ok(())
        };
        loop {
            let Some(c) = self.b.get(self.i).copied() else {
                return self.err("unterminated string");
            };
            self.i += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let Some(e) = self.b.get(self.i).copied() else {
                        return self.err("short escape");
                    };
                    self.i += 1;
                    let ch = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi)
                                && self.b[self.i..].starts_with(b"\\u")
                            {
                                self.i += 2;
                                let lo = self.hex4()?;
                                if (0xDC00..0xE000).contains(&lo) {
                                    0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                                } else {
                                    0xFFFD
                                }
                            } else {
                                hi
                            };
                            char::from_u32(cp).unwrap_or('\u{FFFD}')
                        }
                        _ => return self.err("unknown escape"),
                    };
                    let mut buf = [0u8; 4];
                    let enc = ch.encode_utf8(&mut buf).as_bytes();
                    ensure_str_cap(self, &mut out, &mut charged, enc.len())?;
                    out.extend_from_slice(enc);
                }
                c => {
                    ensure_str_cap(self, &mut out, &mut charged, 1)?;
                    out.push(c);
                }
            }
        }
        let s =
            String::from_utf8(out).map_err(|_| format!("invalid UTF-8 string at {}", self.i))?;
        self.str_bytes = self.str_bytes.saturating_add(s.len());
        if self.str_bytes > MAX_JSON_STR_BYTES {
            return Err(format!(
                "F-LIMIT: JSON string payload exceeds {MAX_JSON_STR_BYTES} bytes"
            ));
        }
        let extra = s.capacity().saturating_sub(charged).saturating_add(32);
        self.charge(extra)?;
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_enforces_depth_and_node_limits() {
        let deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 2),
            "]".repeat(MAX_JSON_DEPTH + 2)
        );
        let err = parse_json(&deep).unwrap_err();
        assert!(err.starts_with("F-LIMIT:"), "got {err}");

        let many = format!(
            "[{}]",
            std::iter::repeat_n("0", MAX_JSON_NODES + 5)
                .collect::<Vec<_>>()
                .join(",")
        );
        let err2 = parse_json(&many).unwrap_err();
        assert!(err2.starts_with("F-LIMIT:"), "got {err2}");

        let big_str = format!("\"{}\"", "a".repeat(4096));
        let err3 = parse_json_bounded(&big_str, 1024).unwrap_err();
        assert!(err3.starts_with("F-LIMIT:"), "got {err3}");

        let many_small = format!(
            "[{}]",
            std::iter::repeat_n("1", 100).collect::<Vec<_>>().join(",")
        );
        let err4 = parse_json_bounded(&many_small, 512).unwrap_err();
        assert!(err4.starts_with("F-LIMIT:"), "got {err4}");
    }
}
