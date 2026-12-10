//! The one-line text form of a variable binding, `oid=value`, that a
//! Stream of bindings is made of — one line each, newline-terminated.
//!
//! Numbers are digits, identifiers are dotted, text is as it is, other
//! octets are `0x` hex and NULL is nothing. Reading goes the other way with
//! one ambiguity accepted: text that happens to be digits or dotted numbers
//! reads back as an INTEGER or an OBJECT IDENTIFIER.

use std::fmt;
use std::net::Ipv4Addr;

use crate::ber::{self, Value};
use crate::pdu::Binding;
use transport::error::{Result, protocol_error};

/// A value as a Stream line writes it, written where it is shown rather
/// than built as text of its own.
struct Text<'a>(&'a Value);

impl fmt::Display for Text<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Value::Integer(n) => write!(f, "{n}"),
            Value::Unsigned(_, n) => write!(f, "{n}"),
            Value::Null => Ok(()),
            Value::Oid(arcs) => f.write_str(&asn1::dotted(arcs)),
            Value::IpAddress(octets) => write!(f, "{}", Ipv4Addr::from(*octets)),
            Value::Exception(0x80) => f.write_str("noSuchObject"),
            Value::Exception(0x81) => f.write_str("noSuchInstance"),
            Value::Exception(_) => f.write_str("endOfMibView"),
            Value::OctetString(bytes) => match str::from_utf8(bytes) {
                Ok(text) if !text.is_empty() && !text.chars().any(char::is_control) => {
                    f.write_str(text)
                }
                _ => write!(f, "0x{}", codec::hex::encode(bytes)),
            },
            other => write!(f, "0x{}", codec::hex::encode(&ber::to_bytes(other))),
        }
    }
}

/// Bindings as the Stream writes them: one `oid=value` line each.
struct Lines<'a>(&'a [Binding]);

impl fmt::Display for Lines<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for binding in self.0 {
            writeln!(f, "{}={}", asn1::dotted(&binding.oid), Text(&binding.value))?;
        }
        Ok(())
    }
}

/// A value as a Stream line writes it.
#[must_use]
pub fn render_value(value: &Value) -> String {
    Text(value).to_string()
}

/// The value a Stream line means.
#[must_use]
pub fn parse_value(text: &str) -> Value {
    let text = text.trim_end_matches('\r');
    if text.is_empty() {
        return Value::Null;
    }
    if let Ok(n) = text.parse::<i64>() {
        return Value::Integer(n);
    }
    if let Some(bytes) = text
        .strip_prefix("0x")
        .and_then(|digits| codec::hex::decode(digits).ok())
    {
        return Value::OctetString(bytes);
    }
    if let Some(arcs) = asn1::read_dotted(text).filter(|_| text.contains('.')) {
        return Value::Oid(arcs);
    }
    Value::OctetString(text.as_bytes().to_vec())
}

/// `bindings` as the Stream: one `oid=value` line each, newline-terminated,
/// written into one buffer.
#[must_use]
pub fn render(bindings: &[Binding]) -> Vec<u8> {
    Lines(bindings).to_string().into_bytes()
}

/// The bindings a Stream of `oid=value` lines names; blank lines skipped.
///
/// # Errors
/// A line that is not UTF-8 or not a binding.
pub fn parse_lines(bytes: &[u8]) -> Result<Vec<Binding>> {
    let text = str::from_utf8(bytes)
        .map_err(|e| protocol_error(format!("bindings that are not UTF-8 text: {e}")))?;
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(Binding::parse)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn each_shape_writes_and_reads() {
        assert_eq!(render_value(&Value::IpAddress([10, 0, 0, 1])), "10.0.0.1");
        assert_eq!(render_value(&Value::Exception(0x80)), "noSuchObject");
        assert_eq!(render_value(&Value::Exception(0x82)), "endOfMibView");
        assert_eq!(render_value(&Value::Sequence(vec![])), "0x3000");
        assert_eq!(render_value(&Value::OctetString(vec![0, 1])), "0x0001");
        assert_eq!(render_value(&Value::OctetString(vec![])), "0x");
        assert_eq!(render_value(&Value::Unsigned(0x41, 7)), "7");
        assert_eq!(render_value(&Value::Integer(-12)), "-12");
        assert_eq!(render_value(&Value::Null), "");
        assert_eq!(parse_value(""), Value::Null);
        assert_eq!(parse_value("-3\r"), Value::Integer(-3));
        assert_eq!(parse_value("0x00ff"), Value::OctetString(vec![0, 0xff]));
        assert_eq!(parse_value("0xzz"), Value::OctetString(b"0xzz".to_vec()));
        assert_eq!(parse_value("1.3.6"), Value::Oid(vec![1, 3, 6]));
        assert_eq!(parse_value("up"), Value::OctetString(b"up".to_vec()));
        let bindings = parse_lines(b"1.3=a\n\n1.4=2\r\n").expect("lines");
        assert_eq!(bindings.len(), 2);
        assert_eq!(render(&bindings), b"1.3=a\n1.4=2\n");
        assert_eq!(render(&[]), b"");
        assert_matches!(parse_lines(&[0xff, b'=']), Err(_), "not text");
        assert_matches!(parse_lines(b"1.3"), Err(_), "no equals");
    }
}
