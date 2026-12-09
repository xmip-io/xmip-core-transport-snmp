//! A message as it came, whichever version wrapped it: v2c's community
//! message or v3's.

use std::fmt;

use transport::error::Result;

use crate::pdu::{self, Message, Pdu};
use crate::v3::{self, V3Message};

/// A message as it came, whichever version wrapped it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Envelope {
    V2c(Message),
    V3(V3Message),
}

impl Envelope {
    /// Read `bytes` by the version they open with.
    ///
    /// # Errors
    /// Not BER, not a version spoken, or anything `pdu` and `v3` refuse.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if pdu::version_of(bytes)? == pdu::VERSION_3 {
            v3::decode(bytes).map(Self::V3)
        } else {
            pdu::decode(bytes).map(Self::V2c)
        }
    }

    /// On the wire.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::V2c(message) => pdu::encode(message),
            Self::V3(message) => v3::encode(message),
        }
    }

    #[must_use]
    pub const fn pdu(&self) -> &Pdu {
        match self {
            Self::V2c(message) => &message.pdu,
            Self::V3(message) => &message.pdu,
        }
    }

    /// The answer to this message, in the same wrapping, its PDU the
    /// response with `error_status` ([`Pdu::response`]). The message
    /// answered is taken, so nothing of it is copied.
    #[must_use]
    pub fn answer(self, error_status: i32) -> Self {
        match self {
            Self::V2c(message) => Self::V2c(Message {
                pdu: message.pdu.response(error_status),
                ..message
            }),
            Self::V3(message) => Self::V3(message.answer(error_status)),
        }
    }

    /// What the message was sent under, its security name (RFC 3411) and
    /// version: `community=public&version=2c` or `user=ops&version=3`,
    /// written where it is shown.
    #[must_use]
    pub const fn security(&self) -> impl fmt::Display {
        Security(self)
    }
}

/// [`Envelope::security`], written into the origin it is part of.
struct Security<'a>(&'a Envelope);

impl fmt::Display for Security<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Envelope::V2c(message) => write!(
                f,
                "community={}&version=2c",
                String::from_utf8_lossy(&message.community)
            ),
            Envelope::V3(message) => write!(f, "user={}&version=3", message.user),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_security_names_the_community_or_the_user() {
        let pdu = Pdu::new(pdu::PduType::Trap, 1, vec![]);
        let v2c = Envelope::V2c(Message::v2c("public", pdu.clone()));
        assert_eq!(v2c.security().to_string(), "community=public&version=2c");
        let v3 = Envelope::V3(V3Message::new(1, b"e", "ops", pdu));
        assert_eq!(v3.security().to_string(), "user=ops&version=3");
    }
}
