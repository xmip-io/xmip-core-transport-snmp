# xmip-core-transport-snmp

SNMP transport: the Simple Network Management Protocol, v2c and v3 at noAuthNoPriv, over UDP, the User Datagram Protocol. One trap or inform is one Stream, its variable bindings as `oid=value` lines. A Receive Location is the manager equipment raises its traps at, and a Send Location raises a trap or an inform of its own, or sets one object on an agent. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

## Notifications and sets

A trap's or an inform's Stream is UTF-8 `oid=value` lines, one binding each; bytes that are not UTF-8, or a line that is not a binding, are refused, and an OCTET STRING that is not text is written as `0x` hex. A SET carries its bytes as they are, as one OCTET STRING. An arrival's origin carries what the message header knew: `snmp://peer?community=public&version=2c&trap-oid=1.3.6.1.4.1.9.0.1&pdu=trap`, or `user=ops&version=3` for v3.

A send does what its target says (`target::SnmpTarget`): `snmp://` or `snmp+trap://host:162` raises a trap, `snmp+inform://host:162` an inform that waits for its acknowledgement, `snmp+set://host:161/<oid>` a SET that waits for its response, and a bare `host:port` a trap. The query names `community`, `version` (`2c` or `3`), `user` and `trap-oid`; whichever is absent falls back to the Location's own. A trap's bindings open with `sysUpTime.0` and `snmpTrapOID.0` where its lines do not. A Send Location sends to its whole address (`Configured::own_target`), so its scheme says what each send does. An agent's answer with an error status fails the send as permanent.

A datagram's Basic Encoding Rules (BER) are read by [xmip-core-library-asn1](https://github.com/xmip-io/xmip-core-library-asn1)'s reader (`asn1::ber`), to 64 nested SEQUENCEs and protocol data units (PDUs) at most (`codec::depth`), taking a definite length in any form, as agents write them, and holding an INTEGER to its fewest bytes. A Send Location's request and its answer go through one socket per address family, bound on its first send and kept (`transport::sender::Sender`), whatever came late read off before the next request, so an IPv6 target is reached too. A Receive Location keeps the socket its open binds (`Configured::listening`, `transport::kept::Kept`), so a trap raised between two receives waits for the next; a GET or a SET aimed at it is answered `genErr`, and a stray response is passed over.

## Acknowledgement

An inform is confirmed, so its Response waits for the whole receive cycle: on
Accepted the Response goes back with `noError`. On Refused it goes back with an
error status (RFC 3416 section 3): `authorizationError` for a sender not
identified or not permitted, `genErr` for content refused; a Response ends the
originator's retransmissions (RFC 3416 section 4.2.7), so it is not sent again,
and a send of this transport answered an error status fails as permanent. On
Failed the inform goes unanswered, and its originator sends it again when its
timeout passes (RFC 3413 3.3.6). A trap is
unconfirmed (its agent sends it once and waits for nothing), so acceptance is
at-most-once there. Each notification arrives whole.

## Security

- **The wire.** In the clear, both ways: UDP datagrams no protection wraps.
- **What it presents.** A v2c community or a v3 user, neither of them a secret. The community comes from the address's or the target's query, `community=`, a v2c send naming an empty one where neither gives it; the user from the same query or the `user` setting, at noAuthNoPriv. The crate declares no frame (`Configured::FRAMES`), so an SNMP Location naming a `secret` is refused as its node starts. A receive checks no community: it writes the one it heard into the origin for the identity gates.
- **Not spoken yet** (open problem 278): the User-based Security Model's authentication and privacy (RFC 3414). A v3 message with either flag set is refused rather than half read (`src/v3.rs`), and engine discovery, the report exchange a manager runs before it authenticates, waits for them.

## The declaration

`src/declaration.rs` declares `user`, `engine` and `timeout` and the schemes `snmp`, `snmp+trap`, `snmp+inform` and `snmp+set`, by which a send's target is read as well, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration).

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `user` | send | optional | the v3 user a send speaks as; v2c without it |
| `engine` | send | optional | the text of the engine id, `xmip` without it |
| `timeout` | both | optional | the wait for a notification, or for an answer |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
