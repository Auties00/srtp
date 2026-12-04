# SRTP

A modern, dependency-free, pure-Java implementation of **SRTP** and **SRTCP**, the Secure Real-time
Transport Protocol (RFC 3711), its 256-bit profile (RFC 6188) and its AES-GCM profile (RFC 7714).

It encrypts and authenticates RTP and RTCP packets so they can travel safely over an untrusted network, the
way WebRTC, SIP and other real-time media stacks require. It is a spiritual successor to
[`jitsi-srtp`](https://github.com/jitsi/jitsi-srtp).

## Requirements

- **Java 25 or newer.** All cryptography comes from the platform's own providers, so the library runs on
  every JDK build, including those that only accept signed JCE providers.

## Installation

```xml
<dependency>
    <groupId>com.github.auties00</groupId>
    <artifactId>srtp</artifactId>
    <version>1.0.1</version>
</dependency>
```

If you consume the library from a modular application, require it in your `module-info.java`:

```java
requires com.github.auties00.srtp;
```

## Quick start

The keying material (a master key and a master salt) comes from your signalling layer: an SDP `a=crypto`
line (RFC 4568) or a DTLS-SRTP handshake (RFC 5764). Pick the matching `SrtpCryptoSuite` and you are ready.

### Protecting and unprotecting whole streams

`SrtpTransformer` routes each packet to the right per-source context automatically, so a session that
multiplexes several synchronization sources just works:

```java
import com.github.auties00.srtp.*;

byte[] masterKey  = /* 16 bytes for AES_CM_128 */;
byte[] masterSalt = /* 14 bytes for AES_CM_128 */;

try (var transformer = new SrtpTransformer(masterKey, masterSalt,
        SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80)) {

    // sending (rtpBytes must have protectionOverhead() spare bytes at the end for the tag)
    var outbound = new SrtpPacket(rtpBytes, 0, rtpLength);
    if (transformer.protectRtp(outbound) == SrtpErrorStatus.OK) {
        // the packet grew in place by the authentication tag
        socket.send(outbound.buffer(), outbound.offset(), outbound.length());
    }

    // receiving
    var inbound = new SrtpPacket(datagram, 0, datagramLength);   // an SRTP packet off the wire
    SrtpErrorStatus status = transformer.unprotectRtp(inbound);
    if (status == SrtpErrorStatus.OK) {
        handleRtp(inbound.buffer(), inbound.offset(), inbound.length());
    } else {
        // drop it: AUTH_FAIL, REPLAY_FAIL, REPLAY_OLD or INVALID_PACKET
    }
}
```

RTCP is identical, through `protectRtcp` and `unprotectRtcp`.

### Working with contexts directly

When you want to manage one source yourself, for example to control its starting rollover counter, use
`SrtpContextFactory` and the contexts it produces:

```java
try (var factory = new SrtpContextFactory(masterKey, masterSalt,
        SrtpCryptoSuite.AEAD_AES_128_GCM)) {

    SrtpCryptoContext rtp = factory.newRtpContext(0xCAFEBABEL);
    rtp.protect(packet);

    SrtcpCryptoContext rtcp = factory.newRtcpContext(0xCAFEBABEL);
    rtcp.protect(reportPacket);
}
```

### Packets and error handling

`SrtpPacket` is a mutable view over a byte array: transforms happen in place, and the only length change is
the tag that protection appends and unprotection removes. Size the backing array as
`packetLength + context.protectionOverhead()` so there is room for the tag; a buffer without that headroom is
rejected with an `IllegalArgumentException` rather than being silently reallocated, and the array is never
replaced, so `buffer()` stays valid across calls.

A packet can also live in a `ByteBuffer`, heap or direct: `new SrtpPacket(buffer)` covers the bytes from
the buffer's position to its limit, protection grows into the room between the limit and the capacity, and
every transform moves the limit to the end of the result, so the buffer can be handed straight to a
`DatagramChannel`. A heap buffer is transformed in its array; a direct one through a reusable array owned by
the context, one bounded copy each way, because the JDK's AES intrinsics work on arrays. Neither path
allocates per packet beyond what the JDK's own AES-GCM or AES-CTR initialization allocates.

A sender that keeps its plain packets, to answer retransmission requests say, protects them out of place with
`protectRtp(source, destination)` (or `protect(source, destination)` on a context): the source is left untouched
and the SRTP packet is written into the destination, which needs `source.length() + protectionOverhead()` bytes
of room. With AES-CTR and AES-GCM over arrays the cipher reads the source and writes the destination directly, so
the plain packet is never copied; the result is byte for byte what protecting a copy in place gives.

A receiver rejects a packet it has already accepted, or one too far behind the newest it has accepted, through a
replay window of 64 packets per stream. A receiver that expects retransmissions under their original index (a NACK
answered without RTX resends the same packet) widens it, up to 32768 packets, with
`policy.withReplayWindowSize(1024)`, so that a resend arriving a round trip after the loss still falls inside it.

Per-packet failures (a bad tag, a replayed packet, a malformed packet) are returned as an
`SrtpErrorStatus`, never thrown, so the receive path never pays for a stack trace when a packet is simply
dropped. `SrtpException` is reserved for set-up problems such as a key of the wrong length.
`KEY_EXPIRED` tells a sender that its keys have protected the last index they may (2^48 SRTP or 2^31
SRTCP packets) and the session must be re-keyed. `SrtpTransformer` creates the context of a source it has not
seen before only once that source's first packet authenticates, and `removeSource` forgets a source.

## Supported crypto suites

| Suite                     | Encryption      | Authentication                       | Master key | Reference |
|---------------------------|-----------------|--------------------------------------|------------|-----------|
| `AES_CM_128_HMAC_SHA1_80` | AES-128 counter | HMAC-SHA1, 80-bit                    | 16 bytes   | RFC 4568  |
| `AES_CM_128_HMAC_SHA1_32` | AES-128 counter | HMAC-SHA1, 32-bit SRTP, 80-bit SRTCP | 16 bytes   | RFC 4568  |
| `AES_256_CM_HMAC_SHA1_80` | AES-256 counter | HMAC-SHA1, 80-bit                    | 32 bytes   | RFC 6188  |
| `AES_256_CM_HMAC_SHA1_32` | AES-256 counter | HMAC-SHA1, 32-bit SRTP, 80-bit SRTCP | 32 bytes   | RFC 6188  |
| `AEAD_AES_128_GCM`        | AES-128 GCM     | built in (AEAD)                      | 16 bytes   | RFC 7714  |
| `AEAD_AES_256_GCM`        | AES-256 GCM     | built in (AEAD)                      | 32 bytes   | RFC 7714  |
| `NULL_HMAC_SHA1_80`       | none            | HMAC-SHA1, 80-bit                    | 16 bytes   | RFC 4568  |
| `NULL_HMAC_SHA1_32`       | none            | HMAC-SHA1, 32-bit SRTP, 80-bit SRTCP | 16 bytes   | RFC 4568  |

A `SrtpPolicy` can also be constructed directly for a non-standard combination.

HMAC-SHA1 runs on one of two SHA-1 engines. The built-in one keeps the hash states after the two padded keys, so
a packet costs two fewer SHA-1 blocks (four instead of six for a 160-byte audio packet); the JDK's digest absorbs
the keys again for every packet, but HotSpot compiles it to the processor's SHA instructions, which are several
times faster than Java code. The built-in engine is the default where the processor is known to have no SHA-1
instructions (Linux on an x86 processor without `sha_ni` or an ARM one without `sha1` in `/proc/cpuinfo`), the
JDK's everywhere else; `-Dcom.github.auties00.srtp.sha1=builtin` or `=jdk` chooses one explicitly, the former
being the faster choice on Intel Core and Xeon processors before Ice Lake and AMD ones before Zen.

## Advanced policies

Beyond the negotiable suites above, `SrtpPolicy` unlocks four further capabilities. None has a standard SDES
or DTLS-SRTP suite name, so each is configured on the policy rather than selected by name:

- **AES-f8**: the alternative RFC 3711 stream transform:
  `new SrtpPolicy(Encryption.AES_F8, 16, Authentication.HMAC_SHA1, 20, 10, 14)`.
- **AES-GCM authentication-only (GMAC)**: integrity without confidentiality; the payload is sent in the
  clear but the whole packet is covered by a 16-byte tag:
  `new SrtpPolicy(Encryption.NULL, 16, Authentication.AES_GCM, 0, 16, 12)`.
- **Cryptex** (RFC 9335): additionally encrypt the RTP header extensions and CSRCs, on top of any AES-CM or
  AES-GCM suite: `suite.policy().withCryptex(true)`. RTP only.
- **Non-zero key-derivation rate** (RFC 3711): re-derive the session keys every N packets, through the
  `SrtpContextFactory(masterKey, masterSalt, srtpPolicy, srtcpPolicy, keyDerivationRate)` constructor. The
  default rate of 0 (derive once) is what every standard session uses.

Each of these is verified against its published test vectors: RFC 9335 Appendix A for cryptex, the RFC 3711
vector for f8, RFC 3711 / RFC 6188 for key derivation, and RFC 7714 sections 16 and 17 for AES-GCM, including
the tagging-only forms. A cryptex receiver also accepts packets its peer chose to protect without cryptex, as
RFC 9335 lets a sender decide per packet.

## Scope

Non-AES ciphers (such as Twofish) and the Skein MAC.
Contributions are welcomed!

## License

Released under the [MIT License](LICENSE).
