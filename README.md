# Network Time Security (NTS) Conformance Tests

[![CI](https://github.com/Vanaheimr/NTSConformanceTests/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/NTSConformanceTests/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/NTSConformanceTests/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/NTSConformanceTests/actions/workflows/nightly.yml)

An adversarial conformance suite for [Norn](libs/Norn), the Vanaheimr NTP/NTS
implementation, plus interoperability tests against independent implementations.

Covers **RFC 5905** (NTPv4), **RFC 7822** (extension fields), **RFC 8915** (Network Time
Security), **RFC 5297** (AES-SIV), **RFC 4493** (AES-CMAC), **RFC 3686** (AES-CTR),
**RFC 8446** (TLS 1.3), **RFC 7301** (ALPN), **RFC 5480** (EC key encoding), **RFC 9109**
(port randomization), **RFC 9748** (the NTP registries), **RFC 9769** (interleaved modes),
**RFC 8633** (the NTP BCP), **RFC 9525** (service identity in TLS)
and **RFC 7384** (security requirements for time protocols), as well as NTP over TLS after
**BSI TR-03109-5** chapter 7 — see [RFC coverage](#rfc-coverage) for what is asserted,
what is planned, and what is deliberately out of scope. It also recomputes the test vectors of
the specification of the **SSH Key Binding** record, the key derivation of NTS-KE over SSH,
holds Norn's and Hermod's derivation to them, and drives the record on the wire against Norn's
server and client over SSH — see
[NTS-KE over SSH](#nts-ke-over-ssh--the-ssh-key-binding-record). NTPv4 and NTPv5 themselves over
SSH, section 10 of the same white paper, are driven against both as well — see
[NTP over SSH](#ntp-over-ssh--section-10-of-the-white-paper).

## Why a second implementation

The suite carries its own NTP/NTS codec in `src/NTSConformance.Core/RawNtp` and
`RawNtsKe`, written from the RFCs and sharing no code with Norn — not even a crypto
library: `RawAesSiv` builds CMAC, CTR and S2V on the BCL's raw AES block, where Norn
composes BouncyCastle primitives.

That matters because a suite built on the code under test can only prove self-consistency.
Here, a disagreement between the two is evidence, and the reference is itself held to the
published RFC 5297 and RFC 4493 vectors before anything is concluded from it
(`RawAesSivReferenceTests`, including every S2V intermediate from RFC 5297 Appendix A).
`RawHkdf` is built the same way: on the BCL's HMAC, where Norn and Hermod use its HKDF class,
and held to the RFC 5869 vectors (`RawHkdfReferenceTests`).

The reference codec is also deliberately capable of emitting **malformed** packets —
overstated lengths, missing padding, duplicate fields, trailing octets — which is what
makes the negative tests possible at all.

## Results

The suite found **22 RFC deviations**, including one critical: NTS cookies were neither
encrypted nor authenticated, exposing both session keys on the wire and allowing any forged
cookie to be accepted. All of them are fixed in `libs/Norn`, each with a test that failed first
and now guards against regression; the reasoning for each is in the commit that fixed it. The
last one to be fixed was deliberate on Norn's side, and is described below.

Two were reachable only from outside Norn — its own client and GnuTLS were lenient in exactly
the places it was wrong — which is why the interop projects exist and not only the conformance
ones. A later pair was reachable from nowhere at all until the harness grew a server that keeps
what a client sent: neither end of Norn insisted on the `ntske/1` ALPN protocol. The client
completed a key exchange with a peer that never selected it and reported success; the server
handed out cookies to a client that never offered it. Both are counted separately above because
§3 and §4 describe the ALPN agreement without saying what either end does when the other does not
play along — a weakness rather than a plain violation, and refused on both sides now, as chrony
has always done. The same server then found a third of the same kind: the client accepted an AEAD
algorithm it had never offered, which is a §4.1.5 violation by the peer and, on this side, the
quiet undoing of the only setting that lets a deployment choose its primitives.

For a while in November 2026 Norn answered a `DENY` or `RSTR` kiss on an NTS association that
carries no valid authenticator with a pause of about two hours, not with the end of the
association: anyone who saw the request could have written such a kiss. RFC 8915 §5.7 names one
check a kiss on an NTS association has to pass, the Unique Identifier, and once it has, the
client "MUST comply with Section 7.4 of RFC 5905", which for these two codes means demobilizing
and sending nothing more. A hardening, and a deviation from a MUST all the same, which this suite
pinned as a `KnownIssue` in `OnAnNtsAssociation_AnUnauthenticatedDenyOrRstr_StillStopsTheClient`.
Norn now ends the association, its keys and cookies with it, and keeps the hardening where §5.7
allows it: "A client MAY automatically rerun the NTS-KE protocol upon forced disassociation",
rate limited. A new key exchange makes a new association after the backoff of §4.2 — two hours
at first, 1.5 times as long each time after, at least ten seconds and at most five days, and not
reset before the new association has been answered. A forged kiss costs the client one pause; a
server that means it is asked less and less often; an authenticated kiss ends the association
for good.

Verified state on 1 January 2027, on .NET 11: **2213 tests green** in the hermetic gate (Norn's
own 709 included), and no open deviation. The last three, answers that Norn's client should refuse
and took, were fixed in Norn on that day, see [A time server that lies](#a-time-server-that-lies).
The last one before them, Norn's NTPv4 client measuring with the second of two signed responses, was
fixed in Norn (see [Network Time Security](#network-time-security--rfc-8915)); an earlier one,
AES-128-GCM-SIV against chronyd, was resolved and its cause is described under [The
AES-128-GCM-SIV exporter context](#the-aes-128-gcm-siv-exporter-context).

Interoperability is confirmed against five independent implementations, in every direction:

| | Norn as client | Norn as NTS server | Norn as plain NTP server |
|---|:--:|:--:|:--:|
| **chronyd 4.6.1** | yes | yes, incl. `xleave` + NTS together | yes, incl. RFC 9769 `xleave` and RFC 8633 `RATE` |
| **ntpd-rs 1.4** | yes | yes | yes |
| **gnutls-cli** | — | NTS-KE and ALPN | — |
| **chrony-ntp5** (NTPv5, draft -10) | yes, NTPv5 plain, interleaved, §12 negotiation, and NTS for NTPv5 | yes, in NTPv4: it sends no draft record (see below) | yes, NTPv5 incl. `xleave` and §12 negotiation |
| **ntp5-exp** (NTPv5, draft -10) | yes, NTPv5 plain, interleaved, §12 negotiation, reference IDs | — | yes, NTPv5 incl. interleaved and §12 negotiation; selected as a source |

Both external implementations validate Norn's certificate and authenticate its replies, through
GnuTLS and rustls respectively. Public servers — **Cloudflare**, **PTB**, **Netnod** — are
queried with certificate validation switched on.

That spread is deliberate rather than thorough-looking: Norn's own client, GnuTLS, SChannel and
rustls disagree about what to accept, and every high-value defect this suite found was visible to
exactly one of them.

### A time server that lies

A server that is broken in one way at a time says more about a client than any number of good
ones. `EvilTimeServer`, in `src/NTSConformance.Core/Evil`, speaks NTS-KE, NTPv4 and NTPv5, with NTS
and without, correctly in everything but the trick it is told to play: 46 of them, from an
authentic lie to a key exchange that never ends, 34 in NTPv4 and 44 in NTPv5. Each names who could
do it - the server itself, or somebody on the way to it - and what the specifications ask of a
client: that it must refuse the answer, that it should, that it takes the true time or none, or
that it cannot tell.

The last is the point of some: **NTS says who speaks, not that it is true.** An authentic server
that is an hour fast is believed by every client that asks only this one, and an answer held back
on the way moves the clock by half of the delay with every key intact (RFC 8915 §8.6). What helps
against the first is others: chronyd outvotes one liar among three, and follows two that agree on
the lie. So does Norn, see [Several servers](#several-servers-of-which-one-lies).

`ClientAgainstTheEvilTimeServerTests` runs Norn's NTPv4 client against all of them, and
`EvilTimeServerTests` in the interop lane chronyd and ntpd-rs. Everything a client *must* refuse,
Norn and chronyd refuse, and Norn what a client *should* refuse as well. Where the three differ:

| Trick | | Norn | chronyd 4.6.1 | ntpd-rs 1.4 |
|---|---|:--:|:--:|:--:|
| `negative-delay` | the server says it held the request for longer than the exchange took | refused | refused | measured |
| `sent-before-received` | it answered before it was asked | refused | refused | measured |
| `far-from-the-root` | a root distance of more than 16 s | refused | refused | measured |
| `set-tomorrow` | its clock was last set after the answer was sent | refused | taken | measured |
| `beyond-the-certificate` | a time at which its certificate is no longer valid (RFC 8915 §8.5) | refused | taken | measured |
| `no-alpn` | it did not select `ntske/1` | refused | refused | measured |
| `zero-transmit`, `unsynchronized`, `stratum-16` | it says itself that it has no time | refused | refused | measured |
| `endless-key-exchange` | records without an end | stops | stops, within 100 kB | took all 64 MB on offer |

*Measured* is not *taken*: ntpd-rs lists an offset for every source that answers and decides later,
among several, which of them to go by. With the one source of this test it never comes to that, and
with more it would set the clock of the machine, so what it would decide is not known from here.

Norn took three of these until this server showed it: `negative-delay`, `set-tomorrow` and
`beyond-the-certificate`. It refuses them now in NTPv4 and, where they exist there, in NTPv5, over
UDP, SSH and TLS and in the interleaved mode. What must not come of that is an honest server that is
refused, and that is tested as much:

- The hold time is held against a stopwatch started before the request was sent, and not against the
  client's clock, so neither a busy machine nor a clock that is set in between makes it wrong. 50 ms
  are allowed for clocks that advance in ticks.
- The certificate has to be valid at the time of the key exchange, by the server's account. An
  association may outlive it, for which RFC 8915 §8.5 finds a new key exchange "normally not
  necessary".
- A client whose clock is wrong, one that starts in 1970 included, is given the right time. One that
  accepts an expired certificate knowingly, by a validator of its own, gets the time as well.

`NTPv5ClientAgainstTheEvilTimeServerTests` asks the same of Norn's NTPv5 client. Twelve of the
tricks exist only there: a flag nobody has defined, the timestamps of another era, a Correction of
two hours by somebody on the way, whom no authenticator stops as the devices there are meant to
write to it. Norn sees through all 44. In the interop lane chrony-ntp5, by the author of the draft,
takes the time of the honest server, which is the independent word on this suite's NTPv5, and
differs from Norn in these:

| Trick | | Norn | chrony-ntp5 |
|---|---|:--:|:--:|
| `unknown-flag`, `unrequested-interleaved`, `nak-with-time` | flags the draft has a client ignore the response for: unknown, or not set in the request (§9 step 4), and the NAK | refused | taken |
| `unknown-timescale` | a timescale other than the one asked for (§9 step 5) | refused | taken |
| `next-era`, `last-era` | the true time, in an era it is not | refused | true time, by its own clock's era |
| `beyond-the-certificate` | as in NTPv4 | refused | taken |

chrony-ntp5 is a prototype, and its source agrees: it reads two of the flags and never the timescale.
What it is known to take is written down by the test and does not fail it.

### Several servers, of which one lies

`TimeSourceGroup` in Norn asks several servers and says what the time is by those that agree, or that
there is none. `ClientAmongSeveralServersTests` gives it groups of evil servers. There are two rules:

- `WithinRootDistance`, the default, is section 3.2.3 of the white paper [Secure Time
  Synchronization](https://github.com/OpenChargingTechnology/Whitepapers/blob/master/SecureTimeSync/README.md)
  and the selection of RFC 5905 §11.2.1. Every answer comes with how wrong it can be, and servers
  contradict each other where they cannot all be right. So a lie is found as soon as it is larger
  than the errors the servers admit, some ten milliseconds over the Internet, and fifty seconds
  between two servers are no time instead of a wrong one. Servers with a root distance of a second
  or more are not counted (MAXDIST).
- `WithinMaxDeviation`, to be asked for, was the rule of the white paper before: the largest set of
  answers within a minute of one another has to be the majority. A server that is an hour off is
  outvoted. One that is fifty seconds off is not noticed: outnumbered it does not matter, and in a
  group of two the time is in the middle, where neither has it.

By either rule `SetAside` names the servers that were not believed. Neither helps against a
majority that lies, which is why the servers should be of different operators; that is a test, too.
Against Cloudflare, PTB, Netnod and time.nl it finds one time that suits all four: they
differ by one to five milliseconds, and each says it may be wrong by ten to eighteen.

The server that lies is a command line tool as well, for clients that are not in this repository. It
listens on the loopback address unless told otherwise:

```powershell
dotnet run --project src/EvilTimeServer -- --list
dotnet run --project src/EvilTimeServer -- --trick lie --trust-anchor evil-ca.pem
```

Point nothing at it whose clock you need.

### A report on any NTS server

Everything above tests Norn. `nts-server-report` examines whatever server it is pointed at, with this
suite's own codec, and says what of RFC 8915 it does:

```powershell
dotnet run --project src/NTSServerReport -- ptbtime1.ptb.de --markdown report.md --json report.json
```

It checks the key exchange (TLS 1.3 and nothing before it, ALPN, certificate, every record), the time
under NTS (the authenticator, the Unique Identifier, cookies and placeholders, whether the timestamps
are possible, the root distance) and what a server has to refuse: a critical record it does not know,
a request that is not complete, a cookie it cannot read, a request sealed with another key. A "MUST"
that is violated makes the exit code 1, a "SHOULD" is named; whether the server knows NTPv5,
AES-128-GCM-SIV and NTP without NTS is written down.

It is meant for servers of other people as well: some fifteen requests, two seconds between any two,
none of them made to do harm; `--brief` makes it one key exchange and two time requests. On 29 December
2026 it found nothing to complain about at Cloudflare and PTB. Netnod's NTS NAK comes without the Unique
Identifier, so that a client which it has answered before has to discard it (§5.7).

`ServerReportTests` holds it to both sides: Norn passes every check, and of 26 of the tricks above each
is found by the check it is meant for, which the honest server passes. With `--roughtime-pubkey` (and
optionally `--roughtime-port`, `--roughtime-suite`, `--roughtime-tcp` or `--roughtime-only`), it also
examines RFC 10049 Roughtime gently (one valid query plus one short UDP amplification-guard probe),
checking framing, `SREP`, `CERT`/`DELE` signatures, Merkle inclusion, context-string casing and
amplification refusal across all eight signature suites.

### A server under load

`nts-load-test` finds out how many requests a server answers, and how long they take: NTP, NTS and key
exchanges, with as many clients at once as it is told, each of which asks again as soon as it was
answered.

```powershell
dotnet run -c Release --project src/NTSLoadTest -- 127.0.0.1 --port 12123 --ke-port 14460 --clients 1,16,64
```

It refuses public addresses and has no switch for that: what it does to a server of somebody else's is
an attack. `ServerUnderLoadTests` asserts no speed, as that is the machine's, but what has to hold at any: every
answer is the right one, none is missing, the server counts what the clients count, and nothing is left
open afterwards.

### The AES-128-GCM-SIV exporter context

The clearest example of why a second implementation is the point, and worth writing down because
nothing in RFC 8915 will tell you.

RFC 8915 § 5.1 derives the two session keys from the TLS exporter under a five-octet context: the
protocol id, **the negotiated AEAD algorithm's id**, and the direction. chrony writes `15`
(AES-SIV-CMAC-256) there for sessions running on algorithm `30` (AES-128-GCM-SIV), and has since
it first shipped that algorithm. The key length is taken from the real algorithm, so exactly two
octets differ — and two peers that both get them wrong agree with each other perfectly.

That is what made it invisible. Norn implemented § 5.1 correctly, matched all 24 of RFC 8452's
published vectors in both directions, and completed whole sessions against itself. Against
chronyd the key exchange succeeded, the cookies were well-formed, and then every single NTP
packet failed — in *both* directions, with nothing in either to say why. No test with Norn on
both ends could ever have found it.

chrony negotiates its way out rather than breaking every deployed pair: **IANA NTS-KE record type
1024**, "Compliant AES-128-GCM-SIV Exporter Context" — non-critical, empty-bodied, sent by a
client that can do it and echoed by a server that agrees. Only when both have said so is § 5.1's
context used; silence still means chrony's. Norn implements both halves, so it interoperates with
chronyd old and new, and algorithm 30 is back in `NTSAEAD.Supported` as the preferred offer.

Two more implementations turned out to speak the same negotiation: **Cloudflare** and
**ntppool1.time.nl** both echo record 1024 and run on § 5.1's context, which the online suite
prints in its log rather than asserts.

## RFC coverage

What the suite asserts, RFC by RFC. The Focus column is what is actually checked, not what the
RFC says — a row is ✅ only when a test here would fail if the behaviour regressed.

| | meaning |
|---|---|
| ✅ | implemented in Norn **and** verified by a passing test in this suite |
| 🟡 | basics asserted here, or covered fully only by Norn's own test suite |
| ⬜ | implemented in Norn, no test in this suite yet |
| ❌ | a test here pins the RFC requirement, and Norn deviates from it — tagged `KnownIssue` |
| — | not implemented in Norn; see [Planned](#planned) or [Out of scope](#out-of-scope) |

### NTPv4 — RFC 5905, RFC 7822

| RFC | Focus | |
|---|---|:--:|
| 5905 §7.3 | Header layout, byte-exact: LI/VN/Mode packing, stratum, poll, signed precision, reference identifier, all four timestamps | ✅ |
| 5905 §6 | 64-bit timestamp format: exact integer conversion down to 233 ps, the 16.16 short format, era wrap at 2036-02-07, zero as "unspecified"; an association that measures on across the rollover, basic and interleaved, and a request received before it and answered after | ✅ |
| 5905 §7.3 | Server clock characteristics: stratum 1 with `LOCL`, root delay and dispersion never falsely zero, precision from the server's own measured resolution | ✅ |
| 5905 §7.4 | Kiss-o'-Death: stratum 0 with a readable kiss code, and never in answer to a plain NTP request | ✅ |
| 5905 §7.4, 8633 §5.4 | Acting on a kiss code: `DENY` and `RSTR` demobilize the association, every `RATE` slows the client at once and again with each further kiss, never past poll 13, `X…` and unrecognized codes change nothing — and a kiss is believed only if it echoes the request | ✅ |
| 8915 §5.7 | On an NTS association, a `DENY` or `RSTR` that passed the Unique Identifier check demobilizes it whether or not it carried an authenticator, and no setting ignores it | ✅ |
| 8915 §5.7, §4.2 | After one without an authenticator a new key exchange may make a new association: not at once, not before ten seconds, only one begun as such and only after it succeeded; the retries back off by 1.5, failed ones too, up to five days, and are not reset before the new association is answered. After an authenticated one, none — and a forged kiss after it does not open the way | ✅ |
| 8633 §5.4 | Server-side rate limiting: a token bucket per address that admits an `iburst`, a `RATE` kiss carrying the poll interval the server will serve, the kisses throttled per address and globally so a spoofed flood cannot be reflected, one in four refusals answered all the same at random so a flood under a client's address cannot shut the client out, and the state capped in memory and in the cost of enforcing the cap | ✅ |
| 8633 §5.4 | And chronyd adopts the exact poll exponent Norn's kiss asks for, having read the packet with none of Norn's code | ✅ |
| 8633 §5.1 | An access list on who may query at all, everyone by default. A denied address gets no NTP answer and no kiss, because the list is asked before the rate limiter. Its NTS-KE connection is closed before the TLS handshake, and its SSH connection before the version exchange, so it never sees the host key. Cookies obtained from an allowed address do not get it answered either. The most specific network decides, and an IPv4 network matches an IPv4 client on a dual-stack socket, both where it allows and where it denies | ✅ |
| 5905 §8 | Offset and delay arithmetic, recovered from randomly displaced client and server clocks; Norn's own `ClockOffset` cross-checked against this suite's | ✅ |
| 5905 §11.3 | The root-distance inputs a client needs: dispersion non-zero, delay and dispersion surviving the short-format round trip | ✅ |
| 5905 §7.3 | Leap indicator 3 — an unsynchronized server must be refused as a time source | ✅ |
| 7822 | Extension field framing: length below 4, length not a multiple of 4, truncation, 1–3 trailing octets, unknown types, duplicate Unique Identifier, the 28- and 16-octet minimums | ✅ |
| 5905 §7.3 | IPv6 reference identifier: the leading four octets of the digest over the sixteen binary address octets — over the address rather than its spelling, and over all of it | ✅ |
| 9748 | The NTP registries as they now stand: every registered Kiss-o'-Death code and clock source is understood, codes are matched exactly, `X…` is never given a registered meaning, and unspecified extension fields stay inside 0xF000–0xFFFF | ✅ |
| 5905 §9.1 | Peer, broadcast and multicast modes | — |
| 5905 §10–§12 | Clock filter, selection, clustering and discipline | — |
| 9769 §2 | Interleaved client/server mode, both sides: mode selection by origin timestamp, the transmit timestamp taken after the previous response left, unique receive timestamps, one interleaved answer per receive timestamp, and a client association that survives loss and then gives up | ✅ |
| 9769 §2 | The bounds on the server's state: a fixed-length queue per address, a capped client table evicting least-recently-used in constant time, and the mode optionally reserved for authenticated clients | ✅ |
| 9769 §6 | The client randomizes all 64 bits of both the receive and the transmit timestamp of every request, so neither of the two values a server can echo as the origin is guessable — and the offset is computed from the T1 the client recorded rather than from the echo, which is the only T1 left once the field is a nonce | ✅ |
| 9769 §3, §4 | Interleaved symmetric and broadcast modes | — |
| 5905 App. A | Symmetric-key MAC: the Key Identifier and Message Digest fields parse, but are never emitted | — |

### Network Time Security — RFC 8915

| RFC | Focus | |
|---|---|:--:|
| §4 | NTS-KE over TLS 1.3 with ALPN `ntske/1`, offered and echoed; TLS 1.2 refused | ✅ |
| §3 | TLS 1.3 or nothing, on the client's side too: a server offering only TLS 1.2 gets no handshake and no records, and one offering both is taken up on 1.3. A certificate the client will not accept is reported as a certificate failure rather than a TLS one — both arrive from the same handshake | ✅ |
| §3, §4 | `ntske/1` as a precondition on both sides: a server that completes the handshake without selecting it is refused by the client before a single record is sent, and a client that offers no ALPN extension is refused by the server during the ClientHello | ✅ |
| §4.1 | Record framing: 16-bit type with the critical bit separated out, body length excluding the header, a body overrunning the message rejected, unknown records rejected only when critical | ✅ |
| §4.1.1 | End of Message: present, critical, empty, and last — and, in the client's request, with nothing following it on the wire | ✅ |
| §4.1, §4.1.2, §4.1.5 | The client's own request, read off the wire by a server that keeps it: one critical Next Protocol record naming NTPv4, the offered algorithms in the client's preference order, no server-to-client records | ✅ |
| §4.1.2 | Next protocol negotiation: the response must be a subset of the request, and a request listing none is refused | ✅ |
| §4.1.3 | Error records: unknown critical record → 0, malformed record stream → 1, sent rather than dropped in silence | ✅ |
| §4.1.5 | AEAD negotiation: the selection comes from the client's list, the IDs match the IANA registry, and an offer of only an unsupported algorithm is refused | ✅ |
| §4.1.5 | And from the client's side: a response naming two algorithms, or one the client never offered, is refused — the server may ignore the client's preference order but not its list | ✅ |
| §4, §4.1 | Every way a reply can be wrong, driven from a peer rather than asserted against the validator: Error and Warning records, unknown records critical and not, each required record missing, an empty cookie, a body length running off the end of the message, a reply with no End of Message, and a server that hangs up saying nothing | ✅ |
| §4.1.6 | New Cookie for NTPv4: none issued when NTPv4 was not the negotiated protocol | ✅ |
| §4.1.4 | Warning records: no warning code has ever been registered, so every one is unrecognized and must be treated as an error | ✅ |
| §4.1.7, §4.1.8 | NTPv4 server and port negotiation: the time query is observed arriving at the advertised host and port, and an advertised server that cannot be reached is not silently replaced by the key-exchange host | ✅ |
| §5.1 | TLS key extraction: the exporter label and its five-octet context, byte-exact and distinct per direction | ✅ |
| §5.3, §5.4, §5.5 | Unique Identifier echoed; Cookie and Cookie Placeholder fields, a placeholder valid only at cookie length | ✅ |
| §5.6 | Authenticator and Encrypted extension field: associated data is the header followed by every preceding field, as one contiguous string | ✅ |
| §5.7 | An emptied cookie pool makes the client run the key exchange again by itself, rate-limited against retry loops — nothing else recovers, because a cookie only arrives in answer to a request. The monitoring engine pre-empts it instead, refreshing while one cookie is still in reserve | ✅ |
| §5.7 | Cookie replenishment — one per valid placeholder, capped — and an NTS NAK carrying kiss code `NTSN` for a request that attempted NTS and could not be validated | ✅ |
| §5.7 | Response validation: missing authenticator, wrong key, tampered ciphertext, tampered associated data | ✅ |
| §5.7 | Replay rejection of a duplicate server transmit timestamp — authenticated NTS (without banking its replacement cookie), plain NTP, signed responses, and verbatim on-path datagram replay — driven on the wire against Norn's client | ✅ |
| §6 | Cookie format: opaque on the wire, AEAD-sealed and authenticated, forged/tampered/truncated refused, bound to its master key, rotation with a grace window, expired key refused | ✅ |
| STS §2.3 | Signed responses in NTPv4 on Norn's server, the white paper [Secure Time Synchronization](https://github.com/OpenChargingTechnology/Whitepapers/blob/master/SecureTimeSync/README.md#23-signed-responses), with the fields as Norn frames them - the white paper frames them for NTPv5 alone: the public keys in the key exchange where asked for in record `0x4E00`, and none where not; for a key of P-256, P-384 and P-521 the first response the measurement - the announcement `0x80` under the authenticator, no signature, the request field not echoed, nothing after the authenticator - and the second the first, octet for octet, with one signature field after it, its DER signature over the whole first response verifying with .NET's ECDSA against the key the exchange named, and not over another transmit timestamp; the placeholders answered as without a signature; a key asked for by its id signed with, also one not the newest; any key the valid one whose notBefore is the latest, a key valid within the lead time named and one past its notAfter not; a key not valid yet, past its last day or not the server's, and a server without a key, neither announced nor sent; a request field after the authenticator, one in a request that does not authenticate and one without NTS not answered | ✅ |
| STS §2.3 | And on Norn's client, against a scripted server signing with keys of the suite's own: the request field with the key's id, 0 for any key, under the authenticator, and none without asking. What the client concludes, by the table of the white paper: *Verified* on each curve, by id and as any key; *Invalid* for another key under the named id and for a changed octet; *Key not valid* judged at the response's transmit time - a key that ends before it fails, one that begins after the client's time but before it is verified; *Wrong key*; *Unknown key* failing only where asked for by id; *Not signed* for no announcement, for the announcement of none and for one after the authenticator. A signed datagram that does not repeat the first response passed over for the one that does; an announced second response that does not come, or only as one that does not repeat the first, fails the query - Norn's choice, as in NTPv5 | ✅ |
| STS §2.3 | "This first response is the time measurement": Norn's NTPv4 client measures the offset and the round-trip delay of the first response, though the second comes later and the client's clock has moved on - as it does in NTPv5. It used to take T4 from the arrival of the second, so that the time the server took to sign went into the delay and half of it into the offset; fixed in Norn, and pinned in `TheMeasurement_IsThatOfTheFirstResponse` | ✅ |

Of signed responses in NTPv4 nine were changed in Norn, four in the server and five in the
client - the key asked for ignored, the signature over the header alone, a request field after
the authenticator taken, an announcement without a key to sign with; the validity of the key,
the place of the announcement, the prefix and the wrong key left unchecked, and any key asked
for in place of the one named - and each failed a test.

### Cryptography — RFC 5297, RFC 4493, RFC 3686

| RFC | Focus | |
|---|---|:--:|
| 5297 App. A | Both published AES-SIV vectors, encrypt and decrypt, plus every S2V intermediate of A.1 | ✅ |
| 5297 §2.4 | S2V sensitivity to component boundaries, and an empty plaintext with no associated data | ✅ |
| 5297 §2.1 | `pad` is defined only below a full block: a full or overlong block must be refused, not read out of bounds | ✅ |
| 4493 | AES-CMAC subkey generation and every published vector | ✅ |
| 3686 | CTR mode with a full 128-bit counter increment, and SIV's counter masking | ✅ |
| 7384 | No key material in logs; authentication failure is constant-time and typed | ✅ |
| — | Differential: every operation cross-checked against an independent implementation, both directions | ✅ |
| 8452 | AES-GCM-SIV: all 24 published AEAD_AES_128_GCM_SIV vectors, encrypt and decrypt, and a full session on it against chronyd, Cloudflare and time.nl | ✅ |
| 8915 §4.1.5 | AEAD negotiation with more than one candidate: the server chooses from the client's list in the client's order, skips what it cannot perform, and the choice reaches the exported key length, the cookie size and the authenticator's nonce length | ✅ |
| 8915 §5.1 | The five-octet exporter context, byte-exact per algorithm and direction | ✅ |
| §7.6 | Every record type Norn names is either assigned to something it implements or inside IANA's Private or Experimental Use range — its two vendor records used to sit at 32 and 33, inside the range reserved for IETF Review | ✅ |
| IANA 1024 | Compliant AES-128-GCM-SIV Exporter Context: claimed when offering algorithm 30, echoed only when 30 was agreed and asked for, and chrony's non-compliant derivation used when it was not — see [above](#the-aes-128-gcm-siv-exporter-context) | ✅ |
| 5297 | AES-SIV-CMAC-384 and -512 | — |
| 8452 | AEAD_AES_256_GCM_SIV (31): implemented and vector-correct, never run against another implementation, so not offered | ⬜ |
| 5116, 5282, 6655, 7253, 8439 | The other AEADs in the IANA registry — enumerated so they can be named in negotiation, none implemented | — |

### NTS-KE over SSH — the SSH Key Binding record

The record is specified in
[nts-ke-ssh-key-binding.md](https://github.com/OpenChargingTechnology/Whitepapers/blob/master/SecureTimeSync/nts-ke-ssh-key-binding.md)
(version 1.0), for registration with IANA under Specification Required, which asks for a
specification detailed enough for independent implementations to interoperate. Its test vectors
came from Norn, the only implementation there is; a vector computed by the code it checks proves
only that the code agrees with itself. So `RawSshKeyBinding` derives the keys from the text of
its Section 5 alone, on `RawHkdf`, and `SshKeyBindingVectorTests` recomputes every vector of its
Appendix A, each intermediate on its own. `SshKeyBindingConformanceTests` then holds Norn and
Hermod to that reference, entered where Norn enters it over SSH: Norn's keys for method `0x0002`
and for method `0x0001` from `exporter_secret` on, Hermod's `exporter_secret` and the exporter of a
connection handed to Norn — on the inputs of Appendix A, and on random ones, with K of other
lengths and secrets of both hash lengths. A swapped salt and IKM in Hermod fails 11 of its 18
tests, an `info` without the right length of its context in Norn 7.

On the wire, `NtsKeOverSshServerTests` sends requests written by the suite's own codec in the
NTS-KE subsystem of Norn's SSH listener (`RawNtsKeOverSsh`), and `ClientNtsKeOverSshTests` answers
Norn's client from `ScriptedNtsKeOverSshServer`, Hermod's SSH server with a script in that
subsystem. The server's cookies are spent to see which keys it sealed into them: an NTS request
under the C2S key derived here must be answered under the S2C key derived here. The record type is
still a provisional one, 19970 (`0x4E02`, moved from `0x4002`, the first private values being the
ones everybody takes); `RawNtsKeRecordTypes.SshKeyBinding` is the one place to change once IANA
has assigned it.

| Section | Focus | |
|---|---|:--:|
| §5.1, A.1 | The HKDF info: the label and the RFC 8915 §5.1 context, each as an SSH string with its length in front — and Norn's context and info and Hermod's info octet for octet the same | ✅ |
| §5.3, A.2 | Method `0x0002`: HKDF-Expand-SHA256 with `nts_ke_secret` as the PRK, algorithms 15, 30 and 31, both directions — and Norn's keys the reference's, on A.2 and on random secrets | ✅ |
| §5.2, A.3.1 | Method `0x0001` from the key exchange: `exporter_secret`, PRK and keys of all four vectors — K as an mpint, as an mpint with a leading zero octet, as a string, and on SHA-512 — and the two K taken from RFC 7748, encoded here as mpints; Hermod's `exporter_secret` and its exporter of a connection, through Norn, the reference's on all four and on random key exchanges | ✅ |
| §5.2, A.3.2 | Method `0x0001` from `exporter_secret` on: PRK and keys for algorithms 15, 30 and 31 — and Norn's keys the reference's, on A.3.2 and on random secrets of SHA-256 and SHA-512 length | ✅ |
| §3.3, §5.1 | The client's request: one critical record whose entries fill its body, Data Length 0 for `0x0001` and `0x0002`, `0x0002` always — after `0x0001` where the client has the exporter, as in Appendix B — and no record 1024 over SSH | ✅ |
| §3.4, §4.1 | The server: Bad Request for no record, two records, an empty body, entries that do not fill it, data for `0x0001` or `0x0002` wherever it stands, and no method it supports; unknown methods skipped by their Data Length, also where their data read as an entry; the client's order deciding; new data for every exchange on a connection; one critical record in the response | ✅ |
| §4.1 rule 6, §5 | The keys the server seals into its cookies: an NTS request under the C2S key derived here is answered under the S2C key derived here — both methods, algorithms 15, 30 and 31, with record 1024 neither echoed nor heeded; keys under chrony's context for 30 as the control | ✅ |
| §4.2, §5 | The client: aborts on no record, two, a method it did not offer, and Method Data of another length, as a protocol error and not the server's; takes an Error response as the server's error; derives the keys of §5.3 from the secret of a response, and those of the server end of the connection from its nonce | ✅ |
| §4.1, §4.2, §6.5 | Over TLS: the server answers the record with Unrecognized Critical Record, through .NET's TLS; the client neither sends it nor accepts it | ✅ |

### NTP over SSH — section 10 of the white paper

Section 10 of
[NTS Key Establishment over SSH](https://github.com/OpenChargingTechnology/Whitepapers/blob/master/SecureTimeSync/NTS-over-SSH.md#10-ntp-over-ssh)
(since 6 December 2026 a white paper of its own,
[NTP over SSH](https://github.com/OpenChargingTechnology/Whitepapers/blob/master/SecureTimeSync/NTP-over-SSH.md), whose section *n* is
section 10.*n* here and in the tests)
carries NTP itself over SSH: NTPv4 and NTPv5 messages in the channel of the subsystem
`ntp@open.charging.cloud`, each behind a two-octet length, and no NTS, since the channel
authenticates the server and protects every message. `RawNtpOverSsh` frames and reads the stream
from the text of section 10.3 and can lie about a length; the messages come from the suite's own
codecs. `NtpOverSshServerTests` sends them to Norn's SSH listener, which is one of NTS alone on
UDP, so every answer in the channel is also the proof that a plain request is answered there.
`ClientNtpOverSshTests` answers Norn's client from `ScriptedNtpOverSshServer`, Hermod's SSH server
with a script in the subsystem.

| Section | Focus | |
|---|---|:--:|
| §10.2 | The subsystem under its name, without a version; `ntp/1@…`, `ntp4@…` and `ntp` refused; refused altogether by a server that does not offer it, which still serves NTS-KE on the same connection; the client's refusal an error of its own | ✅ |
| §10.3 | Server: a request written octet by octet, three in one write, and one of 1,280 octets read; client: an answer written octet by octet read; every request behind a length that is its own, one message per query | ✅ |
| §10.4 | NTPv4 and NTPv5 answered in their versions, also in one channel; a plain request answered by a server that answers only NTS on UDP, where the same request goes unanswered; a request of another draft and messages of modes 1, 4 and 5 passed over, the channel staying; answers in the order of the requests; the offer of draft §12 echoed in NTPv4, and Norn's client changing to NTPv5 on the echo and staying on NTPv4 without it; the RATE kiss sent by the rate limiter and taken by the client as a kiss | ✅ |
| §10.4 | The client: an answer to another request (origin in NTPv4, client cookie in NTPv5) passed over for the one that matches, and the late answer of a query that timed out not taken for the next one | ✅ |
| §10.5 | Exit-status 1 and the end of the channel for lengths 0, 1 and 47, for a length above what the server reads, without waiting for it, and for a message cut off by the EOF; exit-status 0 for the client's EOF, after the answer; a new channel served on the connection after a protocol error; the client's close an EOF to the server; a channel the server ended failing the query at once, not after its timeout, and the next one without sending it; a length below 48 from the server ending the channel | ✅ |
| §10.6 | T2 and T3 between T1 and T4 of one clock; the shortest delay of twenty exchanges on loopback below 4 ms, which a T2 read 5 ms late does not meet | ✅ |
| §10.8 | Two NTP channels per connection: a third ended at once with exit-status 1, and a channel served again once one of the two is closed. Counted in the order they were opened, as OpenSSH's `MaxSessions` counts: the third is the one ended also where the SSH server runs its handler before the second's. Each connection counted on its own, also where one Norn server serves two SSH listeners, whose connections Hermod numbers alike | ✅ |

Neither end has to be Norn's. `interop/ntp-over-ssh-relay/ntp-over-ssh-relay.py`, Python 3 and
its standard library, relays between an SSH channel on stdin and stdout and UDP, so that
software that knows nothing of section 10 carries it (section 10.9 of the white paper). As
OpenSSH's subsystem it sends every message to an NTP server as a datagram and writes the answers
back; in front of `ssh -s` it is a UDP port that any NTP client can be pointed at.
`OpenSshNtpOverSshTests` in the WSL interop lane runs it both ways:

| Direction | Focus | |
|---|---|:--:|
| Norn's client → OpenSSH's sshd + relay → chronyd | NTPv4 at chronyd's stratum and an offset below 100 ms; eight queries on one channel; a request written octet by octet; exit-status 0 after the client's EOF, the answer first; exit-status 1 for a length of 47 | ✅ |
| Norn's client → OpenSSH's sshd + relay → chrony-ntp5 | NTPv5 answered; the offer of draft §12 echoed and the next query in NTPv5, on the same channel | ✅ |
| chronyd, chrony-ntp5 → relay + OpenSSH's ssh → Norn's server | chronyd measures Norn, which answers only NTS on UDP and counts the requests as NTP over SSH; chrony-ntp5 speaks NTPv5 to it and takes its answers as valid | ✅ |

The last row needs WSL to reach Norn's SSH listener on the Windows host, which the firewall rule
of the Release testhost allows; natively, as in the nightly's Debian container, it always runs.

How much accuracy NTP over SSH costs against UDP (section 10.6) is measured, not tested:
`NtpOverSshAccuracyMeasurement`, category `Measurement`, asks one Norn server from Norn's client
over thirteen paths on loopback, where both read one clock and the true offset is zero: NTP and
NTS over UDP, NTP over SSH on a connection of its own and on a connection whose second channel
carries 4 KB messages all the time, NTPv5 over UDP and the same two ways over SSH, and the
interleaved mode of NTPv4 and NTPv5 over the same three ways each. It reports delay and offset,
raw and after the clock filter of RFC 5905 section 10 that section 10.6 requires, and how often
T1 came after the server's T2 and T3 after the client's T4 — with one clock on both ends, a T1
read after the request had arrived, or a T3 after the response had. On a Windows 11 machine with 16 logical processors on 2026-12-05,
three runs of 400 samples per path, on a machine busy with other builds, so p99 and the maximum
are its stalls more than the paths':

| Path | Delay, median | Offset, median (bias) | Offset error, p95 | After the clock filter, p95 |
|---|---:|---:|---:|---:|
| NTP over UDP | 0.13–0.18 ms | 0.00 to +0.03 ms | 0.06–0.14 ms | 0.02–0.03 ms |
| NTS over UDP | 0.18–0.19 ms | 0.00 to +0.01 ms | 0.04–0.07 ms | 0.02–0.03 ms |
| NTP over SSH, dedicated | 0.31–0.33 ms | +0.05 to +0.06 ms | 0.11–0.14 ms | 0.08–0.09 ms |
| NTP over SSH, shared with load | 0.23–0.54 ms | −0.01 to 0.00 ms | 0.23–1.9 ms | 0.03–0.11 ms |
| NTPv5 over UDP | 0.16–0.23 ms | +0.01 to +0.05 ms | 0.05–0.20 ms | 0.03–0.06 ms |
| NTPv5 over SSH, dedicated | 0.30–0.33 ms | +0.05 to +0.06 ms | 0.09–0.12 ms | 0.07–0.08 ms |
| NTPv5 over SSH, shared with load | 0.23–0.25 ms | 0.00 ms | 0.14–0.20 ms | 0.03 ms |

No T1 came after T2 on any path. The clock filter takes UDP to a few hundredths of a
millisecond and SSH to a tenth at most. SSH costs about twice the delay of UDP, a spread under
load that is wider still, and a bias of +0.05 to +0.06 ms on a connection of its own: T1 is
read right before the request is written to the channel, as section 10.6 has it, and the write
to SSH is charged to the way there.

Section 10.6 had NTPv5 and the interleaved mode read T1 right after the write, as they do not
carry it in the request. Measured so, NTPv5 over SSH had T1 after T2 in up to 27 of 400 samples,
on a connection of its own as well, and the clock filter, which keeps the shortest delay, kept
them in up to 104 of 393 windows: its p95 rose to 0.03–0.87 ms, and once it kept a sample 81 ms
off. A write returns when SSH and the other channels let it, which can be long after the request
has arrived; the response arrives during the same wait, so the delay comes out short and the
offset off by it. Read after the write, NTPv4's T1 does the same: the bias of a connection of its
own goes (−0.01 ms), but under load the filter's p95 rose from 0.03 ms to 0.5–2.8 ms. A T1 read
early only makes the delay longer, where the filter discards it, so section 10.6 now has every
version and mode read T1 right before the write. What loopback cannot show is what section 10.6
fears most: a lost segment's retransmission timeout, a window to wait for, a slow link.

On Linux - Debian 13 in WSL 2, the same machine, three runs - UDP is as good, and SSH under
load much worse:

| Path | Delay, median | Offset, median (bias) | Offset error, p95 | After the clock filter, p95 |
|---|---:|---:|---:|---:|
| NTP over UDP | 0.17 ms | +0.01 ms | 0.05–0.06 ms | 0.02–0.03 ms |
| NTS over UDP | 0.19–0.20 ms | −0.01 to 0.00 ms | 0.04–0.05 ms | 0.02 ms |
| NTP over SSH, dedicated | 0.52–0.57 ms | +0.05 to +0.08 ms | 0.12–0.15 ms | 0.10–0.11 ms |
| NTP over SSH, shared with load | 1.2–5.3 ms | +0.02 to +0.21 ms | 7.2–14 ms | 0.10–0.16 ms |
| NTPv5 over UDP | 0.17–0.20 ms | +0.01 to +0.02 ms | 0.05–0.08 ms | 0.02–0.03 ms |
| NTPv5 over SSH, dedicated | 0.50–0.54 ms | +0.02 to +0.04 ms | 0.08–0.14 ms | 0.08–0.10 ms |
| NTPv5 over SSH, shared with load | 1.2–4.8 ms | +0.03 to +0.29 ms | 6.1–13 ms | 0.18–0.48 ms |

No T1 came after T2 there either. The loaded channel moved 29,000 to 39,000 messages of 4 KB in
the time of a path, against 75,000 to 165,000 on Windows: SSH itself is slower there, and the
responses wait behind the load, once long enough for the clock filter to keep a sample 6.3 ms
off. That is the case section 10.6 meets with a connection of its own for NTP. The reports of
all these runs are in [measurements/ntp-over-ssh-accuracy](measurements/ntp-over-ssh-accuracy).

The interleaved mode (RFC 9769, section 8 of draft-ietf-ntp-ntpv5-10) has the server send, in
each response, the T3 of the one before, read once that one had gone. Norn's server read it once
the send or the write had returned, and on loopback that was worse than the basic mode on every
path, UDP included: T3 came after the client's T4 in 1 to 34 of 400 samples on Windows and in up
to 16 on Linux, and the clock filter kept such samples in up to 109 of 393 windows - the same
trap as a late T1, on the server's side. Section 10.6 has the server read T3 right before it
writes the response, so Norn now does so in a channel, and on UDP takes the reading before the
send plus at most twice the shortest send, as its client then did for T1. Four runs before and three
after, on Windows:

| Path | Before: T3 after T4 (filter picks) | Before: bias | After: T3 after T4 | After: bias | After: filter p95 |
|---|---:|---:|---:|---:|---:|
| NTP interleaved over UDP | 4–6 (7–24) | +0.03 to +0.08 ms | 0 | +0.04 to +0.05 ms | 0.04–0.05 ms |
| NTP interleaved over SSH, dedicated | 1–9 (0–34) | +0.08 to +0.10 ms | 0 | +0.08 to +0.09 ms | 0.09 ms |
| NTP interleaved over SSH, shared with load | 10–34 (17–109) | +0.03 to +0.05 ms | 0 | −0.03 to −0.01 ms | 0.05–0.22 ms |
| NTPv5 interleaved over UDP | 2–10 (2–32) | +0.03 to +0.08 ms | 0 | +0.04 to +0.06 ms | 0.04–0.06 ms |
| NTPv5 interleaved over SSH, dedicated | 2–9 (8–40) | +0.08 to +0.09 ms | 0 | +0.08 ms | 0.08–0.09 ms |
| NTPv5 interleaved over SSH, shared with load | 8–18 (26–56) | +0.03 to +0.04 ms | 0 | −0.02 to −0.01 ms | 0.08–0.38 ms |

On Linux T3 came after T4 in 9 to 16 samples under load before, and in none after. Over SSH the
interleaved mode is now as good as the basic mode and no better. On UDP it kept a bias of +0.03 to
+0.06 ms, against 0.00 to +0.03 ms of the basic mode, and that was two things. The server counted
its send to T3: it sends on a socket it keeps, without the cost of a first datagram, and its send
of about 30 to 45 µs on loopback comes once the datagram has left, so since Norn bf02aeb it takes
T3 on UDP as the reading right before the send, as in a channel. And the client's T1 came early
in every mode, as the next paragraph tells. With both changed, the median offset is −0.013 to
+0.002 ms on all five UDP paths, the interleaved ones included, on Windows and on Linux. On
loopback the interleaved mode has nothing more to gain: what it is for, a transmit timestamp taken
after a send that a slow interface or a timestamping NIC delays, does not happen here.

The measurement found a bias of UDP first, +0.10 to +0.12 ms on NTP and NTS alike, which no
filter could remove. Norn's client asks from a socket of its own for every query (RFC 9109), and
the first datagram of a socket costs 100 to 250 µs on Windows before it leaves, against some
20 µs for the next; read before the send, T1 charged it to the way there. Read after the send, T1
was late whenever the thread stalled once the datagram had left: on loopback the server answers
inside the send, T4 is late as well, the delay comes out short and the offset off by the stall,
up to 1 ms, and the clock filter kept such a sample in 8 to 27 of 100 windows. Norn now takes the
reading right before the send and adds the send, up to twice the shortest send seen: T1 came
after T2 in 1 of 2,400 samples, by 26 µs, the filter kept none, and its maximum fell from
0.11–1.07 ms to 0.03–0.07 ms, for a median delay some 50 µs longer. The request still carries
the reading from before it was built, which the server echoes.

The shortest send seen only ever falls, though, and in one process that asks for long it fell far
below the usual one: to 45 µs among sends of 205 to 246 µs on Windows, to 16 µs among sends of
about 105 µs on Linux. A send then counted for 90 and 32 µs, T1 came early, and the offset of
every later query was off by half the rest - +0.05 to +0.07 ms on Windows, where it had been
+0.01 (`measurements/udp-send-time`). Since Norn bf02aeb the cap is the median of the last 63
sends, which follows the sends up and down. Twice the median was tried first and let a send that
stalled once its datagram had left count up to twice the usual cost: the late T1 was back. Three
runs of each on each system, over the five UDP paths:

| Cap of the send counted to T1 | Offset, median | T1 after T2, of 400 (filter picks) | Filtered error, p95 | Filtered error, max |
|---|---:|---:|---:|---:|
| twice the shortest send seen | −0.010 to +0.056 ms | 0 (0) | 0.010–0.055 ms | 0.024–0.067 ms |
| twice the median of the last 63 | −0.018 to +0.015 ms | 0 to 38 (0 to 108) | 0.012–0.141 ms | 0.018–0.242 ms |
| the median of the last 63 | −0.013 to +0.002 ms | 0 to 2 (0 to 2) | 0.008–0.027 ms | 0.015–0.057 ms |

In the two median rows the server already reads T3 before the send. The SSH paths do not use the
cap; they came out as before.

### Transport and PKI

| RFC | Focus | |
|---|---|:--:|
| 8446 | TLS 1.3 required — a 1.2-only client is refused | ✅ |
| 7301 | ALPN `ntske/1` selected and echoed, verified against two independent TLS stacks | ✅ |
| 5480 §2.1.1 | EC public keys encoded as a named curve rather than explicit parameters; a certificate carrying explicit parameters is unusable by SChannel/CNG | ✅ |
| 9109 | Source port randomization: queries leave from an ephemeral port, never 123, and not the same one twice | ✅ |
| 9525 §6.3 | Certificate identity: which host names a certificate speaks for — a wildcard covers exactly one label, never the apex and never two; partial and misplaced wildcards are ignored rather than guessed at; the Common Name is not a fallback | ✅ |
| 6125 | Certificate identity: the configured certificate is presented, and accepted by a third-party client | 🟡 |
| systemd | Sockets handed over, as a `.socket` unit passes them on (`sd_listen_fds(3)`), Norn's `InheritedNTPSockets`, `InheritedNTSKESockets`, `InheritedNTPOverTLSSockets` and `InheritedSSHSocket`: plain NTPv4 and NTPv5, NTS-KE and NTS for NTPv4 and NTPv5 answered on them, also on sockets made from a bare handle as a service makes them from its descriptors; NTP over TLS (BSI TR-03109-5) and NTP over SSH answered on the sockets handed for them, by one server and by the next, their ports those of the sockets and not the ports given beside them; several sockets each answered, one of both families on `[::]` from 127.0.0.1 and ::1; no port of its own bound; without a URL to advertise, the port of the UDP socket handed named in the key exchange, in an NTPv4 Port Negotiation record and without a host, and a client told no port queries it there - RFC 8915 §4.1.8 has a client told nothing ask 123 - while a URL to advertise is named instead, and a port of its own is not named without one, as it may sit behind a port forwarded to it; a shutdown leaves them open, and a request and a key exchange that arrive before the next server starts are answered by it; the next server takes the cookies of the one before with the same master keys file and refuses them without one; a TCP socket for NTP, a UDP socket for NTS-KE, NTP over TLS or SSH, an SSH socket without an authenticator and one socket handed to two listeners refused. Norn's `SystemdSockets`, reading `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES` as `sd_listen_fds_with_names(3)` does: sockets without a name of their own (`norn.socket`) by their kind, UDP to NTP and TCP to NTS-KE, one named `ntp-over-tls` where its name says, and each answered for what it is; a name that says nothing (`ntp-tls`) refused before any descriptor is made a socket. Hermetic, on loopback, and in the WSL interop lane with real file descriptors: `norn serve`, published for linux-x64, under two of systemd's own `systemd-socket-activate`, one inside the other as one unit with a `ListenDatagram=` and a `ListenStream=` - the request that woke it answered on the UDP socket, the key exchange on the TCP one naming the port of the UDP one, NTS answered, named `ntp:nts-ke` and after the unit alike; SIGTERM ending it with 0 after it shut down; a socket named `ssh` ending it with 1. No systemd as PID 1 is run: WSL has none | ✅ |

### NTPv5 — draft-ietf-ntp-ntpv5-10

Against a draft, and so pinned to one: the suite's own codec (`RawNtpV5/`) is written from the
text of -10, and a server is asked with the draft's Draft Identification field and nothing
else. Norn answers it on `NTPv5Support.Draft`, plain and with NTS (§11). For NTS the keys
are the suite's own: the key exchange runs over Norn's SSH listener with the Transported Secret,
whose keys this side derives itself — under RFC 8915 §5.1's context of NTPv4, `0x0000`, as chrony-ntp5 has them — and
the request and response go through the suite's codec and AEADs alone.

Two other implementations speak it, both by the draft's author and listed in its §14:
**chrony-ntp5** and **ntp5-exp**. Neither is packaged anywhere, so
`interop/setup-ntpv5-peers.sh` builds them from source, pinned to their -10 commits, and
`NTPv5InteropTests` runs them against Norn both ways (see the table at the top). They are
asked what they made of Norn themselves — `chronyc ntpdata` for the version and mode chrony-ntp5
spoke, ntpnode.py's log for what ntp5-exp received, measured and selected. They found two
things in Norn:

- **NTS keys for NTPv5.** chrony-ntp5 derives them with the NTPv4 exporter context, protocol
  octets `0x0000`, and seals the same cookies for both protocols. RFC 8915 §5.1 is "Key
  Extraction (for NTPv4)" with those octets "SHALL be zero", and draft -10 §11 adds no
  extraction of its own. Norn had used `0x8001` and met silence; it now takes the NTPv4 keys
  for NTPv5 too, and the cookie alone names the protocol.
- **More than one next protocol.** chrony-ntp5's NTS-KE server agrees to `[0, 0x8001]` at once,
  which RFC 8915 §4.1.2 allows ("the client MAY proceed with one or more of them") and Norn's
  client refused. It now takes any subset of what it offered, and NTPv5 where it is among them.

And one in chrony-ntp5: as an NTS client it offers `0x8001` without the record `0x4001` that
names the draft, which §11 makes a "MUST" for a draft client. A draft server "MUST not accept
NTPv5" without it, so Norn's server agrees to NTPv4 with it, and does so authenticated.

| Draft | Focus | |
|---|---|:--:|
| §6, §9 | A basic request answered in NTPv5: version, mode, the client cookie copied, no flag the request did not set and none NTPv5 does not know, both timestamps set and in order | ✅ |
| §6 | The Era is the era of the receive timestamp, 0 today and 1 for a server whose clock is past 2036, with the seconds of that era | ✅ |
| §5, §6 | Root delay and dispersion in time32 (28 fractional bits) rounded up, on both sides of the half, and infinity for what is 16 s or more | ✅ |
| §6, §10 | The timescale asked for, or one that exists — never an undefined one | ✅ |
| §7, §10 | The response exactly as long as the request, however it is padded; an unknown extension field ignored and made up for with a Padding field; a field's Length without the message padding, so odd lengths are read right | ✅ |
| §7.1 | Answered only for the draft the client named, by its full name: not the previous draft, not a prefix or an extension of the name, not null-terminated, not in capitals, and not a request that names none | ✅ |
| §7.6 | Server Information: 8 octets, NTPv4 and NTPv5 among the versions, only defined flags | ✅ |
| §10 | Unknown flags ignored; an unsynchronized server answering only a client that set the Unsynchronized flag, and setting it | ✅ |
| §6, §10 | Dropped: every mode but 3, a length not divisible by 4, an extension field shorter than its header or past the end | ✅ |
| §12 | An NTPv4 request with "NTP5DRFT" in its reference timestamp gets it back from a server that speaks NTPv5, and from no other | ✅ |
| §8, §10 | Interleaved mode by server cookie: a zero or unknown cookie answered in the basic mode with a cookie of the server's own; a known one drawing the transmit timestamp of the previous response, after its software one and before the next request; Server Information naming the Interleaved flag exactly where the server interleaves | ✅ |
| §7.4 | Reference IDs: 32 entries, the server's own non-zero 56-bit ID first at 100 %, unused ones at 255 and zero; fragments from their index at the request's length; an index that does not fit ignored and padded for; the lists of two weighted sources combined, halved, duplicates summed and sorted, shares rounded up | ✅ |
| §7.7 | Correction: 28 octets, last, the request's Delay Correction and Path ID copied to the origin fields, the server's own and Reserved zero | ✅ |
| §7.8, §7.9 | Reference Timestamp before the request and equal to the NTPv4 one; Monotonic Receive Timestamp keeping its epoch and advancing as the receive timestamps do | ✅ |
| §11, RFC 8915 §4.1.2 | NTS-KE, over TLS and over SSH alike: NTPv5 (`0x8001`) agreed only for a client naming exactly this draft in record `0x4001`, NTPv4 otherwise and nothing for NTPv5 alone; of both offered the client's first, one protocol alone — Norn's reading of an order the RFC gives no meaning — and over SSH the cookies good in the protocol agreed; the record not echoed, and no Bad Request for it with NTPv4 alone; an AEAD record required | ✅ |
| §11, RFC 8915 §5.1 | The exporter context of NTPv5 that of NTPv4, `0x0000`, Norn's and the suite's; keys derived here under it authenticating both ways for algorithms 15, 30 and 31, from the Transported Secret and from the SSH Exporter, and the keys of `0x8001` (SSH Key Binding 1.1) of the same exchange not | ✅ |
| §11, RFC 8915 §5.7 | The response authenticated over everything before its authenticator, the Unique Identifier echoed, as long as the request; one cookie for the one spent and one per placeholder, none for a placeholder of another length; the new cookies good for the next request | ✅ |
| §6, §7.3, §11 | A request whose NTS fails (authenticator, a short or missing Unique Identifier, two cookies or authenticators, an NTS field after the authenticator, a foreign cookie) dropped; answered with the Authentication NAK flag, stratum 0, no timestamps and no authenticator only where it set the flag | ✅ |
| §11, RFC 8915 §6 | An NTPv4 cookie refused in NTPv5, an NTPv5 cookie answered with an NTS NAK in NTPv4 — under the same keys, so by the cookie alone | ✅ |
| §7.7, §11 | A Correction after the authenticator answered after the response's authenticator; any other field after it not answered; a server of NTS alone dropping plain NTPv5; `AuthenticatedOnly` interleaving NTS alone | ✅ |
| §7.5 | Time Sources: every source with its share encoded as in §7.4, its Authenticated flag, and the identifier of its kind at that kind's length (none, IPv4, IPv6, reference ID); fragments from their index, no longer than the request and skipping no source to fit a shorter one; an index that is no source answered with an empty field; not answered where not enabled, and padded for; a request shorter than 20 octets of data or not divisible by 4 not answered with it | ✅ |
| §7.10 | Secondary Receive Timestamp: 16 octets, in UTC the header's own era and receive timestamp, in TAI exactly 37 s later, zero for a timescale supported without a value, an unsupported timescale ignored and padded for, every supported one of several requested answered once | ✅ |
| STS §2.3 | Signed responses in NTPv5, the white paper [Secure Time Synchronization](https://github.com/OpenChargingTechnology/Whitepapers/blob/master/SecureTimeSync/README.md#23-signed-responses): the public keys in the key exchange where asked for in record `0x4E00`, one `0x4E01` per key with its id, point, curve and algorithm, and none where not asked; for a key of P-256, P-384 and P-521 and the room of 80, 112 and 152 octets, the first response the measurement - the announcement `0x80` under the authenticator in place of the request field and as long as it, no signature, the room after the authenticator as Padding - and the second the first up to the end of its authenticator, the signature field and Padding up to the length of the request, its DER signature verifying with .NET's ECDSA against the key the exchange named, and not over another transmit timestamp; a Correction in the first response only; a key asked for by its id signed with, also one not the newest; any key the valid one whose notBefore is the latest, a key valid within the lead time named and one past its notAfter not; a key not valid yet, past its last day or not the server's, no key at all, no room, four octets too little and the room of P-256 for a key of P-521 announced as none, with no second response; the cookie of a placeholder before the signature; a request field after the authenticator and one without NTS not answered | ✅ |
| §7.3 | MAC | — |

Norn's NTPv5 client is tested against `ScriptedNtpV5Server`, a loopback server that answers each
request with whatever a test scripts. Its responses are written with the suite's codec and,
under NTS, sealed with keys of an NTS-KE response the suite assembles from records. The client's
clock stands still, so T1 and T4 are one known instant and every offset comes out exactly. A
response the client must ignore is sent first with 1000 s, a valid one after it with 10 s:
only a client that ignored the first and kept waiting measures 10 s, as §9 step 4 has it ("MUST
ignore all invalid responses and accept only the first valid response"). Each check was taken
out of Norn in turn, and 20 of 23 removals failed a test. Three did not because they change
nothing: a flag the client does not know is one it did not set, a correction too big to be
represented makes delay_c negative, and the §12 echo is checked twice. Of the key exchange
for NTPv5, eleven checks of client and server were taken out the same way, of the interleaved
mode seven, and of the fields a response brings nine; each failed a test. Of signed
responses in NTPv5 eight were changed in Norn, four in the server and four in the client - the
key asked for ignored, the signature over the whole first response, the room before the
authenticator, no check of the room, no check of a key's validity, an announcement taken after
the authenticator, the room of the shortest key, a second response taken that does not repeat
the first - and each failed a test.

| Draft | Focus — Norn as NTPv5 client | |
|---|---|:--:|
| §6, §9 | The request: version 5, mode 3, a multiple of 4 octets, every header field zero but timescale, flags and client cookie, the timescale asked for, the flags of the mode asked for (0x1 for an unsynchronized server, 0x4 under NTS), a new random client cookie every time | ✅ |
| §7.1, §7.4, §7.7 | The Draft Identification once, by its full name, unterminated; Reference IDs requested from index 0 by a client that serves time, in a multiple of 8 octets, at one length for the association; a Correction only where asked, 28 octets of zeros, last — under NTS after the authenticator | ✅ |
| §11, RFC 8915 §5.7 | The NTS request: one Unique Identifier of at least 32 octets, one cookie from the key exchange and one authenticator opening under the C2S key over everything before it, placeholders as long as the cookie, a new identifier and cookie every time | ✅ |
| §9, §12 | Ignored, with the next valid response taken: another version or mode, another client cookie, a zero one (an NTPv4 server's), an unknown flag or one the request did not set, a malformed message, a response from another port; of two valid ones the first. Reserved bits, Padding and a missing Draft Identification do not make a response invalid | ✅ |
| §9, §11, RFC 8915 §5.7 | Under NTS ignored: no authenticator, the C2S key, a changed byte, another or no Unique Identifier, one only after the authenticator; new cookies taken from inside the authenticator only | ✅ |
| §6, §7.3 | The Authentication NAK: no time, reported as a NAK, overtaken by a valid response after it, not believed without the request's Unique Identifier, and then without costing the cookies | ✅ |
| §9 | Usable only when synchronized, of stratum 1 to 15 or a configured maximum, root delay and dispersion within their maximum and not infinite, the timescale asked for and both timestamps set | ✅ |
| §8, §9 | Offset and delay of the four timestamps; the era expanded, in 2036 and for a transmit timestamp across the rollover; corrections applied as §8 has them, with frequency error and frame times, and not where Co, Cd or delay_c is negative, where one is too big to be represented, where none was asked for — and applied after the authenticator under NTS | ✅ |
| §6, §9 | The poll field: no request before its interval, none at all after 127 (also at stratum 0), and an absurd one followed no further than 2^18 s | ✅ |
| §7.4–§7.6, §7.10, §9 | The fields a response brings: the client's own reference ID in the server's list a loop at any share and the response not usable, none without it or without the list, entries that are not 8 octets not read; time sources of all four kinds read with share, flag, address or code, an empty list as none, and a list with a source past the end or an identifier of the wrong length not taken at all; Server Information of 8 octets alone; the offset of TAI as exactly 37 s from the two timestamps and their eras, also across the rollover, and no time or offset for a timestamp of zero or a timescale not answered | ✅ |
| §8, §9 | Interleaved mode, as in Figure 15: the flag and a zero server cookie first, then the cookie of the last valid response and not of an ignored one, zero again after too many missed responses, none in the basic mode; an interleaved response measured with the previous exchange's T1, T2 and T4 and its accurate T3, also across a lost response and under NTS; a basic response to an interleaved request measured on its own; an interleaved answer with no exchange held for it measuring nothing | ✅ |
| §12 | Negotiation: NTPv4 first with "NTP5DRFT" in the reference timestamp, NTPv5 after its echo and not after "NTP5NTP5" or none, back to NTPv4 after two unanswered NTPv5 requests and not after one, the magic not followed while sticking with NTPv4, and advertised again after | ✅ |
| §11, RFC 8915 §4.1.2 | The key exchange, over TLS and over SSH: NTPv5 offered before NTPv4 in one critical record, the draft named in record `0x4001`, not critical and unterminated; NTPv4 alone and no draft without NTPv5. NTPv5 proceeded with where it is among what was agreed, alone or beside NTPv4 in either order, NTPv4 where it is not; nothing agreed, a protocol not offered — alone or beside one that was — and NTPv5 to a client that did not offer it refused; an echoed `0x4001` ignored | ✅ |
| §11, SSH Key Binding 1.2 §5.4 | Over SSH the keys of NTPv5 those of NTPv4's context `0x0000`, from the Transported Secret and from the SSH Exporter, not those of `0x8001`; and taken for NTPv5: a scripted server that answers only a request under the keys derived here, and seals under them, is queried and authenticated | ✅ |
| §11 | Against Norn's server: NTPv5 agreed and two authenticated NTPv5 queries, over TLS and over SSH with either method; NTPv4 for a client or a server without NTPv5, its NTPv4 query authenticated and an NTPv5 query refused before it is sent | ✅ |
| §11, RFC 8915 §4.1.2 | The cookies of one version not in the other: under a key exchange of NTPv4 no NTPv5 request, even to a scripted server that would answer it | ✅ |
| §11, RFC 8915 §4.1.2 | And under a key exchange of NTPv5 alone no NTPv4 request, which Norn's `QueryTime` sent with the NTPv5 cookie until this test; under one of NTPv4 beside NTPv5, in either order, or one without a Next Protocol record, the NTPv4 request with a cookie of the exchange | ✅ |
| STS §2.3 | Signed responses in NTPv5, against a scripted server signing with keys of the suite's own: the request field with the key's id and two zero octets, then the room of its curve (80, 112, 152) before the authenticator, for any key the room of the longest named, and neither without asking. What the client concludes, by the table of the white paper: *Verified* on each curve, by id and as any key, with the second response as it came; *Invalid* for another key under the named id and for a changed octet; *Key not valid* judged at the response's transmit time - a key that ends before it fails, one that begins after the client's time but before it is verified; *Wrong key*; *Unknown key* failing only where asked for by id; *Not signed* for the announcement of none and for no announcement, and for one after the authenticator. A signed datagram that does not repeat the first response passed over for the one that does; an announced second response that does not come, or only as one that does not repeat the first, fails the query, as in NTPv4 - Norn's choice | ✅ |

### NTP over TLS — BSI TR-03109-5 chapter 7

The NTP of German smart meter gateways: an NTPv4 client/server exchange of RFC 5905 carried in
a TLS connection instead of UDP datagrams, as [TR-03109-5](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR03109/TR-03109-5_Detailspezifikationen.pdf)
(version 1.0, 2023-11-24) has it. On the wire it is the bare 48-octet header in either
direction - no length prefix, no extension fields, no MAC - and chapter 6 says how the
connection is made. Norn serves it on `NTSServer.NTPOverTLSPort`, under the certificate NTS-KE
shows, and asks it with `NTPOverTLSClient`.

NTPv5 is not the guideline's, which knows NTPv4 alone, but section 6.1 of the white paper
[Secure Time Synchronization](https://github.com/OpenChargingTechnology/Whitepapers/blob/master/SecureTimeSync/README.md#61-ntpv5-over-tls):
an NTPv5 message of draft-ietf-ntp-ntpv5 goes behind a big-endian uint16 of its length, 48 to
2,047 octets, since a draft request is never just its header; NTPv4 stays bare. The first octet
tells which - a length below 2,048 has the bits VN 0, which no NTP message has - so both share
one connection, and the offer of § 12 of the draft travels in NTPv4 inside TLS. Norn's server
answers NTPv5 there where `NTPv5` is enabled; its client asks with `QueryNTPv5`, or
`QueryNegotiated` for `Versions` `v5, v4`.

Both directions are held to it over the platform's own TLS (`SslStream`: SChannel on Windows,
OpenSSL on Linux), never the BouncyCastle both ends of Norn run on, with this suite's NTP codec
(`RawNtpOverTls/`): `NtpOverTlsServerTests` against Norn's server, `NtpOverTlsClientTests`
against a scripted server that keeps what it was sent and answers what a test tells it to.

| Requirement | Focus | |
|---|---|:--:|
| BuildRequest.10, .20, .30 | The client's request is an NTPv4 client request of 48 octets, without extensions, and nothing follows it on the connection | ✅ |
| BuildRequest.40, Table 7.1 | A minimized request: zero everywhere but version 4, mode 3, precision 32 and a random transmit timestamp - the default; an ordinary one carries the client's clock | ✅ |
| ProcessResponse.10 | A response delayed more than 9 s is ignored | ✅ |
| ProcessResponse.30 | One whose origin is not the request's transmit timestamp is ignored | ✅ |
| ProcessResponse.40 | One whose transmit timestamp cannot be converted (zero) is ignored | ✅ |
| ProcessResponse.50, .51, .52 | Leap indicator 3, a version below 4, a mode other than 4: each ignored | ✅ |
| ProcessResponse.110 | More than 1000 s off a synchronized clock is ignored; the same response sets an unsynchronized one (§ 7.1.1) | ✅ |
| § 7.3.2.1 | The offset of the server's clock, and the maximum error `rootdelay/2 + rootdisp` | ✅ |
| § 7.1.1 | A kiss is not processed: stratum 0 is no time | ✅ |
| Table 7.1, note | Norn's server answers an ordinary and a minimized request alike: version 4, mode 4, the origin echoed, synchronized, no extension fields - and several on one connection | ✅ |
| § 7.1.1, RFC 5905 § 9.2 | What is no client request - mode 1, 4 or 5 - is not answered, and the connection ends | ✅ |
| TLS.Handshake.10, .180, .190 | TLS 1.2 and 1.3 on both ends, the fallback to 1.2 on both, nothing below 1.2; an RSA server key over TLS 1.2 gets an ECDHE_RSA suite | ✅ |
| TLS.OpenHanSessionAsClient.30 | The client names the server by SNI, and sends none for a literal address | ✅ |
| TLS.Handshake.130, .160 | An untrusted server certificate ends the handshake, before any request | ✅ |
| Client certificates | A server told to judge them answers no client without one, over 1.2 and 1.3, and shows the validator the one it was given; the client shows its own where it is asked | ✅ |
| ALPN | None needed, and none selected for a client that offers one | ✅ |
| STS § 6.1, framing | An NTPv5 request goes behind its length and is answered behind it, as long as the request, over TLS 1.2 and 1.3, also by a server of NTS alone; a bare NTPv5 header, an NTPv4 header behind a length, another draft, a length of 47 or 16,384 get no answer; without NTPv5 the server answers none | ✅ |
| STS § 6.1, one connection | The offer in bare NTPv4, NTPv5 behind a length, NTPv4 again: each answered in its own framing | ✅ |
| STS § 6.1, the request | Norn's NTPv5 request names its draft and nothing else: a random client cookie, zero in what only a server fills, nothing after it | ✅ |
| STS § 6.1, ProcessResponse | In NTPv5: mode .52, version .51 (and a bare answer), client cookie .30, flag *Unsynchronized* .50, transmit timestamp .40, 9 s .10, 1000 s .110; stratum 0 (§ 9.5) and another draft (§ 9.4); offset and maximum error | ✅ |
| STS § 3.2.4, draft § 12 | The offer is echoed by a server of NTPv5 alone; the client offers in a request minimized but for the magic, changes to NTPv5 after the echo, stays with NTPv4 without one, and goes back to NTPv4 when NTPv5 goes unanswered | ✅ |

What the guideline leaves open, Norn decides: the server answers as many requests as one
connection brings and closes a connection silent for 30 s; the client sends one request per
connection. The Extended Key Usage *Time Stamping* that the Secure Time Sync white paper names for the
gateway's certificate is not checked by Norn's client; a validator of one's own can.

### The command line

Norn ships a `norn` executable alongside the library (`libs/Norn/NornCLI`), and this suite
tests it as a process rather than as a method call — argument strings in, exit code and two
streams out, which is the whole of what a CLI promises.

| | Focus | |
|---|---|:--:|
| `norn query` | Measures against an NTS, plain NTP, NTP-over-TLS or NTP-over-SSH server; `--plain`, `--tls`, `--ssh`, `--ke-ssh`, `--ntpv5`, `--negotiate`, `--signed`, `--bootstrap-roughtime`, `--count`, `--interleaved`, `--insecure` reach what they name, a Kiss-o'-Death is reported as itself rather than as four failed NTS checks | ✅ |
| `norn group` | Queries several servers in parallel via `TimeSourceGroup` (RFC 5905 § 11.2.1 root-distance selection or `--max-deviation`), outvoting lying servers and reporting `SetAside` and consensus offset | ✅ |
| `norn ke` | Runs the key exchange over TLS or SSH (`--ssh`) with optional NTPv5 (`--ntpv5`) and reports the TLS/SSH details, negotiated protocols, AEAD, certificate/host key, timings and records | ✅ |
| `norn roughtime` | Queries RFC 10049 Roughtime servers (UDP/TCP, Ed25519/Ed448/ML-DSA/hybrids/SLH-DSA), chains server lists (`--servers`), writes `application/roughtime-malfeasance+json` (`--malfeasance-out`) and independently verifies saved reports (`--verify-malfeasance`) | ✅ |
| `norn serve` | Runs a server; `--stratum`, `--refid`, `--rate-limit`, `--deny`, `--allow`, `--ntpv5`, `--tls-port`, `--roughtime-port`, `--roughtime-keys`, `--roughtime-suites`, `--no-plain` and `--signing-key` reach the wire. An `--allow` without `--deny` is refused, with the command line that was most likely meant, and so is a network that changes nothing. A taken port fails with a sentence rather than a stack trace. Supports systemd socket activation (`LISTEN_FDS`, including `FileDescriptorName=roughtime`) and service notifications (`sd_notify`: `READY=1`, `STATUS=…`, `WATCHDOG=1`, `STOPPING=1`) | ✅ |
| Exit codes | 0 success, 1 the operation failed, 2 the command line could not be understood — a mistyped option is an error rather than a shrug | ✅ |
| `--json` | stdout carries the document and nothing else; warnings and errors stay on stderr, including on failure | ✅ |

### Roughtime — RFC 10049 (and crypto-agile Ed448 / PQC suites)

Norn implements RFC 10049 Roughtime on UDP and TCP (port 5319) as a cold-start bootstrap for
NTS-KE certificate validation and as a standalone client/server, plus version-bound crypto-agile
suites in the RFC 10049 § 12.2 Private Use range (`0xC04E____`): `ed448` (`0xC04E0001`),
`ml-dsa-44` (`0xC04E0011`), `ml-dsa-65` (`0xC04E0012`), `ml-dsa-87` (`0xC04E0013`),
classical+PQC hybrids `ed25519+ml-dsa-65` (`0xC04E0021`) and `ed448+ml-dsa-87` (`0xC04E0022`),
and `slh-dsa-sha2-128s` (`0xC04E0031`). All wire, Merkle and cryptographic checks are asserted
independently by `RawRoughtime` and `ScriptedRoughtimeServer`.

| Section | Focus | |
|---|---|:--:|
| § 4, § 5 | `"ROUGHTIM"` packet framing (UDP and TCP), strictly ascending uint32 tags, 4-octet offset alignment, rejection of non-4-aligned offsets, unsorted/duplicate tags, trailing bytes and non-zero alignment padding; per-server exponential backoff (`min(1.5^(n-1), 86400)` s) never reset until a properly signed response is verified | ✅ |
| § 5.1, § 9.7 | Client UDP `ZZZZ` padding >= 1024 octets; server silently drops short UDP requests (< 1024 B) while accepting unpadded TCP requests; unknown `SRV`, `TYPE!=0` and wrong `NONC` length ignored | ✅ |
| § 5.2, § 5.4 | Client rejects `TYPE!=1`, wrong `NONC`, unoffered `VER`, `VER` absent from `VERS`, `RADI=0`, `MIDP` outside `[MINT, MAXT]`, corrupt `CERT.SIG` or root `SIG`, corrupt `ROOT` and non-zero unused `INDX` bits | ✅ |
| § 5.3 | SHA-512/256 Merkle tree (`0x00` leaf over full request packet, `0x01` internal node, `0xff` `SRV`), multi-request batch signing (`BuildBatchForKey`) verified independently | ✅ |
| § 6 | Cold-start NTS-KE bootstrap: a simulated `1970-01-01` clock fails strict X.509 certificate validation (`NotTimeValid`), then establishes a monotonic `RoughtimeTimeProvider` from two independent Roughtime servers and completes strict X.509 NTS-KE + authenticated NTPv5 | ✅ |
| § 7 | Unknown grease tags in server responses ignored without breaking verification | ✅ |
| § 8.2, § 8.3, § 8.4.1 | `application/roughtime-server+json` (Appendix A) round-trip; multi-server causal chaining (`H(prev_resp \|\| rand)`); lying server produces cryptographically verifiable `application/roughtime-malfeasance+json`; published RFC 10049 Appendix B 3-server vector verified byte-for-byte | ✅ |
| § 9.5 | All 8 signature suites (`ed25519`, `ed448`, `ml-dsa-44/65/87`, `ed25519+ml-dsa-65`, `ed448+ml-dsa-87`, `slh-dsa-sha2-128s`) verified independently end-to-end; hybrid suites fail if either classical or PQC half is tampered | ✅ |
| Fuzzing | Differential fuzzing (`RoughtimeFuzzTests`) of `RoughtimePacket.TryParse`, `RoughtimeClient.ValidateResponsePacket` and `RoughtimeServer.HandleRequestPacket` against `RawRoughtimeWire` (50,000 iterations) | ✅ |
| Ops & Online Interop | Persistent root key store (`RoughtimeKeyStore`, `0600` on Unix), `System.Diagnostics.Metrics` (`Vanaheimr.Norn.Roughtime.Server`), TCP connection limits (global `SemaphoreSlim`, per-IPv4/IPv6-`/64` cap, idle timeout and absolute connection lifetime), systemd `FileDescriptorName=roughtime` socket activation, and live `Online` interop against `roughtime.se:5319`, `time.txryan.com:2002` and `time.corvaglianetworks.com:2002` chained into strict public NTS-KE (`ptbtime1.ptb.de`) | ✅ |

> **Note on RFC 10049 § 5.2.1 / § 5.2.6 vs. Appendix B context-string casing:** RFC 10049's prose
> in §§ 5.2.1 and 5.2.6 specifies lowercase `"Roughtime v1 response signature\0"` and
> `"Roughtime v1 delegation signature\0"`, whereas RFC 10049 Appendix B's published 3-server
> malfeasance vectors (generated 2026-03-16, matching `draft-ietf-ntp-roughtime-19`) sign with
> capital `T` (`"RoughTime v1 ..."`). Live `Online` interop confirms both variants exist in the
> wild (`roughtime.se:5319` and `time.txryan.com:2002` sign lowercase; `time.corvaglianetworks.com:2002`
> signs with capital `T`). Norn's server signs with the RFC 10049 prose string, while Norn's v1
> verifier accepts both casings (keeping delegation and response contexts strictly disjoint) so it
> interoperates seamlessly with every deployed RFC 10049 peer.

### Planned

Not covered yet, in rough order of value:

- **RFC 8633 § 5.2's panic threshold** — needs a Norn that steers a clock rather than only
  measuring one. § 5.1's access list and § 5.4's rate limiting and kiss codes are done.
- **AEAD_AES_256_GCM_SIV (algorithm 31)** — implemented and vector-correct, and never run against
  an implementation other than this one, so it stays out of `NTSAEAD.Supported`. Nothing reachable
  from here offers it.
- **RFC 5905 §10–§12** — the clock filter and selection algorithms, once Norn does more than
  measure: its monitoring engine computes offsets but steers nothing.
- **NTS pools** — adopted by the working group as `draft-ietf-ntp-nts-keyexchange-pool`
  (Experimental; -01 as of July 2026), with IANA early allocations for its NTS-KE record
  types 8–14 since June 2026. Those records do not come from an ordinary NTS client: in the
  ntpd-rs family they are sent by a separate pool key-exchange server
  ([nts-pool](https://github.com/pendulum-project/nts-pool), no releases yet) to the servers
  behind it, and the ntpd-rs 1.9 daemon only answers them as one of those servers. So the
  nightly's ntpd-rs 1.9 never sends one to Norn, and a pool test needs both a Norn that
  implements the draft and that pool server built from source. The draft builds on §4.1.7
  and §4.1.8, both of which now work here, so a pool key exchange in front of Norn would be a
  realistic test rather than a speculative one.

### Out of scope

Deliberately not covered, and why:

- **RFC 5906 Autokey** — cryptographically broken and effectively abandoned. NTS exists
  because of it; testing it would be testing a mistake.
- **RFC 8573 and RFC 5905 App. A symmetric-key MAC** — the shared-key AES-CMAC and MD5 scheme.
  Norn authenticates with NTS, which is the whole point of Norn.
- **RFC 1305 NTPv3 and RFC 4330 SNTP** — Norn is NTPv4 only. How it treats an older version
  number on the wire is a compatibility question, not a conformance one.
- **RFC 5907 NTP MIB** — there is no SNMP management plane to test.
- **IEEE 1588 PTP and NTS4PTP** — `draft-ietf-ntp-nts-for-ptp` applies NTS key management to
  PTP itself. That is a different protocol family with its own state machine, and Norn speaks
  none of it.
- **RFC 10030 NTP over PTP** — August 2026, Standards Track, and listed apart from the entry
  above on purpose: it is not another protocol family but ordinary NTP carried inside a PTP
  message, and the RFC notes that RFC 8915 keeps working over that transport. So it is out of
  scope for a duller reason than the one above — Norn has no PTP transport, and what the
  encapsulation buys is hardware timestamping in NICs that timestamp only PTP, which nothing
  on a loopback can show. chrony 4.9 implements it, so the peer would be there if Norn ever
  grew the transport.
- **The rest of NTPv5** — `draft-ietf-ntp-ntpv5-10` (October 2026), Standards Track
  and still moving: -10 alone dropped leap-second announcements, redefined the clock status
  flag and the Time32 format, and replaced the reference-ID Bloom filter. What Norn answers and
  asks of it is tested [above](#ntpv5--draft-ietf-ntp-ntpv5-10), pinned to -10; only the MAC waits
  for Norn to do it.
- **Leap second handling** — Norn reports the leap indicator it is given. Getting a leap right
  end to end needs a leap-second file and a clock that can be steered, which belongs to
  whatever does the steering rather than to the protocol implementation.
- **ntpd feature parity** — orphan mode, reference clock drivers, mode 6/7 control queries.

## Layout

```
build/CommonTestSettings.props           shared MSBuild settings for every test project, and the version
build/package.sh                         packs the command line tools of a release
src/NTSConformance.Core/                 the harness
  RawNtp/                                independent RFC 5905 + 7822 codec, and AES-SIV
  RawNtpV5/                              independent NTPv5 codec, from the text of draft -10, and NTS for it
  RawNtsKe/                              independent RFC 8915 §4 record codec, a raw client, a
                                         scripted server that keeps what the client sent, both
                                         also over SSH, and HKDF and the key derivation of
                                         NTS-KE over SSH
  RawNtpOverSsh/                         NTP over SSH from section 10.3 of the white paper, and a
                                         scripted server in its subsystem
  RawRoughtime/                          independent RFC 10049 Roughtime codec, crypto-agile suites
                                         (Ed25519, Ed448, ML-DSA, hybrids, SLH-DSA) and scripted server
  Fixtures/                              Norn (with an SSH listener where asked), chronyd and ntp5-exp server
                                         fixtures, chrony-ntp5 and ntp5-exp as clients, OpenSSH's sshd and ssh
                                         with the relay of NTP over SSH, certificates, DebugX capture
  Evil/                                  an NTS server that deceives its clients (46 NTP/NTS tricks) and an
                                         adversarial RFC 10049 Roughtime server (18 Roughtime tricks), and what
                                         a client has to make of each
  Fuzzing/                               makes nearly valid messages of valid ones, runs a property over
                                         them, and reduces the input that violates it
  TestClock.cs                           a TimeProvider the test controls: frozen, or displaced
  UdpRelayProbe.cs                       a loopback socket that records who sent what, and can pass it on
  TestEnvironment.cs                     capability probing, Assert.Ignore gating
  Wsl.cs                                 WSL bridge on Windows, /bin/sh natively on GNU/Linux
  Report/                                examines an NTS server and says what of RFC 8915 it does
  Load/                                  asks a server for as much as it can answer
src/EvilTimeServer/                      the server that deceives, as a command line tool
src/NTSServerReport/                     the report on an NTS server, as a command line tool
src/NTSLoadTest/                         the load test, as a command line tool
conformance/
  NTSConformance.WireFormat.Tests/       RFC 5905 header, RFC 7822 framing, timestamps, the registries
  NTSConformance.Crypto.Tests/           RFC 5297 / 4493 / 5869 vectors, differential vs reference,
                                         the SSH Key Binding vectors, and Norn and Hermod against them
  NTSConformance.NTSKE.Tests/            RFC 8915 §4 records, server negotiation, warnings, certificates,
                                         the SSH Key Binding record against the server
  NTSConformance.Client.Tests/           what the client must refuse, which clock it reads, where its query goes,
                                         the SSH Key Binding record and NTP over SSH against the client
  NTSConformance.Server.Tests/           end-to-end, plain NTP, header fields, listen address, clock, interleaved mode, NTPv5,
                                         NTP over SSH, under load, and the report on a server
  NTSConformance.Cookies.Tests/          RFC 8915 §6 — opacity, forgery, rotation
  NTSConformance.CLI.Tests/              the `norn` executable, run as a process
  NTSConformance.Fuzzing.Tests/          the parsers of NTPv4, NTPv5, NTS-KE and cookies, and a running
                                         server, against hundreds of thousands of nearly valid messages
interop/
  NTSInterop.LinuxTools.Tests/           chronyd, ntpd-rs, gnutls-cli, the NTPv5 peers chrony-ntp5 and ntp5-exp,
                                         OpenSSH's sshd and ssh for NTP over SSH, and systemd-socket-activate
                                         for norn serve under socket activation, via WSL
  ntp-over-ssh-relay/                    NTP over SSH between an SSH channel and UDP, for OpenSSH and
                                         NTP software that knows only UDP
  setup-ntpv5-peers.sh                   builds the NTPv5 peers from source, pinned to draft -10
  NTSInterop.PublicServers.Tests/        Cloudflare, PTB, Netnod, time.nl
```

`build/CommonTestSettings.props` is imported by a `Directory.Build.props` in each tier
rather than placed at the repository root, because a root-level file would also apply to the
Hermod, Norn, Styx, TOTP.NET and MetrologicalCBOR.NET submodule builds.

## Running

Everything that needs no network and no WSL — this is the gate, and it must stay green:

```bash
dotnet test NTSConformanceTests.slnx --filter "TestCategory!=Online&TestCategory!=WSL&TestCategory!=KnownIssue"
```

Include anything tagged `KnownIssue`. None is at present; a deviation found later is tagged so,
and its tests fail as they should until Norn conforms:

```bash
dotnet test NTSConformanceTests.slnx --filter "TestCategory!=Online&TestCategory!=WSL"
```

GNU/Linux tool interop — through WSL on Windows, natively on a GNU/Linux host (see below):

```bash
dotnet test NTSConformanceTests.slnx --filter "TestCategory=WSL"
```

Public NTS servers (needs outbound TCP/4460 and UDP/123):

```bash
dotnet test NTSConformanceTests.slnx --filter "TestCategory=Online"
```

A single area:

```bash
dotnet test conformance/NTSConformance.Cookies.Tests/NTSConformance.Cookies.Tests.csproj
```

### Fuzzing

`NTSConformance.Fuzzing.Tests` takes valid messages and changes each in one to four places: bits
and lengths, but also whole fields, which it removes, repeats, moves, retypes and resizes. No
parser may throw, and each has to agree with this suite's own reader: accept what that accepts,
read it the same, and refuse the rest. What Norn takes for authenticated is checked with this
suite's own AES-SIV, an answer may never be longer than its request, and a running server has to
come through it without an exception.

The gate uses the same seed every time and takes some twenty seconds. To look elsewhere, or
longer, set the seed and how many times as many inputs to make:

```powershell
$env:NTS_FUZZ_SEED = "random"
$env:NTS_FUZZ_FACTOR = "20"
dotnet test conformance/NTSConformance.Fuzzing.Tests
```

A failure names its seed, which finds it again, and dumps the smallest input that shows it. It
has found that a debug extension field of some 22,000 octets that are not UTF-8 made Norn's
parser throw, that a public key record that is none made the client's query throw, and that a
truncated record at the end of an NTS-KE message was overlooked; all three are fixed in Norn.

### The tool itself

Norn's command line lives in the submodule and is built along with everything else. Against a
public server:

```bash
dotnet run --project libs/Norn/NornCLI -- query time.cloudflare.com
```

To see what a key exchange agreed on, which is where most NTS problems are:

```bash
dotnet run --project libs/Norn/NornCLI -- ke ptbtime1.ptb.de
```

To stand one up, unprivileged, on a port that needs no root:

```bash
dotnet run --project libs/Norn/NornCLI -- serve --port 12123 --ke-port 14460 --listen 127.0.0.1
```

### Categories

| Category | Meaning |
|---|---|
| `Online` | Needs outbound internet to public NTS servers |
| `WSL` | Needs chrony / ntpd-rs / gnutls — inside WSL on Windows, installed natively on GNU/Linux |
| `Loopback` | Drives a real in-process Norn server over loopback |
| `Fuzz` | Checks a property for thousands of mutated messages; `NTS_FUZZ_SEED` and `NTS_FUZZ_FACTOR` set which and how many (see [Fuzzing](#fuzzing)) |
| `Slow` | Runs longer than about five seconds |
| `KnownIssue` | Pins an open defect — none at present, see [Results](#results) |
| `Measurement` | Reports numbers rather than testing a rule; `[Explicit]`, so it runs only when named: `--filter TestCategory=Measurement` |

Tests whose prerequisites are missing call `Assert.Ignore` with the command needed to
satisfy them, rather than failing. An interop lane of which only a part could run fails at its
end all the same, and names every check it skipped with the reason: a skipped check proves
nothing, and `dotnet test` alone would call the lane passed. The environment variable
`NTS_INTEROP_SKIPS` sets this:

| `NTS_INTEROP_SKIPS` | A skipped interop check |
|---|---|
| not set | fails the lane if another of its checks could run; where none could, as without WSL, the lane skips as a whole |
| `fail` | fails the lane, also where every check skipped — for a CI job that has installed the peers |
| `allow` | never fails it |

## CI

Two workflows, the same shape as the SSH and DNS suites, and one for releases:

- **`ci.yml`** gates every push and pull request with the hermetic set above — no network,
  no external tools — on `windows-latest` and in a `debian:13` container, because TLS 1.3
  and the §5.1 exporter go through SChannel on one leg and OpenSSL on the other, and the
  suite already owns a test (RFC 5480 named curves) that only exists because those two
  disagree. A red gate is a conformance change, never a slow server.
- **`nightly.yml`** runs what cannot gate a merge: the interop lane natively in the Debian
  container, where chronyd, ntpd-rs and gnutls-cli sit on the same loopback as Norn — so the
  client direction that Windows Firewall blocks on a developer machine runs every night, and
  trixie's chrony 4.6.1 and ntpd-rs 1.4.0 are the same versions the interop table above
  names. The fuzz tests run once more, with a random seed and twenty times the inputs of the gate.
  The public-server lane runs as an informational step whose failures are read as
  runner egress, not as findings. And two referee jobs move all five submodules to master and
  ask the question the pinned gate structurally cannot: whether the suite, and in a job of its
  own the interop peers, still agree with what Norn is about to become.
- **`release.yml`** makes the draft of a release for a tag, see below.

### Releases

A release has the command line tools, `norn` and the three of this suite, for Windows and GNU/Linux on
x64 and for GNU/Linux on ARM64, .NET included. It is made here and not in Norn's repository, as this one
pins Norn and all it is made of: `BUILD.txt` in every archive names the commits, and the gate has tested
just those. `licenses` in it has the licence of everything that is in there: Norn's is the AGPL.

1. Set the version in `build/CommonTestSettings.props`, and Norn's in its `Version.props`.
2. Write its section in [CHANGELOG.md](CHANGELOG.md).
3. Push the tag, `v` and the version. The workflow runs the gate, packs the archives with
   `build/package.sh`, starts those for its platform, and drafts the release.
4. Look at the draft, and publish it.

Run by hand from the Actions tab the workflow does all of it but the draft.

## Prerequisites

The .NET 11 SDK, and the five submodules checked out:

```bash
git submodule update --init --recursive
```

`libs/Norn` is the system under test; it depends on `libs/Hermod`, which depends on
`libs/TOTP.NET` and on `libs/Styx`, which depends on `libs/MetrologicalCBOR.NET`. The existing relative
`ProjectReference` paths resolve as-is with this layout: each looks for the next beside itself.
All five resolve over HTTPS from the public GitHub mirrors, so no account or key is needed.

For the WSL interop tests:

```bash
wsl -u root apt-get install -y chrony ntpd-rs gnutls-bin openssl openssh-server openssh-client python3 systemd
```

chrony must be built with NTS support — `chronyd --version` should show `+NTS`. Debian's is.
OpenSSH and python3 are for NTP over SSH: the tests start an sshd of their own, as root, on a
port, with a host key and an `authorized_keys` of their own, and leave the distribution's
sshd alone. systemd is for `systemd-socket-activate`, which hands `norn serve` its sockets as a
socket unit does; `SystemdSocketActivationTests` publishes norn for linux-x64 itself, as WSL has
no .NET 11.

The NTPv5 peers, chrony-ntp5 and ntp5-exp, are built from source into `/opt/ntpv5-interop`
(a few minutes; the script installs the build dependencies with apt-get):

```bash
wsl -u root sh interop/setup-ntpv5-peers.sh
```

Without them, `NTPv5InteropTests` skips and says why.

The chrony tests run **chronyd inside WSL as the NTS server** and connect Norn's client
outward to it. The reverse direction — chronyd and ntpd-rs as clients against a Norn server on
the Windows host — needs inbound TCP and UDP from the WSL subnet, which Windows Firewall may
block. Every test that needs it probes first and skips with the reason, and the lane fails at
its end with the firewall rule that is missing, for the very test host that ran (a Debug and a
Release build are two). The rule goes by the address of WSL's subnet and not by
`-InterfaceAlias`: Windows stores the adapter's GUID for that, WSL's adapter can come back with
another one, and the rule then stays there, enabled, and matches nothing.

ntpd-rs is handed a certificate carrying the Windows host's address as an **IP** subject
alternative name: rustls ignores the Common Name entirely and matches only against SANs.

On a GNU/Linux host there is no WSL to bridge to and none is needed: the same tests run the
tools natively, on the same loopback as the server under test, with no firewall in between —
so the client-direction tests that skip on a locked-down Windows machine simply run. That
takes the packages above plus the fixture plumbing — `openssl` for the throwaway
certificates, `iproute2` for `ss`, `procps` for `pkill` — which is exactly what the nightly
CI installs into its Debian 13 container.

## Conventions

- NUnit 4 constraint model only (`Assert.That`, `Assert.Multiple`) — never `ClassicAssert`.
- Guard clauses over null-forgiving operators: `if (x is null) { Assert.Fail("…"); return; }`.
- Every fixture's doc comment names the RFC section it verifies and says why that rule
  exists — a test that only cites a section number does not survive its author.
- Failure messages carry the evidence: the reference decoder's verdict, a hex dump, the
  server's own log. A bare `Expected: True, But was: False` on a protocol test costs whoever
  reads it an afternoon.
- Server fixtures always pass `MasterKeysFilePath: null`. Left at its default, `NTSServer`
  appends rotating cookie master keys to `masterKeys.json` in the working directory, which
  would both leak state between runs and persist secrets from a test process.
- Time-dependent assertions inject a clock (`TestClock`) rather than tolerating the real one.
  A substituted clock is the only way to assert a reported time exactly, and it keeps the
  server's clock and the client's independently controllable — which is what makes the offset
  arithmetic testable at all.
