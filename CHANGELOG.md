# Changelog

What is new for those who use the tools of a release: `norn`, `nts-server-report`, `nts-load-test`
and `evil-time-server`. The tests, and what they found, are in the [README](README.md).

## Unreleased

- `norn`: added RFC 10049 Roughtime support (`norn roughtime`, `norn query --bootstrap-roughtime`,
  `norn serve --roughtime-port --roughtime-keys --roughtime-suites`) with UDP and TCP (port 5319),
  persistent root key storage (`0600` on Unix), `System.Diagnostics.Metrics`
  (`Vanaheimr.Norn.Roughtime.Server`), systemd `FileDescriptorName=roughtime` socket activation and
  `sd_notify` status updates, multi-server chaining, `application/roughtime-malfeasance+json` proof
  generation and verification, NTS-KE cold-start clock bootstrapping, and crypto-agile signature
  suites (`ed25519`, `ed448`, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `ed25519+ml-dsa-65`,
  `ed448+ml-dsa-87`, `slh-dsa-sha2-128s`).

- `nts-server-report`: added gentle RFC 10049 Roughtime compliance checks (`--roughtime-pubkey`,
  `--roughtime-port`, `--roughtime-suite`, `--roughtime-tcp`, `--roughtime-only`), verifying wire
  framing, `SREP`, `CERT`/`DELE` signatures, Merkle inclusion, context-string casing and § 9.7 UDP
  amplification refusal across all eight suites.
- `evil-time-server`: added an RFC 10049 Roughtime liar mode (`--roughtime-trick`,
  `--roughtime-port`, `--roughtime-suite`, `--roughtime-server-json`, `--list-roughtime`) with 18
  tricks (signed clock lies `+1h`/`-1h`/`1970` that trigger malfeasance proofs, protocol/signature/Merkle
  faults, grease and Appendix B capital-T context) usable standalone or alongside `--trick`.

## 1.0.0

The first release.

- `norn`: a client and server of NTP with Network Time Security (RFC 8915) on the command line, with
  `query` (NTS, plain NTP, NTP over TLS, NTP over SSH, NTS-KE over SSH, NTPv5, `--negotiate`,
  `--signed`), `group` (`TimeSourceGroup` consensus), `ke` (over TLS or SSH, with optional NTPv5)
  and `serve` (including NTPv5, NTP over TLS, signed responses, systemd socket activation and
  `sd_notify` readiness/status/watchdog).
- `nts-server-report`: examines an NTS server, whoever runs it, and says what of RFC 8915 it does, as
  text, Markdown and JSON. Some fifteen requests, none of them made to do harm.
- `nts-load-test`: how many requests an NTS server of your own answers, and how long they take. It
  refuses public addresses.
- `evil-time-server`: an NTS server that deceives its clients, to find out what they fall for: 46
  tricks, 34 of them in NTPv4 and 44 in NTPv5 (draft-ietf-ntp-ntpv5-10).

NTPv5 is a draft, and will change with it.
