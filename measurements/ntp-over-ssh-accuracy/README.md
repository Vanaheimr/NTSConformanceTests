# NTP over SSH against UDP: the reports

The reports of `NtpOverSshAccuracyMeasurement` (category `Measurement`, see the section on NTP
over SSH in the [README](../../README.md)) as the measurement wrote them: one Norn server and
Norn's client on the loopback interface, both reading one clock, so the true offset is zero.
400 samples per path, one every 20 ms, a clock filter over 8. Run with

```
dotnet test conformance/NTSConformance.Client.Tests -c Release --filter "FullyQualifiedName~NtpOverSshAccuracyMeasurement"
```

| Files | Where | Norn | What they show |
|---|---|---|---|
| `2026-12-05-windows-ntpv5-t1-after-the-write-1..3` | Windows 11 (10.0.26300), 16 logical processors, .NET 11.0.0 | 706e72d: NTPv5 over SSH reads T1 after the write, as section 10.6 had it | Why section 10.6 changed: NTPv5 over SSH had T1 after the server's T2 in 1 to 27 of 400 samples, the clock filter kept such samples in 8 to 104 of 393 windows, and once a sample 81 ms off |
| `2026-12-05-windows-1..4` | the same machine | 706e72d with the change of 701c762 to NTPv5: T1 right before the write over SSH; `UDPSendTime` on UDP | No T1 after T2 on any of the seven paths; run 4 is the one after the final build |
| `2026-12-05-linux-1..3` | Debian 13 in WSL 2 (kernel 6.18), 16 logical processors, .NET 11.0.0 | 2ce24d0, the same client code | `UDPSendTime` on Linux: UDP offsets of −0.008 to +0.018 ms, the filtered error at most 0.041 ms, no T1 after T2; NTP over SSH under load much slower than on Windows |
| `2026-12-05-windows-interleaved-t3-after-the-send-1..4` | Windows, as above | b9b3355: the server reads T3 of the interleaved mode once the send or write has returned | Thirteen paths, the interleaved mode of NTPv4 and NTPv5 added over UDP and the same two ways over SSH: T3 after the client's T4 in 1 to 34 of 400 samples, on every interleaved path, UDP too; the clock filter kept such samples in up to 109 of 393 windows; a bias of +0.03 to +0.10 ms where the basic mode has 0.00 to +0.08 |
| `2026-12-05-windows-interleaved-1..3` | Windows, as above | 2e92a92: T3 right before the write in a channel, on UDP the reading before the send plus at most twice the shortest send | No T3 after T4 on any path; under load the interleaved bias goes from +0.03 to +0.05 ms to −0.03 to −0.01 ms, like the basic mode's |
| `2026-12-05-linux-interleaved-t3-after-the-send-1..3` | Debian 13 in WSL 2, as above | b9b3355, as on Windows | T3 after T4 in 9 to 16 of 400 samples under load and up to 10 over UDP, the filter keeping them in up to 52 windows; interleaved bias under load +0.14 to +0.53 ms |
| `2026-12-05-linux-interleaved-1..3` | Debian 13 in WSL 2, as above | 2e92a92 | No T3 after T4 on any path; interleaved bias under load +0.05 to +0.25 ms, as the basic mode's there; SSH under load still slow on Linux |
| `2026-12-05-windows-twice-median-cap-1..3` | Windows, as above | bf02aeb, except that the client's cap was twice the median of the last 63 sends: tried, not kept | The UDP bias gone, −0.018 to 0.000 ms, but T1 after the server's T2 in 2 to 16 of 400 samples on every UDP path, kept by the clock filter in up to 52 of 393 windows; the filtered error up to 0.24 ms |
| `2026-12-05-linux-twice-median-cap-1..3` | Debian 13 in WSL 2, as above | the same | T1 after T2 in none in runs 1 and 2, in up to 38 in run 3, kept by the filter in up to 108 windows |
| `2026-12-05-windows-median-cap-1..3` | Windows, as above | bf02aeb: T1 on UDP the reading before the send plus at most the median of the last 63 sends; T3 of the interleaved mode on UDP the reading before the send | Median offset −0.013 to +0.002 ms on all five UDP paths, the interleaved ones included; T1 after T2 in 0 to 2 of 400, kept in at most 2 windows; filtered error p95 0.008–0.024 ms, at most 0.057 ms. The machine was quieter than in the runs above, so SSH under load is faster |
| `2026-12-05-linux-median-cap-1..3` | Debian 13 in WSL 2, as above | bf02aeb | Median offset −0.013 to +0.002 ms on the UDP paths; no T1 after T2; filtered error p95 0.011–0.027 ms, at most 0.050 ms |

The interleaved runs ask each interleaved path from a client of its own and count only the interleaved measurements, not the responses in the basic mode that start the association; two further Windows runs failed in the NTS key exchange before any interleaved path, with a TLS handshake that timed out, and are not kept. The Windows machine was busy with other builds at the time, so p99 and the maximum show its stalls
more than the paths'. The Linux runs were made as root on a copy of the repository in the WSL file
system, with the SDK in `/usr/share/dotnet`.

Why the cap of `UDPSendTime` changed is in [`../udp-send-time`](../udp-send-time). What NornTimings measured on Linux alongside, the send that `UDPSendTime` credits to T1 with and
without its cap, is in Norn's `NornTimings/results` and its `PERFORMANCE.md`.
