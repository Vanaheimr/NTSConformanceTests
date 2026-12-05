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

The Windows machine was busy with other builds at the time, so p99 and the maximum show its stalls
more than the paths'. The Linux runs were made as root on a copy of the repository in the WSL file
system, with the SDK in `/usr/share/dotnet`.

What NornTimings measured on Linux alongside, the send that `UDPSendTime` credits to T1 with and
without its cap, is in Norn's `NornTimings/results` and its `PERFORMANCE.md`.
