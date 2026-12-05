# What a send on UDP counts for: the raw output

Why Norn's client (`UDPSendTime`) caps the part of a send that it counts to T1 at the median of
the last 63 sends, and why its server takes T3 of the interleaved mode as the reading before
the send. The interleaved mode over UDP kept a bias of +0.03 to +0.06 ms after
[the T3 fix](../ntp-over-ssh-accuracy), and the basic mode showed one as well, which these runs
took apart.

## What was run

`tool/Program.cs` starts a Norn server in its own process and asks it over loopback on four paths:
NTP in the basic and in the interleaved mode, and NTPv5 in both. Each path has a client of its
own, 400 samples, one every 20 ms, after 8 queries that are not counted. Three rounds one
after the other, in one process, as a client that runs for long does. Each round tries three
ways for the server to take T3 of the interleaved mode:

- `before`: the reading right before the send.
- `capped`: that reading plus the send, capped as `UDPSendTime` caps T1.
- `after`: the reading once the send has returned.

The basic mode does not use T3 of an earlier response, so it is asked once per round. Each line
gives the median delay and offset, the median offset and the 95th percentile of its error after
a clock filter over 8, how often T3 came after the client's T4, the server's sends and what of
them was counted, and the client's sends: their median, what was counted, and the cap's base.
The base is the shortest send seen in the `shortest-cap` runs and the median of the last sends
in the `twice-median-cap` runs. All values in milliseconds unless marked µs.

The program needs hooks in Norn that are not part of it:

- `tool/T3Diag.cs` goes to `Norn/NTSServer/`, and `tool/NTSServer-hooks.patch` routes T3 through it.
- `UDPSendTime.T1` records each of `Shared`'s sends into `T3Diag.ClientSends`.

This was against Norn 9f05104, whose `UDPSendTime` still had `T3`. The `twice-median-cap` runs
also had `UDPSendTime` with the cap at twice the median.

| Files | Where | Cap of the client |
|---|---|---|
| `2026-12-05-windows-shortest-cap-1..2.txt` | Windows 11 (10.0.26300), 16 logical processors, .NET 11.0.0 | twice the shortest send seen (Norn 706e72d to 2e92a92) |
| `2026-12-05-linux-shortest-cap-1.txt` | Debian 13 in WSL 2 (kernel 6.18), the same machine | the same |
| `2026-12-05-windows-twice-median-cap-1.txt` | Windows, as above | twice the median of the last 63 sends |
| `2026-12-05-linux-twice-median-cap-1.txt` | Debian 13 in WSL 2, as above | the same |

The first Windows run has no columns for the client yet.

## What they show

**The client's cap only ever fell.** Twice the shortest send seen is low as soon as one send is
quick:

- On Windows the shortest send went from 99.8 to 45 µs, among sends of 205 to 246 µs. What a
  send counted for went from 200 to 90 µs, and the offset of the basic mode from +0.013 to
  +0.05..+0.07 ms.
- On Linux the shortest send went from 50 to 16 µs, among sends of about 105 µs. A send
  counted for 100, then 32 µs, and the offset went from +0.015 to +0.04 ms.

With the cap at twice the median, every send counted in full. The offset of the basic mode was
then −0.010 to −0.002 ms on Windows and −0.006 to +0.009 ms on Linux.

**The server's send comes after the datagram has left.** The server sends on a socket it keeps,
in about 30 to 45 µs. Counted to T3 (`capped`, `after`), it put the offset of the interleaved mode
off by about half of it: +0.011 to +0.015 ms on Windows and +0.018 to +0.045 ms on Linux. With
`before` the offset was −0.007 to −0.002 ms and −0.001 to +0.030 ms. A T3 read before the send
cannot lie after the client's T4.

**Twice the median was not kept.** The suite's `NtpOverSshAccuracyMeasurement` showed that it
let a send that stalled once its datagram had left count up to twice the usual cost. T1 then came
after the server's T2, and the clock filter kept those samples (`../ntp-over-ssh-accuracy`, the
`twice-median-cap` reports). Norn caps at the median itself. With that, the five UDP paths of
that measurement had a median offset of −0.013 to +0.002 ms on both systems. T1 came after T2 in
at most 2 of 400 samples, and the filtered error stayed below 0.06 ms (the `median-cap` reports
there).
