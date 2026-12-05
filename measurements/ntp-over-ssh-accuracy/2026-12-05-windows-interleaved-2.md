# NTP over SSH against UDP, loopback, 2026-12-05 05:13 UTC

Microsoft Windows NT 10.0.26300.0, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.059 | 0.155 | 1.385 | 4.505 | 49.171 | 2.608 |
| NTS over UDP | 0.076 | 0.173 | 1.384 | 6.285 | 18.753 | 1.326 |
| NTP over SSH, dedicated | 0.205 | 0.345 | 1.368 | 3.118 | 10.603 | 0.767 |
| NTP over SSH, shared with load | 0.118 | 1.334 | 8.406 | 22.746 | 63.377 | 6.134 |
| NTPv5 over UDP | 0.039 | 0.146 | 0.480 | 3.431 | 56.971 | 2.900 |
| NTPv5 over SSH, dedicated | 0.100 | 0.305 | 1.209 | 4.546 | 68.845 | 3.490 |
| NTPv5 over SSH, shared with load | 0.131 | 1.374 | 20.555 | 38.435 | 99.114 | 9.466 |
| NTP interleaved over UDP | 0.018 | 0.103 | 0.491 | 2.814 | 118.851 | 5.952 |
| NTP interleaved over SSH, dedicated | 0.092 | 0.335 | 1.629 | 8.094 | 26.573 | 2.273 |
| NTP interleaved over SSH, shared with load | 0.099 | 1.137 | 6.660 | 15.474 | 44.869 | 3.486 |
| NTPv5 interleaved over UDP | 0.013 | 0.128 | 0.568 | 1.523 | 5.796 | 0.427 |
| NTPv5 interleaved over SSH, dedicated | 0.112 | 0.307 | 0.674 | 4.381 | 10.075 | 0.818 |
| NTPv5 interleaved over SSH, shared with load | 0.085 | 0.608 | 3.572 | 10.198 | 17.766 | 2.020 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -2.959 | 0.024 | 0.298 | 1.350 | 24.414 | 1.290 |
| NTS over UDP | -5.736 | 0.016 | 0.133 | 0.862 | 9.231 | 0.620 |
| NTP over SSH, dedicated | -5.014 | 0.079 | 0.379 | 1.220 | 1.735 | 0.364 |
| NTP over SSH, shared with load | -26.303 | 0.009 | 1.900 | 8.028 | 30.508 | 3.109 |
| NTPv5 over UDP | -4.706 | 0.020 | 0.093 | 1.328 | 27.400 | 1.402 |
| NTPv5 over SSH, dedicated | -34.240 | 0.066 | 0.298 | 1.787 | 3.576 | 1.747 |
| NTPv5 over SSH, shared with load | -36.599 | -0.000 | 2.750 | 14.093 | 48.265 | 4.666 |
| NTP interleaved over UDP | -59.244 | 0.037 | 0.204 | 1.037 | 2.730 | 2.974 |
| NTP interleaved over SSH, dedicated | -12.070 | 0.081 | 0.349 | 1.109 | 13.203 | 1.137 |
| NTP interleaved over SSH, shared with load | -10.780 | -0.011 | 0.847 | 4.627 | 22.113 | 1.806 |
| NTPv5 interleaved over UDP | -2.668 | 0.048 | 0.189 | 0.383 | 1.165 | 0.206 |
| NTPv5 interleaved over SSH, dedicated | -4.788 | 0.076 | 0.175 | 0.537 | 3.780 | 0.387 |
| NTPv5 interleaved over SSH, shared with load | -4.725 | -0.007 | 0.853 | 3.982 | 8.778 | 1.009 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.026 | 0.376 | 1.657 | 24.414 | 1.286 |
| NTS over UDP | 0.000 | 0.019 | 0.386 | 1.626 | 9.231 | 0.609 |
| NTP over SSH, dedicated | 0.002 | 0.080 | 0.413 | 1.380 | 5.014 | 0.345 |
| NTP over SSH, shared with load | 0.001 | 0.395 | 3.505 | 11.122 | 30.508 | 2.940 |
| NTPv5 over UDP | 0.000 | 0.023 | 0.145 | 1.627 | 27.400 | 1.398 |
| NTPv5 over SSH, dedicated | 0.000 | 0.068 | 0.416 | 1.888 | 34.240 | 1.733 |
| NTPv5 over SSH, shared with load | 0.000 | 0.394 | 8.302 | 18.912 | 48.265 | 4.383 |
| NTP interleaved over UDP | 0.000 | 0.038 | 0.228 | 1.228 | 59.244 | 2.966 |
| NTP interleaved over SSH, dedicated | 0.000 | 0.083 | 0.522 | 3.686 | 13.203 | 1.118 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.297 | 3.082 | 7.532 | 22.113 | 1.675 |
| NTPv5 interleaved over UDP | 0.003 | 0.049 | 0.236 | 0.617 | 2.668 | 0.194 |
| NTPv5 interleaved over SSH, dedicated | 0.002 | 0.077 | 0.192 | 1.750 | 4.788 | 0.375 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.135 | 1.438 | 4.726 | 8.778 | 0.926 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.014 | 0.027 | 0.031 | 0.033 | 0.009 |
| NTS over UDP | 0.000 | 0.010 | 0.020 | 0.025 | 0.038 | 0.006 |
| NTP over SSH, dedicated | 0.002 | 0.068 | 0.103 | 0.121 | 0.124 | 0.019 |
| NTP over SSH, shared with load | 0.001 | 0.041 | 0.191 | 0.393 | 0.478 | 0.081 |
| NTPv5 over UDP | 0.000 | 0.008 | 0.025 | 0.031 | 0.031 | 0.008 |
| NTPv5 over SSH, dedicated | 0.003 | 0.055 | 0.072 | 0.081 | 0.086 | 0.009 |
| NTPv5 over SSH, shared with load | 0.001 | 0.041 | 0.342 | 0.364 | 0.491 | 0.105 |
| NTP interleaved over UDP | 0.000 | 0.018 | 0.035 | 0.040 | 0.042 | 0.009 |
| NTP interleaved over SSH, dedicated | 0.000 | 0.072 | 0.089 | 0.096 | 0.100 | 0.014 |
| NTP interleaved over SSH, shared with load | 0.001 | 0.021 | 0.219 | 0.396 | 0.563 | 0.078 |
| NTPv5 interleaved over UDP | 0.003 | 0.037 | 0.047 | 0.051 | 0.052 | 0.012 |
| NTPv5 interleaved over SSH, dedicated | 0.003 | 0.067 | 0.081 | 0.086 | 0.089 | 0.013 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.013 | 0.077 | 0.158 | 0.277 | 0.031 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 61070 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 67206 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 79016 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 96575 messages of 4000 octets answered in the other channel meanwhile

