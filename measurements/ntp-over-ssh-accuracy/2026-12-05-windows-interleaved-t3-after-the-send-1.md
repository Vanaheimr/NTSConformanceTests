# NTP over SSH against UDP, loopback, 2026-12-05 04:44 UTC

Microsoft Windows NT 10.0.26300.0, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.060 | 0.124 | 0.605 | 1.879 | 5.691 | 0.421 |
| NTS over UDP | 0.077 | 0.159 | 1.042 | 15.875 | 76.817 | 4.530 |
| NTP over SSH, dedicated | 0.203 | 0.347 | 2.092 | 6.576 | 13.372 | 1.281 |
| NTP over SSH, shared with load | 0.098 | 0.370 | 2.427 | 7.716 | 54.722 | 2.992 |
| NTPv5 over UDP | 0.053 | 0.156 | 0.271 | 0.977 | 2.185 | 0.168 |
| NTPv5 over SSH, dedicated | 0.080 | 0.324 | 0.703 | 2.162 | 7.419 | 0.480 |
| NTPv5 over SSH, shared with load | 0.104 | 0.320 | 2.123 | 6.438 | 20.415 | 1.411 |
| NTP interleaved over UDP | -0.020 | 0.095 | 0.654 | 4.163 | 9.050 | 0.776 |
| NTP interleaved over SSH, dedicated | -0.120 | 0.257 | 0.778 | 4.729 | 9.084 | 0.782 |
| NTP interleaved over SSH, shared with load | -0.040 | 0.413 | 3.878 | 9.293 | 22.666 | 1.945 |
| NTPv5 interleaved over UDP | 0.019 | 0.121 | 0.352 | 1.050 | 22.210 | 1.254 |
| NTPv5 interleaved over SSH, dedicated | 0.060 | 0.261 | 0.516 | 1.392 | 8.352 | 0.457 |
| NTPv5 interleaved over SSH, shared with load | 0.050 | 0.552 | 5.823 | 19.190 | 57.289 | 4.795 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -1.336 | 0.007 | 0.103 | 0.557 | 2.711 | 0.199 |
| NTS over UDP | -16.234 | 0.011 | 0.209 | 1.911 | 37.930 | 2.249 |
| NTP over SSH, dedicated | -2.464 | 0.079 | 0.277 | 2.789 | 5.642 | 0.514 |
| NTP over SSH, shared with load | -7.148 | 0.003 | 0.585 | 2.047 | 4.293 | 0.668 |
| NTPv5 over UDP | -0.945 | 0.012 | 0.048 | 0.137 | 0.646 | 0.080 |
| NTPv5 over SSH, dedicated | -0.848 | 0.063 | 0.162 | 0.606 | 3.274 | 0.204 |
| NTPv5 over SSH, shared with load | -4.549 | -0.002 | 0.301 | 1.437 | 9.676 | 0.658 |
| NTP interleaved over UDP | -2.005 | 0.031 | 0.253 | 1.132 | 3.837 | 0.340 |
| NTP interleaved over SSH, dedicated | -3.242 | 0.085 | 0.248 | 2.041 | 4.465 | 0.387 |
| NTP interleaved over SSH, shared with load | -5.948 | 0.036 | 0.854 | 2.498 | 10.940 | 0.865 |
| NTPv5 interleaved over UDP | -5.740 | 0.045 | 0.125 | 0.364 | 11.091 | 0.628 |
| NTPv5 interleaved over SSH, dedicated | -1.297 | 0.092 | 0.196 | 0.549 | 4.136 | 0.229 |
| NTPv5 interleaved over SSH, shared with load | -16.868 | 0.041 | 1.535 | 6.225 | 24.957 | 2.269 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.011 | 0.161 | 0.777 | 2.711 | 0.193 |
| NTS over UDP | 0.000 | 0.013 | 0.376 | 7.828 | 37.930 | 2.233 |
| NTP over SSH, dedicated | 0.002 | 0.081 | 0.628 | 2.789 | 5.642 | 0.490 |
| NTP over SSH, shared with load | 0.000 | 0.059 | 0.890 | 3.375 | 7.148 | 0.621 |
| NTPv5 over UDP | 0.000 | 0.019 | 0.056 | 0.390 | 0.945 | 0.075 |
| NTPv5 over SSH, dedicated | 0.000 | 0.063 | 0.188 | 0.751 | 3.274 | 0.200 |
| NTPv5 over SSH, shared with load | 0.000 | 0.041 | 0.801 | 2.441 | 9.676 | 0.629 |
| NTP interleaved over UDP | 0.000 | 0.032 | 0.300 | 1.843 | 3.837 | 0.332 |
| NTP interleaved over SSH, dedicated | 0.000 | 0.085 | 0.281 | 2.115 | 4.465 | 0.376 |
| NTP interleaved over SSH, shared with load | 0.001 | 0.092 | 1.473 | 3.215 | 10.940 | 0.802 |
| NTPv5 interleaved over UDP | 0.000 | 0.045 | 0.155 | 0.448 | 11.091 | 0.624 |
| NTPv5 interleaved over SSH, dedicated | 0.011 | 0.092 | 0.199 | 0.666 | 4.136 | 0.225 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.136 | 2.220 | 8.202 | 24.957 | 2.176 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.004 | 0.014 | 0.024 | 0.034 | 0.005 |
| NTS over UDP | 0.000 | 0.004 | 0.014 | 0.016 | 0.028 | 0.004 |
| NTP over SSH, dedicated | 0.002 | 0.072 | 0.093 | 0.109 | 0.114 | 0.017 |
| NTP over SSH, shared with load | 0.000 | 0.015 | 0.075 | 0.127 | 0.367 | 0.034 |
| NTPv5 over UDP | 0.000 | 0.010 | 0.029 | 0.036 | 0.036 | 0.008 |
| NTPv5 over SSH, dedicated | 0.008 | 0.060 | 0.076 | 0.078 | 0.081 | 0.014 |
| NTPv5 over SSH, shared with load | 0.000 | 0.015 | 0.059 | 0.083 | 0.126 | 0.019 |
| NTP interleaved over UDP | 0.000 | 0.014 | 0.053 | 0.173 | 0.173 | 0.026 |
| NTP interleaved over SSH, dedicated | 0.012 | 0.072 | 0.138 | 0.275 | 0.275 | 0.034 |
| NTP interleaved over SSH, shared with load | 0.001 | 0.031 | 0.166 | 0.367 | 0.615 | 0.074 |
| NTPv5 interleaved over UDP | 0.001 | 0.028 | 0.050 | 0.256 | 0.256 | 0.035 |
| NTPv5 interleaved over SSH, dedicated | 0.015 | 0.081 | 0.101 | 0.196 | 0.196 | 0.022 |
| NTPv5 interleaved over SSH, shared with load | 0.005 | 0.039 | 0.402 | 0.524 | 0.524 | 0.120 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 116048 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 125063 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 1, of them 8 of the clock filter's 393 picks; T3 after the client's T4 in 6, of them 24 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 9, of them 34 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 13, of them 29 picks; 99923 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 6, of them 17 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 4, of them 19 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 8, of them 26 picks; 95644 messages of 4000 octets answered in the other channel meanwhile

