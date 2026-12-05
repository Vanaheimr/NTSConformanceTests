# NTP over SSH against UDP, loopback, 2026-12-05 05:31 UTC

Unix 6.18.58.1, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.102 | 0.199 | 1.504 | 14.126 | 17.391 | 2.057 |
| NTS over UDP | 0.145 | 0.207 | 0.355 | 0.581 | 2.952 | 0.186 |
| NTP over SSH, dedicated | 0.331 | 0.550 | 1.559 | 16.110 | 50.003 | 3.442 |
| NTP over SSH, shared with load | 0.197 | 2.875 | 28.336 | 39.421 | 50.435 | 9.877 |
| NTPv5 over UDP | 0.114 | 0.194 | 0.943 | 9.728 | 36.875 | 2.427 |
| NTPv5 over SSH, dedicated | 0.160 | 0.451 | 8.462 | 25.718 | 52.003 | 4.563 |
| NTPv5 over SSH, shared with load | 0.163 | 1.148 | 16.258 | 25.854 | 38.538 | 5.727 |
| NTP interleaved over UDP | 0.037 | 0.122 | 0.581 | 3.966 | 8.776 | 0.764 |
| NTP interleaved over SSH, dedicated | 0.183 | 0.328 | 0.725 | 3.033 | 6.540 | 0.487 |
| NTP interleaved over SSH, shared with load | -2.685 | 1.365 | 16.893 | 26.534 | 36.987 | 5.588 |
| NTPv5 interleaved over UDP | 0.043 | 0.133 | 0.248 | 1.402 | 14.172 | 0.763 |
| NTPv5 interleaved over SSH, dedicated | 0.106 | 0.344 | 0.594 | 1.823 | 20.773 | 1.071 |
| NTPv5 interleaved over SSH, shared with load | 0.118 | 2.120 | 23.143 | 41.461 | 160.364 | 13.074 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -2.332 | 0.015 | 0.165 | 3.555 | 8.439 | 0.683 |
| NTS over UDP | -0.193 | -0.001 | 0.025 | 0.144 | 1.294 | 0.085 |
| NTP over SSH, dedicated | -24.693 | 0.070 | 0.337 | 4.432 | 9.708 | 1.461 |
| NTP over SSH, shared with load | -22.183 | 0.118 | 12.455 | 16.920 | 24.937 | 5.050 |
| NTPv5 over UDP | -5.146 | 0.018 | 0.096 | 2.746 | 7.992 | 0.669 |
| NTPv5 over SSH, dedicated | -12.655 | 0.060 | 1.856 | 4.673 | 13.218 | 1.467 |
| NTPv5 over SSH, shared with load | -11.920 | 0.041 | 6.000 | 10.439 | 14.514 | 2.528 |
| NTP interleaved over UDP | -1.570 | 0.030 | 0.161 | 1.664 | 3.372 | 0.306 |
| NTP interleaved over SSH, dedicated | -1.549 | 0.081 | 0.162 | 0.710 | 3.167 | 0.238 |
| NTP interleaved over SSH, shared with load | -8.507 | 0.139 | 7.938 | 13.173 | 18.383 | 2.844 |
| NTPv5 interleaved over UDP | -2.166 | 0.036 | 0.079 | 0.158 | 5.674 | 0.318 |
| NTPv5 interleaved over SSH, dedicated | -10.103 | 0.089 | 0.154 | 0.344 | 2.011 | 0.534 |
| NTPv5 interleaved over SSH, shared with load | -9.146 | 0.168 | 10.353 | 16.526 | 80.022 | 6.481 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.017 | 0.564 | 3.555 | 8.439 | 0.674 |
| NTS over UDP | 0.000 | 0.009 | 0.044 | 0.194 | 1.294 | 0.083 |
| NTP over SSH, dedicated | 0.000 | 0.071 | 0.494 | 4.544 | 24.693 | 1.442 |
| NTP over SSH, shared with load | 0.001 | 0.778 | 12.698 | 17.758 | 24.937 | 4.522 |
| NTPv5 over UDP | 0.000 | 0.019 | 0.168 | 3.969 | 7.992 | 0.659 |
| NTPv5 over SSH, dedicated | 0.001 | 0.069 | 2.646 | 5.042 | 13.218 | 1.383 |
| NTPv5 over SSH, shared with load | 0.000 | 0.255 | 6.083 | 10.893 | 14.514 | 2.280 |
| NTP interleaved over UDP | 0.000 | 0.031 | 0.175 | 1.664 | 3.372 | 0.301 |
| NTP interleaved over SSH, dedicated | 0.001 | 0.082 | 0.189 | 1.376 | 3.167 | 0.228 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.371 | 7.962 | 13.173 | 18.383 | 2.646 |
| NTPv5 interleaved over UDP | 0.000 | 0.037 | 0.082 | 0.403 | 5.674 | 0.315 |
| NTPv5 interleaved over SSH, dedicated | 0.008 | 0.090 | 0.172 | 0.797 | 10.103 | 0.522 |
| NTPv5 interleaved over SSH, shared with load | 0.001 | 0.614 | 10.353 | 16.526 | 80.022 | 6.297 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.011 | 0.030 | 0.050 | 0.050 | 0.009 |
| NTS over UDP | 0.000 | 0.008 | 0.018 | 0.033 | 0.051 | 0.007 |
| NTP over SSH, dedicated | 0.019 | 0.083 | 0.101 | 0.122 | 0.141 | 0.019 |
| NTP over SSH, shared with load | 0.001 | 0.046 | 0.176 | 0.356 | 0.698 | 0.070 |
| NTPv5 over UDP | 0.000 | 0.010 | 0.034 | 0.038 | 0.045 | 0.009 |
| NTPv5 over SSH, dedicated | 0.001 | 0.062 | 0.095 | 0.112 | 0.120 | 0.022 |
| NTPv5 over SSH, shared with load | 0.000 | 0.047 | 0.218 | 0.316 | 0.838 | 0.082 |
| NTP interleaved over UDP | 0.003 | 0.020 | 0.033 | 0.042 | 0.043 | 0.007 |
| NTP interleaved over SSH, dedicated | 0.043 | 0.072 | 0.095 | 0.100 | 0.126 | 0.013 |
| NTP interleaved over SSH, shared with load | 0.003 | 0.089 | 0.407 | 2.488 | 2.488 | 0.369 |
| NTPv5 interleaved over UDP | 0.000 | 0.024 | 0.041 | 0.079 | 0.079 | 0.012 |
| NTPv5 interleaved over SSH, dedicated | 0.024 | 0.083 | 0.105 | 0.111 | 0.119 | 0.017 |
| NTPv5 interleaved over SSH, shared with load | 0.007 | 0.064 | 0.213 | 0.281 | 3.261 | 0.178 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 28313 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 31538 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 11, of them 35 picks; 30091 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 1, of them 8 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 11, of them 22 picks; 27401 messages of 4000 octets answered in the other channel meanwhile
