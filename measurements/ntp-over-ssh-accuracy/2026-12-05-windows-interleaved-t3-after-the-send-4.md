# NTP over SSH against UDP, loopback, 2026-12-05 04:54 UTC

Microsoft Windows NT 10.0.26300.0, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.059 | 0.134 | 0.874 | 5.234 | 14.199 | 1.171 |
| NTS over UDP | 0.069 | 0.157 | 0.331 | 0.819 | 22.581 | 1.164 |
| NTP over SSH, dedicated | 0.194 | 0.319 | 0.746 | 1.813 | 9.234 | 0.773 |
| NTP over SSH, shared with load | 0.106 | 0.655 | 4.838 | 16.659 | 24.173 | 2.707 |
| NTPv5 over UDP | 0.052 | 0.141 | 0.333 | 0.589 | 5.238 | 0.281 |
| NTPv5 over SSH, dedicated | 0.078 | 0.310 | 0.439 | 0.633 | 1.026 | 0.081 |
| NTPv5 over SSH, shared with load | 0.111 | 0.262 | 1.525 | 5.166 | 74.779 | 4.199 |
| NTP interleaved over UDP | 0.026 | 0.106 | 0.230 | 0.384 | 1.774 | 0.107 |
| NTP interleaved over SSH, dedicated | 0.089 | 0.276 | 1.708 | 6.227 | 50.315 | 3.096 |
| NTP interleaved over SSH, shared with load | 0.062 | 0.399 | 2.467 | 8.104 | 23.443 | 1.704 |
| NTPv5 interleaved over UDP | 0.017 | 0.079 | 0.219 | 1.234 | 18.470 | 0.937 |
| NTPv5 interleaved over SSH, dedicated | 0.051 | 0.247 | 0.565 | 1.759 | 6.591 | 0.394 |
| NTPv5 interleaved over SSH, shared with load | 0.041 | 0.238 | 1.942 | 3.991 | 7.995 | 0.821 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -4.235 | 0.012 | 0.220 | 1.153 | 4.392 | 0.395 |
| NTS over UDP | -1.976 | 0.003 | 0.049 | 0.249 | 11.189 | 0.579 |
| NTP over SSH, dedicated | -4.388 | 0.059 | 0.181 | 0.432 | 4.318 | 0.385 |
| NTP over SSH, shared with load | -9.923 | -0.002 | 0.865 | 3.261 | 10.288 | 1.268 |
| NTPv5 over UDP | -0.559 | 0.003 | 0.055 | 0.185 | 2.072 | 0.115 |
| NTPv5 over SSH, dedicated | -0.128 | 0.053 | 0.088 | 0.152 | 0.362 | 0.034 |
| NTPv5 over SSH, shared with load | -37.263 | -0.006 | 0.346 | 0.741 | 2.480 | 2.065 |
| NTP interleaved over UDP | -0.134 | 0.039 | 0.095 | 0.176 | 0.873 | 0.051 |
| NTP interleaved over SSH, dedicated | -1.029 | 0.101 | 0.604 | 3.047 | 25.069 | 1.544 |
| NTP interleaved over SSH, shared with load | -2.852 | 0.035 | 0.489 | 1.372 | 5.865 | 0.606 |
| NTPv5 interleaved over UDP | -1.296 | 0.026 | 0.078 | 0.435 | 1.024 | 0.114 |
| NTPv5 interleaved over SSH, dedicated | -3.114 | 0.083 | 0.195 | 0.460 | 1.204 | 0.197 |
| NTPv5 interleaved over SSH, shared with load | -1.925 | 0.036 | 0.426 | 1.350 | 2.284 | 0.335 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.017 | 0.358 | 1.987 | 4.392 | 0.385 |
| NTS over UDP | 0.000 | 0.015 | 0.061 | 0.333 | 11.189 | 0.576 |
| NTP over SSH, dedicated | 0.001 | 0.060 | 0.187 | 0.755 | 4.388 | 0.376 |
| NTP over SSH, shared with load | 0.001 | 0.151 | 1.829 | 7.632 | 10.288 | 1.171 |
| NTPv5 over UDP | 0.000 | 0.014 | 0.070 | 0.220 | 2.072 | 0.112 |
| NTPv5 over SSH, dedicated | 0.000 | 0.053 | 0.089 | 0.152 | 0.362 | 0.032 |
| NTPv5 over SSH, shared with load | 0.000 | 0.031 | 0.514 | 2.075 | 37.263 | 2.054 |
| NTP interleaved over UDP | 0.001 | 0.039 | 0.098 | 0.176 | 0.873 | 0.050 |
| NTP interleaved over SSH, dedicated | 0.001 | 0.102 | 0.674 | 3.047 | 25.069 | 1.543 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.095 | 0.992 | 2.854 | 5.865 | 0.545 |
| NTPv5 interleaved over UDP | 0.000 | 0.026 | 0.085 | 0.583 | 1.296 | 0.110 |
| NTPv5 interleaved over SSH, dedicated | 0.001 | 0.083 | 0.226 | 0.698 | 3.114 | 0.183 |
| NTPv5 interleaved over SSH, shared with load | 0.001 | 0.059 | 0.657 | 1.459 | 2.284 | 0.295 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.005 | 0.018 | 0.023 | 0.028 | 0.006 |
| NTS over UDP | 0.000 | 0.009 | 0.025 | 0.031 | 0.038 | 0.007 |
| NTP over SSH, dedicated | 0.002 | 0.049 | 0.078 | 0.097 | 0.097 | 0.015 |
| NTP over SSH, shared with load | 0.001 | 0.017 | 0.276 | 0.368 | 0.423 | 0.084 |
| NTPv5 over UDP | 0.000 | 0.006 | 0.024 | 0.031 | 0.035 | 0.007 |
| NTPv5 over SSH, dedicated | 0.001 | 0.054 | 0.073 | 0.077 | 0.089 | 0.016 |
| NTPv5 over SSH, shared with load | 0.000 | 0.013 | 0.067 | 0.213 | 0.213 | 0.028 |
| NTP interleaved over UDP | 0.001 | 0.024 | 0.037 | 0.090 | 0.090 | 0.013 |
| NTP interleaved over SSH, dedicated | 0.001 | 0.090 | 0.102 | 0.185 | 0.185 | 0.021 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.034 | 0.124 | 0.204 | 0.367 | 0.042 |
| NTPv5 interleaved over UDP | 0.000 | 0.010 | 0.032 | 0.033 | 0.036 | 0.008 |
| NTPv5 interleaved over SSH, dedicated | 0.013 | 0.069 | 0.151 | 0.243 | 0.243 | 0.038 |
| NTPv5 interleaved over SSH, shared with load | 0.002 | 0.035 | 0.103 | 0.167 | 0.261 | 0.034 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 85779 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 134356 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 5, of them 24 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 2, of them 16 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 10, of them 17 picks; 102232 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 4, of them 2 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 6, of them 40 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 18, of them 48 picks; 114556 messages of 4000 octets answered in the other channel meanwhile

