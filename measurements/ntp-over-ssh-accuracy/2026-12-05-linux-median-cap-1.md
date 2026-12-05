# NTP over SSH against UDP, loopback, 2026-12-05 07:24 UTC

Unix 6.18.58.1, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.065 | 0.161 | 0.300 | 0.573 | 0.965 | 0.088 |
| NTS over UDP | 0.109 | 0.170 | 0.264 | 0.441 | 9.299 | 0.459 |
| NTP over SSH, dedicated | 0.278 | 0.433 | 0.653 | 0.822 | 3.589 | 0.192 |
| NTP over SSH, shared with load | 0.189 | 0.679 | 3.489 | 9.683 | 16.191 | 1.698 |
| NTPv5 over UDP | 0.033 | 0.146 | 0.216 | 0.259 | 0.458 | 0.040 |
| NTPv5 over SSH, dedicated | 0.220 | 0.452 | 0.605 | 0.733 | 0.978 | 0.111 |
| NTPv5 over SSH, shared with load | 0.172 | 0.748 | 5.100 | 11.110 | 23.609 | 2.198 |
| NTP interleaved over UDP | 0.055 | 0.132 | 0.230 | 0.301 | 0.796 | 0.057 |
| NTP interleaved over SSH, dedicated | 0.140 | 0.372 | 0.513 | 0.601 | 1.711 | 0.106 |
| NTP interleaved over SSH, shared with load | 0.224 | 0.516 | 1.307 | 2.840 | 4.768 | 0.483 |
| NTPv5 interleaved over UDP | 0.056 | 0.137 | 0.214 | 0.309 | 1.297 | 0.071 |
| NTPv5 interleaved over SSH, dedicated | 0.185 | 0.423 | 0.563 | 0.643 | 0.853 | 0.096 |
| NTPv5 interleaved over SSH, shared with load | 0.206 | 0.580 | 2.027 | 12.761 | 28.694 | 2.441 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -0.288 | 0.002 | 0.033 | 0.085 | 0.390 | 0.036 |
| NTS over UDP | -4.609 | -0.012 | 0.012 | 0.048 | 0.107 | 0.231 |
| NTP over SSH, dedicated | -1.508 | 0.061 | 0.107 | 0.147 | 0.170 | 0.085 |
| NTP over SSH, shared with load | -4.405 | -0.012 | 0.746 | 2.611 | 7.620 | 0.792 |
| NTPv5 over UDP | -0.063 | -0.000 | 0.023 | 0.041 | 0.111 | 0.015 |
| NTPv5 over SSH, dedicated | -0.117 | 0.035 | 0.085 | 0.130 | 0.218 | 0.036 |
| NTPv5 over SSH, shared with load | -6.900 | -0.006 | 1.225 | 4.681 | 6.236 | 0.888 |
| NTP interleaved over UDP | -0.331 | 0.000 | 0.028 | 0.059 | 0.098 | 0.026 |
| NTP interleaved over SSH, dedicated | -0.069 | 0.041 | 0.072 | 0.094 | 0.678 | 0.042 |
| NTP interleaved over SSH, shared with load | -1.964 | -0.004 | 0.191 | 1.206 | 1.927 | 0.248 |
| NTPv5 interleaved over UDP | -0.100 | -0.001 | 0.022 | 0.038 | 0.545 | 0.031 |
| NTPv5 interleaved over SSH, dedicated | -0.136 | 0.041 | 0.078 | 0.120 | 0.195 | 0.031 |
| NTPv5 interleaved over SSH, shared with load | -8.379 | -0.011 | 0.505 | 5.344 | 12.029 | 1.004 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.010 | 0.049 | 0.179 | 0.390 | 0.032 |
| NTS over UDP | 0.000 | 0.014 | 0.045 | 0.092 | 4.609 | 0.230 |
| NTP over SSH, dedicated | 0.000 | 0.061 | 0.107 | 0.151 | 1.508 | 0.079 |
| NTP over SSH, shared with load | 0.000 | 0.103 | 1.155 | 4.379 | 7.620 | 0.729 |
| NTPv5 over UDP | 0.000 | 0.007 | 0.031 | 0.048 | 0.111 | 0.011 |
| NTPv5 over SSH, dedicated | 0.001 | 0.039 | 0.087 | 0.130 | 0.218 | 0.030 |
| NTPv5 over SSH, shared with load | 0.001 | 0.109 | 1.772 | 5.059 | 6.900 | 0.803 |
| NTP interleaved over UDP | 0.000 | 0.007 | 0.046 | 0.088 | 0.331 | 0.022 |
| NTP interleaved over SSH, dedicated | 0.000 | 0.041 | 0.072 | 0.094 | 0.678 | 0.039 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.060 | 0.398 | 1.223 | 1.964 | 0.221 |
| NTPv5 interleaved over UDP | 0.000 | 0.007 | 0.029 | 0.058 | 0.545 | 0.029 |
| NTPv5 interleaved over SSH, dedicated | 0.000 | 0.041 | 0.078 | 0.125 | 0.195 | 0.027 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.070 | 0.734 | 5.726 | 12.029 | 0.969 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.007 | 0.016 | 0.025 | 0.034 | 0.006 |
| NTS over UDP | 0.001 | 0.012 | 0.027 | 0.031 | 0.050 | 0.008 |
| NTP over SSH, dedicated | 0.003 | 0.069 | 0.088 | 0.105 | 0.116 | 0.011 |
| NTP over SSH, shared with load | 0.001 | 0.039 | 0.121 | 0.192 | 0.263 | 0.041 |
| NTPv5 over UDP | 0.000 | 0.005 | 0.014 | 0.020 | 0.024 | 0.005 |
| NTPv5 over SSH, dedicated | 0.005 | 0.053 | 0.081 | 0.092 | 0.092 | 0.015 |
| NTPv5 over SSH, shared with load | 0.002 | 0.049 | 0.130 | 0.163 | 0.226 | 0.038 |
| NTP interleaved over UDP | 0.000 | 0.005 | 0.013 | 0.017 | 0.019 | 0.004 |
| NTP interleaved over SSH, dedicated | 0.002 | 0.054 | 0.064 | 0.071 | 0.075 | 0.009 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.038 | 0.093 | 0.116 | 0.122 | 0.029 |
| NTPv5 interleaved over UDP | 0.000 | 0.004 | 0.013 | 0.015 | 0.015 | 0.003 |
| NTPv5 interleaved over SSH, dedicated | 0.004 | 0.053 | 0.063 | 0.077 | 0.081 | 0.010 |
| NTPv5 interleaved over SSH, shared with load | 0.001 | 0.040 | 0.118 | 0.124 | 0.194 | 0.034 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 51529 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 49820 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 69740 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 62235 messages of 4000 octets answered in the other channel meanwhile
