# NTP over SSH against UDP, loopback, 2026-12-05 05:24 UTC

Unix 6.18.58.1, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.094 | 0.196 | 0.452 | 0.677 | 18.275 | 1.212 |
| NTS over UDP | 0.114 | 0.196 | 0.337 | 0.605 | 1.165 | 0.096 |
| NTP over SSH, dedicated | 0.360 | 0.515 | 0.897 | 1.198 | 4.019 | 0.235 |
| NTP over SSH, shared with load | 0.203 | 6.033 | 46.614 | 149.781 | 220.729 | 26.440 |
| NTPv5 over UDP | 0.094 | 0.175 | 0.303 | 0.650 | 0.945 | 0.088 |
| NTPv5 over SSH, dedicated | 0.334 | 0.492 | 0.656 | 0.862 | 2.907 | 0.190 |
| NTPv5 over SSH, shared with load | 0.197 | 2.202 | 26.899 | 40.402 | 68.157 | 9.745 |
| NTP interleaved over UDP | 0.058 | 0.137 | 0.257 | 0.590 | 11.389 | 0.632 |
| NTP interleaved over SSH, dedicated | 0.214 | 0.499 | 0.588 | 0.693 | 1.947 | 0.105 |
| NTP interleaved over SSH, shared with load | 0.177 | 3.184 | 34.348 | 72.375 | 94.075 | 13.600 |
| NTPv5 interleaved over UDP | 0.038 | 0.178 | 0.374 | 10.114 | 100.295 | 6.255 |
| NTPv5 interleaved over SSH, dedicated | 0.168 | 0.490 | 3.993 | 14.497 | 33.542 | 3.157 |
| NTPv5 interleaved over SSH, shared with load | 0.236 | 3.473 | 28.699 | 44.871 | 80.790 | 11.233 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -0.109 | 0.011 | 0.082 | 0.158 | 9.017 | 0.604 |
| NTS over UDP | -0.170 | -0.010 | 0.025 | 0.114 | 0.320 | 0.033 |
| NTP over SSH, dedicated | -1.664 | 0.082 | 0.160 | 0.220 | 0.396 | 0.099 |
| NTP over SSH, shared with load | -109.273 | 0.175 | 16.960 | 51.279 | 110.082 | 12.859 |
| NTPv5 over UDP | -0.240 | 0.011 | 0.047 | 0.088 | 0.290 | 0.030 |
| NTPv5 over SSH, dedicated | -0.125 | 0.051 | 0.112 | 0.202 | 0.877 | 0.067 |
| NTPv5 over SSH, shared with load | -17.203 | 0.086 | 11.034 | 15.544 | 33.947 | 4.570 |
| NTP interleaved over UDP | -0.138 | 0.027 | 0.057 | 0.135 | 4.758 | 0.277 |
| NTP interleaved over SSH, dedicated | -0.076 | 0.043 | 0.130 | 0.179 | 0.810 | 0.057 |
| NTP interleaved over SSH, shared with load | -17.711 | 0.247 | 15.025 | 35.676 | 46.567 | 6.862 |
| NTPv5 interleaved over UDP | -36.113 | 0.044 | 0.086 | 0.709 | 49.977 | 3.134 |
| NTPv5 interleaved over SSH, dedicated | -16.543 | 0.049 | 0.955 | 3.298 | 12.052 | 1.436 |
| NTPv5 interleaved over SSH, shared with load | -10.771 | 0.156 | 11.958 | 18.895 | 30.064 | 4.825 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.015 | 0.091 | 0.158 | 9.017 | 0.603 |
| NTS over UDP | 0.000 | 0.013 | 0.063 | 0.137 | 0.320 | 0.028 |
| NTP over SSH, dedicated | 0.002 | 0.083 | 0.163 | 0.231 | 1.664 | 0.091 |
| NTP over SSH, shared with load | 0.001 | 1.675 | 20.180 | 60.043 | 110.082 | 12.019 |
| NTPv5 over UDP | 0.000 | 0.013 | 0.053 | 0.101 | 0.290 | 0.026 |
| NTPv5 over SSH, dedicated | 0.000 | 0.052 | 0.114 | 0.202 | 0.877 | 0.063 |
| NTPv5 over SSH, shared with load | 0.000 | 0.528 | 11.298 | 16.172 | 33.947 | 4.140 |
| NTP interleaved over UDP | 0.000 | 0.027 | 0.058 | 0.138 | 4.758 | 0.276 |
| NTP interleaved over SSH, dedicated | 0.001 | 0.043 | 0.130 | 0.179 | 0.810 | 0.055 |
| NTP interleaved over SSH, shared with load | 0.000 | 1.054 | 15.424 | 35.676 | 46.567 | 6.428 |
| NTPv5 interleaved over UDP | 0.001 | 0.045 | 0.094 | 4.903 | 49.977 | 3.118 |
| NTPv5 interleaved over SSH, dedicated | 0.000 | 0.052 | 1.579 | 6.981 | 16.543 | 1.399 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 1.040 | 11.958 | 18.895 | 30.064 | 4.355 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.007 | 0.019 | 0.032 | 0.032 | 0.007 |
| NTS over UDP | 0.000 | 0.012 | 0.025 | 0.035 | 0.035 | 0.008 |
| NTP over SSH, dedicated | 0.012 | 0.087 | 0.122 | 0.182 | 0.182 | 0.025 |
| NTP over SSH, shared with load | 0.001 | 0.037 | 0.223 | 2.868 | 7.798 | 0.652 |
| NTPv5 over UDP | 0.000 | 0.008 | 0.026 | 0.035 | 0.035 | 0.008 |
| NTPv5 over SSH, dedicated | 0.002 | 0.062 | 0.087 | 0.092 | 0.097 | 0.019 |
| NTPv5 over SSH, shared with load | 0.000 | 0.031 | 0.142 | 0.216 | 0.512 | 0.053 |
| NTP interleaved over UDP | 0.003 | 0.020 | 0.039 | 0.042 | 0.052 | 0.009 |
| NTP interleaved over SSH, dedicated | 0.010 | 0.068 | 0.088 | 0.100 | 0.125 | 0.021 |
| NTP interleaved over SSH, shared with load | 0.002 | 0.057 | 0.223 | 0.669 | 1.434 | 0.155 |
| NTPv5 interleaved over UDP | 0.002 | 0.038 | 0.055 | 0.060 | 0.063 | 0.008 |
| NTPv5 interleaved over SSH, dedicated | 0.000 | 0.063 | 0.096 | 0.106 | 0.106 | 0.020 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.055 | 0.220 | 0.794 | 1.149 | 0.155 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 26927 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 32674 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 25337 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 27679 messages of 4000 octets answered in the other channel meanwhile
