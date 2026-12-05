# NTP over SSH against UDP, loopback, 2026-12-05 07:08 UTC

Unix 6.18.58.1, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.085 | 0.180 | 0.420 | 0.948 | 2.613 | 0.200 |
| NTS over UDP | 0.106 | 0.166 | 0.266 | 0.379 | 10.851 | 0.536 |
| NTP over SSH, dedicated | 0.282 | 0.533 | 0.728 | 0.836 | 3.776 | 0.199 |
| NTP over SSH, shared with load | 0.118 | 0.562 | 1.894 | 8.285 | 18.026 | 1.392 |
| NTPv5 over UDP | 0.072 | 0.136 | 0.222 | 0.315 | 0.527 | 0.047 |
| NTPv5 over SSH, dedicated | 0.205 | 0.398 | 0.562 | 0.633 | 2.029 | 0.127 |
| NTPv5 over SSH, shared with load | 0.209 | 0.586 | 3.994 | 10.023 | 27.132 | 2.028 |
| NTP interleaved over UDP | 0.049 | 0.151 | 0.276 | 0.319 | 0.470 | 0.058 |
| NTP interleaved over SSH, dedicated | 0.177 | 0.515 | 0.663 | 0.956 | 3.495 | 0.199 |
| NTP interleaved over SSH, shared with load | 0.194 | 1.545 | 20.439 | 32.520 | 90.869 | 8.461 |
| NTPv5 interleaved over UDP | 0.073 | 0.142 | 0.229 | 0.506 | 20.877 | 1.074 |
| NTPv5 interleaved over SSH, dedicated | 0.173 | 0.420 | 0.598 | 0.691 | 0.785 | 0.103 |
| NTPv5 interleaved over SSH, shared with load | 0.240 | 0.828 | 10.097 | 19.697 | 35.172 | 4.248 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -0.094 | 0.002 | 0.064 | 0.260 | 0.381 | 0.046 |
| NTS over UDP | -5.353 | -0.015 | 0.000 | 0.018 | 0.035 | 0.268 |
| NTP over SSH, dedicated | -0.069 | 0.059 | 0.128 | 0.199 | 1.615 | 0.087 |
| NTP over SSH, shared with load | -1.205 | -0.004 | 0.544 | 2.619 | 8.893 | 0.674 |
| NTPv5 over UDP | -0.101 | -0.005 | 0.010 | 0.039 | 0.095 | 0.018 |
| NTPv5 over SSH, dedicated | -0.062 | 0.039 | 0.070 | 0.111 | 0.936 | 0.053 |
| NTPv5 over SSH, shared with load | -4.672 | -0.013 | 0.599 | 3.304 | 13.080 | 0.951 |
| NTP interleaved over UDP | -0.091 | 0.006 | 0.061 | 0.071 | 0.137 | 0.028 |
| NTP interleaved over SSH, dedicated | -0.947 | 0.078 | 0.152 | 0.200 | 0.841 | 0.084 |
| NTP interleaved over SSH, shared with load | -18.942 | 0.041 | 7.895 | 15.849 | 45.185 | 4.292 |
| NTPv5 interleaved over UDP | -0.059 | 0.001 | 0.021 | 0.141 | 10.305 | 0.533 |
| NTPv5 interleaved over SSH, dedicated | -0.041 | 0.043 | 0.089 | 0.136 | 0.155 | 0.030 |
| NTPv5 interleaved over SSH, shared with load | -8.595 | -0.008 | 2.626 | 7.976 | 14.124 | 1.822 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.008 | 0.075 | 0.260 | 0.381 | 0.042 |
| NTS over UDP | 0.000 | 0.016 | 0.056 | 0.114 | 5.353 | 0.268 |
| NTP over SSH, dedicated | 0.001 | 0.059 | 0.128 | 0.199 | 1.615 | 0.086 |
| NTP over SSH, shared with load | 0.000 | 0.064 | 0.601 | 2.619 | 8.893 | 0.653 |
| NTPv5 over UDP | 0.000 | 0.007 | 0.042 | 0.085 | 0.101 | 0.015 |
| NTPv5 over SSH, dedicated | 0.000 | 0.040 | 0.070 | 0.111 | 0.936 | 0.051 |
| NTPv5 over SSH, shared with load | 0.000 | 0.069 | 1.063 | 4.673 | 13.080 | 0.910 |
| NTP interleaved over UDP | 0.000 | 0.011 | 0.064 | 0.082 | 0.137 | 0.022 |
| NTP interleaved over SSH, dedicated | 0.000 | 0.078 | 0.152 | 0.214 | 0.947 | 0.078 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.338 | 8.244 | 15.910 | 45.185 | 4.003 |
| NTPv5 interleaved over UDP | 0.000 | 0.008 | 0.030 | 0.141 | 10.305 | 0.532 |
| NTPv5 interleaved over SSH, dedicated | 0.000 | 0.043 | 0.089 | 0.136 | 0.155 | 0.028 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.166 | 3.906 | 8.605 | 14.124 | 1.692 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.006 | 0.020 | 0.030 | 0.035 | 0.007 |
| NTS over UDP | 0.002 | 0.017 | 0.029 | 0.032 | 0.039 | 0.008 |
| NTP over SSH, dedicated | 0.014 | 0.078 | 0.105 | 0.124 | 0.145 | 0.019 |
| NTP over SSH, shared with load | 0.001 | 0.032 | 0.101 | 0.129 | 0.197 | 0.033 |
| NTPv5 over UDP | 0.000 | 0.005 | 0.016 | 0.017 | 0.018 | 0.004 |
| NTPv5 over SSH, dedicated | 0.009 | 0.052 | 0.069 | 0.077 | 0.084 | 0.010 |
| NTPv5 over SSH, shared with load | 0.000 | 0.034 | 0.128 | 0.295 | 0.309 | 0.051 |
| NTP interleaved over UDP | 0.001 | 0.009 | 0.022 | 0.030 | 0.056 | 0.008 |
| NTP interleaved over SSH, dedicated | 0.001 | 0.078 | 0.118 | 0.125 | 0.129 | 0.031 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.045 | 0.235 | 1.651 | 2.517 | 0.261 |
| NTPv5 interleaved over UDP | 0.000 | 0.005 | 0.012 | 0.026 | 0.035 | 0.005 |
| NTPv5 interleaved over SSH, dedicated | 0.000 | 0.055 | 0.074 | 0.081 | 0.081 | 0.013 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.040 | 0.130 | 0.223 | 0.507 | 0.049 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 64294 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 59074 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 33412 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 41496 messages of 4000 octets answered in the other channel meanwhile
