# NTP over SSH against UDP, loopback, 2026-12-05 07:06 UTC

Unix 6.18.58.1, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.059 | 0.156 | 0.270 | 0.371 | 0.853 | 0.066 |
| NTS over UDP | 0.121 | 0.179 | 0.303 | 0.418 | 0.873 | 0.063 |
| NTP over SSH, dedicated | 0.267 | 0.445 | 0.707 | 0.990 | 8.076 | 0.403 |
| NTP over SSH, shared with load | 0.247 | 0.596 | 2.776 | 6.669 | 23.897 | 1.553 |
| NTPv5 over UDP | 0.078 | 0.148 | 0.228 | 0.287 | 0.402 | 0.039 |
| NTPv5 over SSH, dedicated | 0.189 | 0.417 | 0.599 | 0.708 | 2.020 | 0.131 |
| NTPv5 over SSH, shared with load | 0.230 | 0.673 | 4.711 | 12.408 | 25.412 | 2.546 |
| NTP interleaved over UDP | 0.038 | 0.141 | 0.233 | 0.315 | 1.249 | 0.072 |
| NTP interleaved over SSH, dedicated | 0.225 | 0.411 | 0.596 | 1.221 | 3.632 | 0.264 |
| NTP interleaved over SSH, shared with load | 0.157 | 0.605 | 2.323 | 5.614 | 29.970 | 2.031 |
| NTPv5 interleaved over UDP | 0.048 | 0.186 | 0.284 | 0.335 | 0.379 | 0.060 |
| NTPv5 interleaved over SSH, dedicated | 0.165 | 0.499 | 0.602 | 0.657 | 1.258 | 0.073 |
| NTPv5 interleaved over SSH, shared with load | 0.225 | 1.906 | 29.151 | 38.244 | 46.622 | 9.813 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -0.119 | -0.002 | 0.024 | 0.060 | 0.170 | 0.022 |
| NTS over UDP | -0.103 | -0.013 | 0.011 | 0.040 | 0.083 | 0.021 |
| NTP over SSH, dedicated | -0.518 | 0.060 | 0.105 | 0.140 | 0.236 | 0.046 |
| NTP over SSH, shared with load | -2.829 | -0.005 | 0.615 | 1.881 | 11.421 | 0.715 |
| NTPv5 over UDP | -0.114 | -0.005 | 0.013 | 0.045 | 0.058 | 0.017 |
| NTPv5 over SSH, dedicated | -0.825 | 0.044 | 0.082 | 0.130 | 0.281 | 0.056 |
| NTPv5 over SSH, shared with load | -3.101 | -0.011 | 1.112 | 5.128 | 9.934 | 1.032 |
| NTP interleaved over UDP | -0.070 | -0.002 | 0.026 | 0.068 | 0.562 | 0.034 |
| NTP interleaved over SSH, dedicated | -0.319 | 0.041 | 0.083 | 0.301 | 1.234 | 0.092 |
| NTP interleaved over SSH, shared with load | -2.640 | -0.018 | 0.296 | 1.235 | 11.006 | 0.874 |
| NTPv5 interleaved over UDP | -0.124 | 0.015 | 0.064 | 0.072 | 0.099 | 0.030 |
| NTPv5 interleaved over SSH, dedicated | -0.039 | 0.107 | 0.144 | 0.187 | 0.483 | 0.052 |
| NTPv5 interleaved over SSH, shared with load | -14.972 | 0.079 | 12.583 | 18.487 | 21.505 | 4.760 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.008 | 0.039 | 0.080 | 0.170 | 0.018 |
| NTS over UDP | 0.000 | 0.015 | 0.057 | 0.083 | 0.103 | 0.017 |
| NTP over SSH, dedicated | 0.000 | 0.060 | 0.106 | 0.146 | 0.518 | 0.039 |
| NTP over SSH, shared with load | 0.001 | 0.081 | 0.745 | 2.422 | 11.421 | 0.680 |
| NTPv5 over UDP | 0.000 | 0.008 | 0.035 | 0.067 | 0.114 | 0.014 |
| NTPv5 over SSH, dedicated | 0.000 | 0.046 | 0.083 | 0.132 | 0.825 | 0.049 |
| NTPv5 over SSH, shared with load | 0.001 | 0.091 | 1.537 | 5.128 | 9.934 | 0.973 |
| NTP interleaved over UDP | 0.000 | 0.007 | 0.046 | 0.070 | 0.562 | 0.031 |
| NTP interleaved over SSH, dedicated | 0.000 | 0.042 | 0.084 | 0.305 | 1.234 | 0.090 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.070 | 0.781 | 2.515 | 11.006 | 0.844 |
| NTPv5 interleaved over UDP | 0.000 | 0.020 | 0.066 | 0.081 | 0.124 | 0.023 |
| NTPv5 interleaved over SSH, dedicated | 0.000 | 0.107 | 0.144 | 0.187 | 0.483 | 0.051 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.495 | 12.589 | 18.487 | 21.505 | 4.398 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.005 | 0.016 | 0.035 | 0.039 | 0.006 |
| NTS over UDP | 0.001 | 0.018 | 0.027 | 0.029 | 0.049 | 0.007 |
| NTP over SSH, dedicated | 0.004 | 0.069 | 0.090 | 0.097 | 0.122 | 0.013 |
| NTP over SSH, shared with load | 0.002 | 0.044 | 0.111 | 0.155 | 0.207 | 0.038 |
| NTPv5 over UDP | 0.001 | 0.008 | 0.012 | 0.020 | 0.024 | 0.003 |
| NTPv5 over SSH, dedicated | 0.002 | 0.054 | 0.071 | 0.078 | 0.078 | 0.011 |
| NTPv5 over SSH, shared with load | 0.001 | 0.040 | 0.116 | 0.351 | 0.795 | 0.070 |
| NTP interleaved over UDP | 0.001 | 0.005 | 0.014 | 0.021 | 0.022 | 0.004 |
| NTP interleaved over SSH, dedicated | 0.005 | 0.055 | 0.073 | 0.078 | 0.085 | 0.012 |
| NTP interleaved over SSH, shared with load | 0.001 | 0.039 | 0.110 | 0.153 | 0.224 | 0.034 |
| NTPv5 interleaved over UDP | 0.000 | 0.007 | 0.027 | 0.040 | 0.059 | 0.011 |
| NTPv5 interleaved over SSH, dedicated | 0.001 | 0.074 | 0.117 | 0.125 | 0.136 | 0.028 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.036 | 0.139 | 2.466 | 2.466 | 0.317 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 57076 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 52566 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 59503 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 34102 messages of 4000 octets answered in the other channel meanwhile
