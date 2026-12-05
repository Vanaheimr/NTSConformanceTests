# NTP over SSH against UDP, loopback, 2026-12-05 05:27 UTC

Unix 6.18.58.1, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.092 | 0.193 | 0.338 | 0.566 | 18.065 | 1.223 |
| NTS over UDP | 0.140 | 0.206 | 0.368 | 7.857 | 43.256 | 2.904 |
| NTP over SSH, dedicated | 0.361 | 0.573 | 0.956 | 4.620 | 68.605 | 3.593 |
| NTP over SSH, shared with load | 0.134 | 3.357 | 36.984 | 82.358 | 309.895 | 20.881 |
| NTPv5 over UDP | 0.066 | 0.192 | 0.426 | 5.819 | 30.989 | 1.814 |
| NTPv5 over SSH, dedicated | 0.286 | 0.527 | 0.899 | 5.605 | 100.371 | 5.211 |
| NTPv5 over SSH, shared with load | 0.175 | 2.475 | 26.613 | 43.752 | 73.260 | 9.679 |
| NTP interleaved over UDP | 0.025 | 0.129 | 0.317 | 1.852 | 104.529 | 5.467 |
| NTP interleaved over SSH, dedicated | 0.105 | 0.367 | 0.516 | 1.452 | 11.285 | 0.684 |
| NTP interleaved over SSH, shared with load | 0.074 | 1.700 | 16.553 | 27.042 | 46.353 | 6.208 |
| NTPv5 interleaved over UDP | 0.027 | 0.136 | 0.240 | 0.329 | 0.619 | 0.057 |
| NTPv5 interleaved over SSH, dedicated | 0.102 | 0.347 | 0.448 | 0.603 | 2.214 | 0.114 |
| NTPv5 interleaved over SSH, shared with load | 0.021 | 1.029 | 21.964 | 34.707 | 116.847 | 9.435 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -0.076 | 0.014 | 0.052 | 0.128 | 8.915 | 0.607 |
| NTS over UDP | -21.525 | -0.004 | 0.035 | 2.013 | 15.761 | 1.453 |
| NTP over SSH, dedicated | -33.963 | 0.061 | 0.138 | 0.193 | 6.233 | 1.800 |
| NTP over SSH, shared with load | -40.634 | 0.102 | 12.996 | 32.956 | 154.318 | 10.287 |
| NTPv5 over UDP | -2.729 | 0.016 | 0.075 | 2.655 | 15.348 | 0.901 |
| NTPv5 over SSH, dedicated | -3.039 | 0.029 | 0.123 | 1.428 | 49.940 | 2.604 |
| NTPv5 over SSH, shared with load | -36.018 | 0.044 | 9.422 | 16.316 | 34.440 | 4.756 |
| NTP interleaved over UDP | -16.107 | 0.038 | 0.095 | 0.193 | 52.250 | 2.736 |
| NTP interleaved over SSH, dedicated | -0.012 | 0.096 | 0.166 | 0.615 | 5.474 | 0.326 |
| NTP interleaved over SSH, shared with load | -11.863 | 0.157 | 7.808 | 12.762 | 23.021 | 3.223 |
| NTPv5 interleaved over UDP | -0.074 | 0.035 | 0.065 | 0.103 | 0.187 | 0.024 |
| NTPv5 interleaved over SSH, dedicated | -0.068 | 0.088 | 0.133 | 0.153 | 0.997 | 0.052 |
| NTPv5 interleaved over SSH, shared with load | -11.141 | 0.166 | 9.041 | 14.864 | 58.167 | 4.453 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.016 | 0.058 | 0.128 | 8.915 | 0.607 |
| NTS over UDP | 0.000 | 0.010 | 0.058 | 3.782 | 21.525 | 1.444 |
| NTP over SSH, dedicated | 0.004 | 0.063 | 0.152 | 1.785 | 33.963 | 1.788 |
| NTP over SSH, shared with load | 0.000 | 0.844 | 14.831 | 33.443 | 154.318 | 9.731 |
| NTPv5 over UDP | 0.000 | 0.018 | 0.107 | 2.730 | 15.348 | 0.896 |
| NTPv5 over SSH, dedicated | 0.000 | 0.034 | 0.131 | 2.468 | 49.940 | 2.600 |
| NTPv5 over SSH, shared with load | 0.001 | 0.684 | 9.900 | 17.264 | 36.018 | 4.217 |
| NTP interleaved over UDP | 0.000 | 0.039 | 0.100 | 0.735 | 52.250 | 2.730 |
| NTP interleaved over SSH, dedicated | 0.004 | 0.096 | 0.166 | 0.615 | 5.474 | 0.326 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.471 | 7.861 | 12.762 | 23.021 | 2.989 |
| NTPv5 interleaved over UDP | 0.001 | 0.036 | 0.065 | 0.103 | 0.187 | 0.020 |
| NTPv5 interleaved over SSH, dedicated | 0.003 | 0.088 | 0.133 | 0.153 | 0.997 | 0.052 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.257 | 9.890 | 14.864 | 58.167 | 4.326 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.011 | 0.027 | 0.029 | 0.030 | 0.008 |
| NTS over UDP | 0.000 | 0.009 | 0.025 | 0.027 | 0.029 | 0.007 |
| NTP over SSH, dedicated | 0.010 | 0.084 | 0.104 | 0.153 | 0.153 | 0.025 |
| NTP over SSH, shared with load | 0.001 | 0.065 | 0.462 | 0.710 | 2.690 | 0.199 |
| NTPv5 over UDP | 0.000 | 0.011 | 0.028 | 0.035 | 0.042 | 0.009 |
| NTPv5 over SSH, dedicated | 0.001 | 0.062 | 0.082 | 0.089 | 0.119 | 0.024 |
| NTPv5 over SSH, shared with load | 0.001 | 0.043 | 0.376 | 0.703 | 2.271 | 0.168 |
| NTP interleaved over UDP | 0.006 | 0.028 | 0.041 | 0.050 | 0.051 | 0.008 |
| NTP interleaved over SSH, dedicated | 0.017 | 0.097 | 0.116 | 0.130 | 0.137 | 0.018 |
| NTP interleaved over SSH, shared with load | 0.001 | 0.062 | 0.167 | 0.297 | 1.173 | 0.111 |
| NTPv5 interleaved over UDP | 0.001 | 0.027 | 0.041 | 0.043 | 0.047 | 0.009 |
| NTPv5 interleaved over SSH, dedicated | 0.026 | 0.081 | 0.108 | 0.111 | 0.117 | 0.015 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.065 | 0.167 | 0.616 | 0.667 | 0.088 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 18347 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 21550 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 9, of them 34 picks; 30961 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 16, of them 52 picks; 35121 messages of 4000 octets answered in the other channel meanwhile
