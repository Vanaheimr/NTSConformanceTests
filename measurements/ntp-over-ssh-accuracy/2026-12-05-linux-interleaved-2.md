# NTP over SSH against UDP, loopback, 2026-12-05 05:22 UTC

Unix 6.18.58.1, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.072 | 0.191 | 0.393 | 3.027 | 10.899 | 0.674 |
| NTS over UDP | 0.140 | 0.223 | 0.348 | 0.483 | 11.840 | 0.584 |
| NTP over SSH, dedicated | 0.310 | 0.519 | 0.732 | 1.075 | 2.703 | 0.185 |
| NTP over SSH, shared with load | 0.149 | 0.660 | 6.661 | 20.548 | 40.409 | 4.138 |
| NTPv5 over UDP | 0.053 | 0.204 | 0.330 | 0.380 | 5.383 | 0.264 |
| NTPv5 over SSH, dedicated | 0.153 | 0.460 | 0.624 | 0.698 | 0.792 | 0.107 |
| NTPv5 over SSH, shared with load | 0.208 | 0.603 | 3.713 | 8.894 | 36.247 | 2.439 |
| NTP interleaved over UDP | 0.032 | 0.159 | 0.262 | 9.011 | 21.832 | 1.752 |
| NTP interleaved over SSH, dedicated | 0.170 | 0.463 | 0.604 | 0.702 | 0.773 | 0.085 |
| NTP interleaved over SSH, shared with load | 0.231 | 2.743 | 27.238 | 36.991 | 66.054 | 9.567 |
| NTPv5 interleaved over UDP | 0.043 | 0.183 | 0.323 | 0.513 | 0.714 | 0.075 |
| NTPv5 interleaved over SSH, dedicated | 0.178 | 0.524 | 0.677 | 1.191 | 2.162 | 0.158 |
| NTPv5 interleaved over SSH, shared with load | 0.189 | 3.892 | 31.241 | 57.766 | 118.016 | 13.139 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -3.042 | 0.009 | 0.056 | 0.267 | 5.347 | 0.335 |
| NTS over UDP | -0.206 | 0.005 | 0.043 | 0.079 | 5.502 | 0.276 |
| NTP over SSH, dedicated | -0.163 | 0.073 | 0.136 | 0.190 | 1.158 | 0.078 |
| NTP over SSH, shared with load | -9.962 | 0.004 | 1.868 | 8.649 | 11.683 | 1.567 |
| NTPv5 over UDP | -0.106 | 0.020 | 0.066 | 0.083 | 2.465 | 0.125 |
| NTPv5 over SSH, dedicated | -0.123 | 0.042 | 0.088 | 0.142 | 0.195 | 0.034 |
| NTPv5 over SSH, shared with load | -2.883 | -0.022 | 0.723 | 3.166 | 18.011 | 1.098 |
| NTP interleaved over UDP | -10.771 | 0.036 | 0.073 | 2.038 | 10.416 | 0.877 |
| NTP interleaved over SSH, dedicated | -0.095 | 0.060 | 0.099 | 0.132 | 0.239 | 0.037 |
| NTP interleaved over SSH, shared with load | -18.226 | 0.102 | 12.402 | 16.008 | 20.487 | 4.514 |
| NTPv5 interleaved over UDP | -0.084 | 0.043 | 0.081 | 0.162 | 0.238 | 0.028 |
| NTPv5 interleaved over SSH, dedicated | -0.488 | 0.028 | 0.106 | 0.214 | 0.863 | 0.066 |
| NTPv5 interleaved over SSH, shared with load | -29.935 | 0.124 | 11.811 | 22.060 | 58.799 | 6.399 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.013 | 0.063 | 1.349 | 5.347 | 0.332 |
| NTS over UDP | 0.000 | 0.011 | 0.056 | 0.090 | 5.502 | 0.275 |
| NTP over SSH, dedicated | 0.001 | 0.073 | 0.137 | 0.190 | 1.158 | 0.076 |
| NTP over SSH, shared with load | 0.001 | 0.096 | 2.405 | 8.901 | 11.683 | 1.499 |
| NTPv5 over UDP | 0.000 | 0.022 | 0.067 | 0.088 | 2.465 | 0.123 |
| NTPv5 over SSH, dedicated | 0.000 | 0.042 | 0.088 | 0.142 | 0.195 | 0.030 |
| NTPv5 over SSH, shared with load | 0.000 | 0.082 | 1.353 | 3.166 | 18.011 | 1.053 |
| NTP interleaved over UDP | 0.001 | 0.036 | 0.076 | 4.406 | 10.771 | 0.870 |
| NTP interleaved over SSH, dedicated | 0.001 | 0.060 | 0.099 | 0.132 | 0.239 | 0.035 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.752 | 12.466 | 16.477 | 20.487 | 4.055 |
| NTPv5 interleaved over UDP | 0.002 | 0.043 | 0.081 | 0.162 | 0.238 | 0.025 |
| NTPv5 interleaved over SSH, dedicated | 0.000 | 0.029 | 0.107 | 0.259 | 0.863 | 0.063 |
| NTPv5 interleaved over SSH, shared with load | 0.001 | 1.074 | 13.549 | 23.204 | 58.799 | 5.765 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.008 | 0.022 | 0.026 | 0.026 | 0.006 |
| NTS over UDP | 0.000 | 0.006 | 0.017 | 0.022 | 0.024 | 0.005 |
| NTP over SSH, dedicated | 0.012 | 0.081 | 0.113 | 0.135 | 0.141 | 0.016 |
| NTP over SSH, shared with load | 0.002 | 0.038 | 0.134 | 0.664 | 2.403 | 0.204 |
| NTPv5 over UDP | 0.000 | 0.015 | 0.030 | 0.041 | 0.045 | 0.009 |
| NTPv5 over SSH, dedicated | 0.005 | 0.054 | 0.075 | 0.080 | 0.088 | 0.011 |
| NTPv5 over SSH, shared with load | 0.005 | 0.036 | 0.130 | 0.159 | 0.177 | 0.039 |
| NTP interleaved over UDP | 0.006 | 0.029 | 0.045 | 0.053 | 0.053 | 0.009 |
| NTP interleaved over SSH, dedicated | 0.001 | 0.068 | 0.103 | 0.118 | 0.118 | 0.020 |
| NTP interleaved over SSH, shared with load | 0.003 | 0.037 | 0.112 | 0.184 | 0.369 | 0.046 |
| NTPv5 interleaved over UDP | 0.009 | 0.037 | 0.048 | 0.050 | 0.055 | 0.006 |
| NTPv5 interleaved over SSH, dedicated | 0.000 | 0.071 | 0.099 | 0.111 | 0.124 | 0.025 |
| NTPv5 interleaved over SSH, shared with load | 0.002 | 0.041 | 0.272 | 3.671 | 3.887 | 0.462 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 51354 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 55624 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 31400 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 29380 messages of 4000 octets answered in the other channel meanwhile
