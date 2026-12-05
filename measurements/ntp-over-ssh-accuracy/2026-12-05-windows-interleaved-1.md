# NTP over SSH against UDP, loopback, 2026-12-05 05:09 UTC

Microsoft Windows NT 10.0.26300.0, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.060 | 0.165 | 0.421 | 1.983 | 9.608 | 0.612 |
| NTS over UDP | 0.074 | 0.172 | 0.369 | 2.205 | 48.530 | 2.443 |
| NTP over SSH, dedicated | 0.239 | 0.335 | 0.721 | 1.674 | 3.187 | 0.256 |
| NTP over SSH, shared with load | 0.106 | 0.803 | 5.434 | 16.074 | 52.225 | 3.634 |
| NTPv5 over UDP | 0.045 | 0.171 | 0.556 | 4.343 | 33.093 | 2.540 |
| NTPv5 over SSH, dedicated | 0.083 | 0.336 | 0.959 | 3.882 | 6.457 | 0.592 |
| NTPv5 over SSH, shared with load | 0.101 | 0.877 | 4.313 | 12.412 | 40.792 | 2.749 |
| NTP interleaved over UDP | 0.021 | 0.132 | 0.738 | 6.443 | 35.885 | 2.077 |
| NTP interleaved over SSH, dedicated | 0.141 | 0.330 | 1.039 | 2.499 | 18.827 | 1.255 |
| NTP interleaved over SSH, shared with load | 0.108 | 0.474 | 3.976 | 17.147 | 34.548 | 3.396 |
| NTPv5 interleaved over UDP | 0.028 | 0.115 | 0.690 | 2.801 | 29.104 | 1.664 |
| NTPv5 interleaved over SSH, dedicated | 0.161 | 0.312 | 0.942 | 2.021 | 12.567 | 0.699 |
| NTPv5 interleaved over SSH, shared with load | 0.101 | 1.235 | 9.056 | 25.590 | 46.383 | 4.856 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -0.885 | 0.026 | 0.146 | 0.843 | 4.076 | 0.274 |
| NTS over UDP | -2.271 | 0.007 | 0.051 | 0.147 | 24.126 | 1.216 |
| NTP over SSH, dedicated | -1.417 | 0.074 | 0.150 | 0.330 | 0.732 | 0.109 |
| NTP over SSH, shared with load | -25.798 | -0.009 | 1.032 | 4.075 | 10.248 | 1.833 |
| NTPv5 over UDP | -15.273 | 0.032 | 0.130 | 0.612 | 16.402 | 1.272 |
| NTPv5 over SSH, dedicated | -2.286 | 0.079 | 0.293 | 0.994 | 3.043 | 0.273 |
| NTPv5 over SSH, shared with load | -8.921 | 0.002 | 0.936 | 2.529 | 7.384 | 1.027 |
| NTP interleaved over UDP | -0.880 | 0.046 | 0.210 | 3.203 | 17.854 | 1.026 |
| NTP interleaved over SSH, dedicated | -7.764 | 0.083 | 0.296 | 0.779 | 8.792 | 0.608 |
| NTP interleaved over SSH, shared with load | -16.800 | -0.012 | 0.762 | 2.588 | 14.320 | 1.631 |
| NTPv5 interleaved over UDP | -2.349 | 0.041 | 0.236 | 1.187 | 12.456 | 0.741 |
| NTPv5 interleaved over SSH, dedicated | -6.069 | 0.077 | 0.231 | 0.520 | 2.073 | 0.343 |
| NTPv5 interleaved over SSH, shared with load | -23.078 | -0.006 | 1.849 | 4.999 | 8.331 | 2.520 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.028 | 0.155 | 0.887 | 4.076 | 0.272 |
| NTS over UDP | 0.000 | 0.018 | 0.071 | 0.897 | 24.126 | 1.213 |
| NTP over SSH, dedicated | 0.004 | 0.075 | 0.160 | 0.448 | 1.417 | 0.097 |
| NTP over SSH, shared with load | 0.000 | 0.215 | 2.153 | 6.607 | 25.798 | 1.737 |
| NTPv5 over UDP | 0.000 | 0.033 | 0.163 | 1.985 | 16.402 | 1.262 |
| NTPv5 over SSH, dedicated | 0.000 | 0.079 | 0.325 | 1.058 | 3.043 | 0.263 |
| NTPv5 over SSH, shared with load | 0.000 | 0.207 | 1.703 | 4.273 | 8.921 | 0.912 |
| NTP interleaved over UDP | 0.001 | 0.047 | 0.217 | 3.203 | 17.854 | 1.025 |
| NTP interleaved over SSH, dedicated | 0.002 | 0.084 | 0.356 | 1.089 | 8.792 | 0.596 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.076 | 1.523 | 7.479 | 16.800 | 1.566 |
| NTPv5 interleaved over UDP | 0.000 | 0.042 | 0.280 | 1.297 | 12.456 | 0.738 |
| NTPv5 interleaved over SSH, dedicated | 0.001 | 0.077 | 0.262 | 0.811 | 6.069 | 0.329 |
| NTPv5 interleaved over SSH, shared with load | 0.001 | 0.328 | 4.055 | 12.644 | 23.078 | 2.358 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.015 | 0.030 | 0.039 | 0.047 | 0.010 |
| NTS over UDP | 0.000 | 0.011 | 0.021 | 0.026 | 0.026 | 0.006 |
| NTP over SSH, dedicated | 0.013 | 0.069 | 0.089 | 0.110 | 0.127 | 0.015 |
| NTP over SSH, shared with load | 0.000 | 0.017 | 0.100 | 0.194 | 0.243 | 0.038 |
| NTPv5 over UDP | 0.000 | 0.020 | 0.037 | 0.044 | 0.047 | 0.009 |
| NTPv5 over SSH, dedicated | 0.000 | 0.071 | 0.083 | 0.088 | 0.088 | 0.013 |
| NTPv5 over SSH, shared with load | 0.000 | 0.021 | 0.139 | 0.350 | 0.407 | 0.069 |
| NTP interleaved over UDP | 0.002 | 0.031 | 0.044 | 0.052 | 0.056 | 0.009 |
| NTP interleaved over SSH, dedicated | 0.017 | 0.070 | 0.088 | 0.095 | 0.095 | 0.015 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.017 | 0.054 | 0.157 | 0.491 | 0.036 |
| NTPv5 interleaved over UDP | 0.000 | 0.028 | 0.040 | 0.045 | 0.048 | 0.009 |
| NTPv5 interleaved over SSH, dedicated | 0.033 | 0.068 | 0.079 | 0.084 | 0.089 | 0.013 |
| NTPv5 interleaved over SSH, shared with load | 0.001 | 0.025 | 0.351 | 0.379 | 0.542 | 0.101 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 83837 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 76803 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 106441 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 77919 messages of 4000 octets answered in the other channel meanwhile

