# NTP over SSH against UDP, loopback, 2026-12-05 07:16 UTC

Microsoft Windows NT 10.0.26300.0, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.055 | 0.125 | 0.235 | 0.331 | 0.458 | 0.057 |
| NTS over UDP | 0.069 | 0.129 | 0.253 | 0.593 | 2.588 | 0.146 |
| NTP over SSH, dedicated | 0.201 | 0.335 | 0.731 | 1.291 | 36.404 | 1.818 |
| NTP over SSH, shared with load | 0.115 | 0.317 | 1.945 | 14.808 | 29.453 | 2.565 |
| NTPv5 over UDP | 0.046 | 0.100 | 0.250 | 0.571 | 7.010 | 0.387 |
| NTPv5 over SSH, dedicated | 0.108 | 0.325 | 0.472 | 0.634 | 5.283 | 0.264 |
| NTPv5 over SSH, shared with load | 0.109 | 0.221 | 0.453 | 1.001 | 1.494 | 0.153 |
| NTP interleaved over UDP | 0.030 | 0.091 | 0.226 | 0.742 | 15.703 | 0.810 |
| NTP interleaved over SSH, dedicated | 0.110 | 0.317 | 0.516 | 2.000 | 15.041 | 1.081 |
| NTP interleaved over SSH, shared with load | 0.105 | 0.474 | 2.456 | 6.666 | 17.839 | 1.351 |
| NTPv5 interleaved over UDP | 0.047 | 0.095 | 0.250 | 0.756 | 2.217 | 0.183 |
| NTPv5 interleaved over SSH, dedicated | 0.069 | 0.305 | 0.411 | 0.562 | 1.491 | 0.091 |
| NTPv5 interleaved over SSH, shared with load | 0.100 | 0.214 | 0.487 | 0.905 | 1.148 | 0.140 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -0.088 | -0.007 | 0.026 | 0.086 | 0.171 | 0.027 |
| NTS over UDP | -0.979 | -0.010 | 0.030 | 0.058 | 0.310 | 0.062 |
| NTP over SSH, dedicated | -0.277 | 0.069 | 0.134 | 0.275 | 14.323 | 0.720 |
| NTP over SSH, shared with load | -11.053 | -0.005 | 0.418 | 1.736 | 13.732 | 1.195 |
| NTPv5 over UDP | -0.607 | -0.001 | 0.049 | 0.172 | 3.291 | 0.182 |
| NTPv5 over SSH, dedicated | -0.449 | 0.059 | 0.096 | 0.162 | 2.176 | 0.114 |
| NTPv5 over SSH, shared with load | -0.536 | -0.001 | 0.091 | 0.361 | 0.589 | 0.076 |
| NTP interleaved over UDP | -7.814 | 0.002 | 0.044 | 0.165 | 1.782 | 0.405 |
| NTP interleaved over SSH, dedicated | -0.235 | 0.076 | 0.120 | 0.838 | 7.277 | 0.528 |
| NTP interleaved over SSH, shared with load | -3.106 | -0.004 | 0.639 | 1.699 | 5.868 | 0.567 |
| NTPv5 interleaved over UDP | -0.058 | 0.001 | 0.037 | 0.305 | 0.832 | 0.065 |
| NTPv5 interleaved over SSH, dedicated | -0.130 | 0.056 | 0.086 | 0.130 | 0.252 | 0.032 |
| NTPv5 interleaved over SSH, shared with load | -0.492 | -0.001 | 0.070 | 0.261 | 0.472 | 0.073 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.013 | 0.048 | 0.088 | 0.171 | 0.020 |
| NTS over UDP | 0.000 | 0.013 | 0.056 | 0.172 | 0.979 | 0.058 |
| NTP over SSH, dedicated | 0.003 | 0.070 | 0.144 | 0.278 | 14.323 | 0.720 |
| NTP over SSH, shared with load | 0.000 | 0.042 | 0.690 | 6.153 | 13.732 | 1.157 |
| NTPv5 over UDP | 0.000 | 0.006 | 0.059 | 0.197 | 3.291 | 0.180 |
| NTPv5 over SSH, dedicated | 0.001 | 0.060 | 0.098 | 0.169 | 2.176 | 0.112 |
| NTPv5 over SSH, shared with load | 0.000 | 0.021 | 0.124 | 0.393 | 0.589 | 0.065 |
| NTP interleaved over UDP | 0.000 | 0.006 | 0.054 | 0.303 | 7.814 | 0.403 |
| NTP interleaved over SSH, dedicated | 0.002 | 0.076 | 0.132 | 0.838 | 7.277 | 0.527 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.095 | 0.967 | 2.322 | 5.868 | 0.501 |
| NTPv5 interleaved over UDP | 0.000 | 0.005 | 0.052 | 0.305 | 0.832 | 0.063 |
| NTPv5 interleaved over SSH, dedicated | 0.000 | 0.057 | 0.087 | 0.130 | 0.252 | 0.028 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.019 | 0.122 | 0.382 | 0.492 | 0.063 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.005 | 0.015 | 0.018 | 0.032 | 0.005 |
| NTS over UDP | 0.000 | 0.009 | 0.021 | 0.030 | 0.030 | 0.006 |
| NTP over SSH, dedicated | 0.007 | 0.063 | 0.095 | 0.097 | 0.147 | 0.018 |
| NTP over SSH, shared with load | 0.001 | 0.015 | 0.060 | 0.102 | 0.204 | 0.022 |
| NTPv5 over UDP | 0.000 | 0.003 | 0.012 | 0.022 | 0.027 | 0.005 |
| NTPv5 over SSH, dedicated | 0.003 | 0.059 | 0.084 | 0.088 | 0.096 | 0.017 |
| NTPv5 over SSH, shared with load | 0.000 | 0.011 | 0.032 | 0.035 | 0.058 | 0.009 |
| NTP interleaved over UDP | 0.000 | 0.002 | 0.008 | 0.011 | 0.019 | 0.003 |
| NTP interleaved over SSH, dedicated | 0.002 | 0.070 | 0.084 | 0.089 | 0.091 | 0.015 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.013 | 0.145 | 0.190 | 0.231 | 0.046 |
| NTPv5 interleaved over UDP | 0.000 | 0.002 | 0.016 | 0.027 | 0.027 | 0.005 |
| NTPv5 interleaved over SSH, dedicated | 0.000 | 0.054 | 0.073 | 0.082 | 0.093 | 0.021 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.008 | 0.036 | 0.050 | 0.057 | 0.011 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 126099 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 181360 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 115568 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 186658 messages of 4000 octets answered in the other channel meanwhile
