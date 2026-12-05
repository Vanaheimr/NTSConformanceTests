# NTP over SSH against UDP, loopback, 2026-12-05 03:26 UTC

Microsoft Windows NT 10.0.26300.0, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.050 | 0.116 | 0.821 | 5.870 | 33.798 | 1.954 |
| NTS over UDP | 0.076 | 0.153 | 0.790 | 1.701 | 8.119 | 0.590 |
| NTP over SSH, dedicated | 0.191 | 0.335 | 1.629 | 6.723 | 38.858 | 2.203 |
| NTP over SSH, shared with load | 0.112 | 1.283 | 7.714 | 24.896 | 60.339 | 5.838 |
| NTPv5 over UDP | 0.057 | 0.139 | 0.538 | 3.925 | 13.186 | 0.874 |
| NTPv5 over SSH, dedicated | 0.003 | 0.166 | 0.533 | 3.501 | 44.311 | 2.368 |
| NTPv5 over SSH, shared with load | 0.013 | 1.263 | 5.913 | 12.053 | 24.646 | 2.370 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -3.536 | 0.009 | 0.197 | 1.701 | 16.714 | 0.955 |
| NTS over UDP | -3.932 | 0.009 | 0.179 | 0.561 | 3.382 | 0.288 |
| NTP over SSH, dedicated | -19.053 | 0.080 | 0.314 | 1.459 | 3.449 | 1.088 |
| NTP over SSH, shared with load | -30.005 | -0.026 | 1.022 | 3.804 | 18.956 | 2.984 |
| NTPv5 over UDP | -3.475 | 0.022 | 0.126 | 0.652 | 6.441 | 0.419 |
| NTPv5 over SSH, dedicated | -81.503 | 0.002 | 0.031 | 0.163 | 1.482 | 4.239 |
| NTPv5 over SSH, shared with load | -12.243 | -0.035 | 1.117 | 4.526 | 6.623 | 1.231 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.011 | 0.265 | 1.888 | 16.714 | 0.950 |
| NTS over UDP | 0.000 | 0.014 | 0.239 | 0.686 | 3.932 | 0.282 |
| NTP over SSH, dedicated | 0.003 | 0.082 | 0.528 | 2.665 | 19.053 | 1.065 |
| NTP over SSH, shared with load | 0.001 | 0.374 | 3.359 | 12.392 | 30.005 | 2.859 |
| NTPv5 over UDP | 0.000 | 0.023 | 0.173 | 1.018 | 6.441 | 0.413 |
| NTPv5 over SSH, dedicated | 0.000 | 0.007 | 0.182 | 1.796 | 81.503 | 4.236 |
| NTPv5 over SSH, shared with load | 0.003 | 0.376 | 2.374 | 5.419 | 12.243 | 1.068 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.003 | 0.015 | 0.021 | 0.035 | 0.005 |
| NTS over UDP | 0.000 | 0.005 | 0.016 | 0.022 | 0.040 | 0.005 |
| NTP over SSH, dedicated | 0.003 | 0.068 | 0.106 | 0.148 | 0.153 | 0.020 |
| NTP over SSH, shared with load | 0.001 | 0.037 | 0.241 | 0.375 | 0.470 | 0.086 |
| NTPv5 over UDP | 0.001 | 0.009 | 0.025 | 0.029 | 0.031 | 0.007 |
| NTPv5 over SSH, dedicated | 0.000 | 0.007 | 0.870 | 81.503 | 81.503 | 11.517 |
| NTPv5 over SSH, shared with load | 0.003 | 0.040 | 0.338 | 2.347 | 2.347 | 0.335 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; 71196 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 8, of them 49 of the clock filter's 393 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 6, of them 45 of the clock filter's 393 picks; 60036 messages of 4000 octets answered in the other channel meanwhile
