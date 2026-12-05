# NTP over SSH against UDP, loopback, 2026-12-05 03:28 UTC

Microsoft Windows NT 10.0.26300.0, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.052 | 0.115 | 0.328 | 1.722 | 26.796 | 1.476 |
| NTS over UDP | 0.079 | 0.156 | 0.344 | 2.104 | 15.703 | 1.067 |
| NTP over SSH, dedicated | 0.208 | 0.321 | 0.572 | 2.171 | 45.736 | 2.319 |
| NTP over SSH, shared with load | 0.099 | 0.335 | 2.364 | 10.626 | 67.649 | 3.822 |
| NTPv5 over UDP | 0.058 | 0.159 | 0.349 | 3.595 | 37.101 | 2.224 |
| NTPv5 over SSH, dedicated | 0.001 | 0.168 | 0.459 | 1.070 | 4.183 | 0.280 |
| NTPv5 over SSH, shared with load | 0.004 | 0.185 | 1.442 | 3.344 | 10.902 | 0.806 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -0.381 | 0.007 | 0.078 | 0.343 | 13.262 | 0.731 |
| NTS over UDP | -5.125 | 0.007 | 0.055 | 0.411 | 7.614 | 0.529 |
| NTP over SSH, dedicated | -0.856 | 0.081 | 0.146 | 0.925 | 21.644 | 1.103 |
| NTP over SSH, shared with load | -33.381 | -0.003 | 0.401 | 1.209 | 7.732 | 1.899 |
| NTPv5 over UDP | -8.930 | 0.023 | 0.090 | 1.341 | 18.411 | 1.074 |
| NTPv5 over SSH, dedicated | -2.920 | -0.003 | 0.037 | 0.252 | 1.840 | 0.204 |
| NTPv5 over SSH, shared with load | -1.370 | -0.045 | 0.202 | 0.654 | 4.198 | 0.319 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.010 | 0.089 | 0.387 | 13.262 | 0.731 |
| NTS over UDP | 0.000 | 0.012 | 0.082 | 0.918 | 7.614 | 0.524 |
| NTP over SSH, dedicated | 0.003 | 0.081 | 0.148 | 0.925 | 21.644 | 1.103 |
| NTP over SSH, shared with load | 0.000 | 0.057 | 0.792 | 5.008 | 33.381 | 1.873 |
| NTPv5 over UDP | 0.000 | 0.025 | 0.102 | 1.539 | 18.411 | 1.069 |
| NTPv5 over SSH, dedicated | 0.000 | 0.010 | 0.142 | 0.547 | 2.920 | 0.200 |
| NTPv5 over SSH, shared with load | 0.000 | 0.056 | 0.587 | 1.211 | 4.198 | 0.293 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.002 | 0.014 | 0.020 | 0.031 | 0.005 |
| NTS over UDP | 0.000 | 0.007 | 0.018 | 0.042 | 0.042 | 0.007 |
| NTP over SSH, dedicated | 0.003 | 0.072 | 0.087 | 0.121 | 0.121 | 0.017 |
| NTP over SSH, shared with load | 0.000 | 0.013 | 0.055 | 0.081 | 0.110 | 0.018 |
| NTPv5 over UDP | 0.000 | 0.013 | 0.028 | 0.036 | 0.038 | 0.009 |
| NTPv5 over SSH, dedicated | 0.000 | 0.008 | 0.543 | 2.920 | 2.920 | 0.439 |
| NTPv5 over SSH, shared with load | 0.004 | 0.030 | 0.107 | 0.142 | 0.142 | 0.028 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; 120630 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 10, of them 71 of the clock filter's 393 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 26, of them 102 of the clock filter's 393 picks; 137326 messages of 4000 octets answered in the other channel meanwhile
