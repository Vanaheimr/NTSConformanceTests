# NTP over SSH against UDP, loopback, 2026-12-05 03:29 UTC

Microsoft Windows NT 10.0.26300.0, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.054 | 0.143 | 0.568 | 2.436 | 15.841 | 1.078 |
| NTS over UDP | 0.067 | 0.181 | 0.507 | 1.816 | 11.843 | 0.716 |
| NTP over SSH, dedicated | 0.169 | 0.345 | 1.040 | 11.018 | 31.690 | 2.066 |
| NTP over SSH, shared with load | 0.095 | 0.788 | 6.220 | 14.102 | 92.022 | 5.279 |
| NTPv5 over UDP | 0.055 | 0.153 | 0.497 | 3.199 | 10.177 | 0.830 |
| NTPv5 over SSH, dedicated | 0.000 | 0.166 | 0.304 | 0.727 | 1.594 | 0.130 |
| NTPv5 over SSH, shared with load | 0.007 | 0.369 | 2.850 | 6.208 | 15.062 | 1.294 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -3.105 | 0.002 | 0.109 | 0.583 | 5.076 | 0.318 |
| NTS over UDP | -5.755 | 0.011 | 0.081 | 0.234 | 3.301 | 0.350 |
| NTP over SSH, dedicated | -5.274 | 0.080 | 0.233 | 1.090 | 15.583 | 0.942 |
| NTP over SSH, shared with load | -14.568 | -0.003 | 1.242 | 4.246 | 41.768 | 2.454 |
| NTPv5 over UDP | -4.468 | 0.019 | 0.076 | 1.053 | 1.934 | 0.389 |
| NTPv5 over SSH, dedicated | -0.511 | -0.009 | 0.014 | 0.093 | 0.646 | 0.058 |
| NTPv5 over SSH, shared with load | -7.489 | -0.047 | 0.459 | 1.547 | 3.895 | 0.625 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.016 | 0.153 | 0.794 | 5.076 | 0.312 |
| NTS over UDP | 0.000 | 0.018 | 0.111 | 0.769 | 5.755 | 0.345 |
| NTP over SSH, dedicated | 0.001 | 0.081 | 0.295 | 2.365 | 15.583 | 0.932 |
| NTP over SSH, shared with load | 0.000 | 0.185 | 2.260 | 5.605 | 41.768 | 2.366 |
| NTPv5 over UDP | 0.000 | 0.022 | 0.154 | 1.423 | 4.468 | 0.380 |
| NTPv5 over SSH, dedicated | 0.000 | 0.012 | 0.067 | 0.211 | 0.646 | 0.054 |
| NTPv5 over SSH, shared with load | 0.001 | 0.093 | 0.925 | 2.554 | 7.489 | 0.566 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.005 | 0.018 | 0.027 | 0.043 | 0.006 |
| NTS over UDP | 0.000 | 0.010 | 0.020 | 0.024 | 0.033 | 0.006 |
| NTP over SSH, dedicated | 0.001 | 0.074 | 0.106 | 0.121 | 0.124 | 0.015 |
| NTP over SSH, shared with load | 0.000 | 0.017 | 0.127 | 0.225 | 0.489 | 0.055 |
| NTPv5 over UDP | 0.001 | 0.010 | 0.030 | 0.035 | 0.036 | 0.008 |
| NTPv5 over SSH, dedicated | 0.000 | 0.005 | 0.028 | 0.511 | 0.511 | 0.072 |
| NTPv5 over SSH, shared with load | 0.006 | 0.040 | 0.284 | 1.287 | 1.287 | 0.233 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; 75463 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 1, of them 8 of the clock filter's 393 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 27, of them 104 of the clock filter's 393 picks; 103785 messages of 4000 octets answered in the other channel meanwhile
