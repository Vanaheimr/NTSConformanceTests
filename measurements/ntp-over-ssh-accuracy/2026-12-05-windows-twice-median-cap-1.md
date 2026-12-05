# NTP over SSH against UDP, loopback, 2026-12-05 06:56 UTC

Microsoft Windows NT 10.0.26300.0, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -0.005 | 0.096 | 0.382 | 1.361 | 32.775 | 1.815 |
| NTS over UDP | 0.016 | 0.117 | 0.218 | 0.470 | 4.809 | 0.248 |
| NTP over SSH, dedicated | 0.202 | 0.323 | 0.627 | 1.452 | 2.147 | 0.213 |
| NTP over SSH, shared with load | 0.111 | 0.356 | 2.213 | 3.894 | 26.711 | 1.520 |
| NTPv5 over UDP | 0.003 | 0.097 | 0.170 | 1.922 | 17.716 | 1.030 |
| NTPv5 over SSH, dedicated | 0.126 | 0.328 | 0.473 | 0.637 | 2.436 | 0.156 |
| NTPv5 over SSH, shared with load | 0.103 | 0.264 | 1.522 | 3.611 | 6.191 | 0.681 |
| NTP interleaved over UDP | 0.001 | 0.091 | 0.200 | 0.688 | 15.322 | 0.771 |
| NTP interleaved over SSH, dedicated | 0.069 | 0.321 | 0.536 | 0.848 | 2.130 | 0.156 |
| NTP interleaved over SSH, shared with load | 0.102 | 0.231 | 0.663 | 1.444 | 2.261 | 0.239 |
| NTPv5 interleaved over UDP | 0.016 | 0.091 | 0.178 | 0.396 | 5.868 | 0.345 |
| NTPv5 interleaved over SSH, dedicated | 0.072 | 0.318 | 0.484 | 0.944 | 2.055 | 0.151 |
| NTPv5 interleaved over SSH, shared with load | 0.112 | 0.283 | 1.991 | 3.192 | 6.115 | 0.694 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -7.667 | -0.005 | 0.010 | 0.253 | 2.114 | 0.407 |
| NTS over UDP | -2.378 | -0.018 | -0.003 | 0.036 | 0.089 | 0.121 |
| NTP over SSH, dedicated | -0.879 | 0.062 | 0.122 | 0.232 | 0.753 | 0.081 |
| NTP over SSH, shared with load | -3.327 | 0.000 | 0.459 | 0.940 | 13.082 | 0.748 |
| NTPv5 over UDP | -2.883 | -0.009 | 0.002 | 0.385 | 8.528 | 0.461 |
| NTPv5 over SSH, dedicated | -0.069 | 0.061 | 0.105 | 0.208 | 0.930 | 0.060 |
| NTPv5 over SSH, shared with load | -2.977 | -0.003 | 0.318 | 0.814 | 2.443 | 0.310 |
| NTP interleaved over UDP | -7.500 | -0.004 | 0.009 | 0.193 | 0.796 | 0.380 |
| NTP interleaved over SSH, dedicated | -0.229 | 0.063 | 0.119 | 0.254 | 0.917 | 0.071 |
| NTP interleaved over SSH, shared with load | -0.864 | 0.000 | 0.070 | 0.231 | 0.651 | 0.112 |
| NTPv5 interleaved over UDP | -0.433 | -0.008 | 0.004 | 0.052 | 2.645 | 0.162 |
| NTPv5 interleaved over SSH, dedicated | -0.744 | 0.064 | 0.103 | 0.272 | 0.601 | 0.065 |
| NTPv5 interleaved over SSH, shared with load | -1.633 | -0.006 | 0.397 | 0.977 | 2.370 | 0.321 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.006 | 0.128 | 0.625 | 7.667 | 0.405 |
| NTS over UDP | 0.001 | 0.019 | 0.061 | 0.175 | 2.378 | 0.120 |
| NTP over SSH, dedicated | 0.000 | 0.063 | 0.125 | 0.282 | 0.879 | 0.074 |
| NTP over SSH, shared with load | 0.000 | 0.060 | 0.789 | 1.471 | 13.082 | 0.716 |
| NTPv5 over UDP | 0.000 | 0.010 | 0.050 | 0.829 | 8.528 | 0.458 |
| NTPv5 over SSH, dedicated | 0.000 | 0.061 | 0.105 | 0.208 | 0.930 | 0.059 |
| NTPv5 over SSH, shared with load | 0.000 | 0.033 | 0.485 | 1.337 | 2.977 | 0.284 |
| NTP interleaved over UDP | 0.000 | 0.007 | 0.057 | 0.256 | 7.500 | 0.379 |
| NTP interleaved over SSH, dedicated | 0.000 | 0.063 | 0.130 | 0.254 | 0.917 | 0.069 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.022 | 0.201 | 0.594 | 0.864 | 0.101 |
| NTPv5 interleaved over UDP | 0.000 | 0.010 | 0.049 | 0.204 | 2.645 | 0.159 |
| NTPv5 interleaved over SSH, dedicated | 0.000 | 0.064 | 0.103 | 0.299 | 0.744 | 0.060 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.042 | 0.717 | 1.480 | 2.370 | 0.285 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.004 | 0.099 | 0.230 | 0.230 | 0.046 |
| NTS over UDP | 0.001 | 0.011 | 0.087 | 0.175 | 0.175 | 0.033 |
| NTP over SSH, dedicated | 0.000 | 0.064 | 0.088 | 0.109 | 0.109 | 0.019 |
| NTP over SSH, shared with load | 0.000 | 0.008 | 0.045 | 0.175 | 0.213 | 0.027 |
| NTPv5 over UDP | 0.000 | 0.005 | 0.034 | 0.102 | 0.102 | 0.017 |
| NTPv5 over SSH, dedicated | 0.007 | 0.059 | 0.081 | 0.085 | 0.090 | 0.017 |
| NTPv5 over SSH, shared with load | 0.000 | 0.010 | 0.048 | 0.330 | 0.392 | 0.058 |
| NTP interleaved over UDP | 0.000 | 0.003 | 0.037 | 0.202 | 0.202 | 0.029 |
| NTP interleaved over SSH, dedicated | 0.000 | 0.062 | 0.082 | 0.087 | 0.092 | 0.016 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.012 | 0.035 | 0.046 | 0.059 | 0.010 |
| NTPv5 interleaved over UDP | 0.000 | 0.003 | 0.060 | 0.120 | 0.120 | 0.024 |
| NTPv5 interleaved over SSH, dedicated | 0.007 | 0.060 | 0.080 | 0.091 | 0.104 | 0.016 |
| NTPv5 interleaved over SSH, shared with load | 0.001 | 0.012 | 0.042 | 0.060 | 0.109 | 0.014 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 5, of them 35 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 6, of them 36 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 114600 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 8, of them 32 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 137201 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 7, of them 22 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 160499 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 9, of them 35 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 135018 messages of 4000 octets answered in the other channel meanwhile
