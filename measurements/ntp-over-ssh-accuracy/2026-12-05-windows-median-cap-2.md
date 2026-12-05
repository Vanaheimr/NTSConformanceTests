# NTP over SSH against UDP, loopback, 2026-12-05 07:18 UTC

Microsoft Windows NT 10.0.26300.0, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.058 | 0.130 | 0.333 | 0.961 | 8.646 | 0.475 |
| NTS over UDP | 0.061 | 0.139 | 0.531 | 1.460 | 5.632 | 0.419 |
| NTP over SSH, dedicated | 0.220 | 0.330 | 0.595 | 1.240 | 9.219 | 0.577 |
| NTP over SSH, shared with load | 0.085 | 0.221 | 0.618 | 1.711 | 3.133 | 0.318 |
| NTPv5 over UDP | 0.034 | 0.102 | 0.206 | 0.445 | 1.572 | 0.120 |
| NTPv5 over SSH, dedicated | 0.104 | 0.291 | 0.400 | 0.697 | 1.768 | 0.112 |
| NTPv5 over SSH, shared with load | 0.117 | 0.535 | 3.477 | 13.282 | 32.315 | 2.704 |
| NTP interleaved over UDP | 0.041 | 0.102 | 0.210 | 0.368 | 15.550 | 0.787 |
| NTP interleaved over SSH, dedicated | 0.092 | 0.283 | 0.397 | 0.509 | 1.388 | 0.082 |
| NTP interleaved over SSH, shared with load | 0.087 | 0.206 | 0.374 | 1.133 | 3.619 | 0.247 |
| NTPv5 interleaved over UDP | 0.034 | 0.105 | 0.185 | 0.252 | 0.323 | 0.042 |
| NTPv5 interleaved over SSH, dedicated | 0.095 | 0.306 | 0.423 | 0.650 | 2.162 | 0.144 |
| NTPv5 interleaved over SSH, shared with load | 0.111 | 0.216 | 0.557 | 1.160 | 2.930 | 0.216 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -0.094 | -0.005 | 0.050 | 0.382 | 4.170 | 0.232 |
| NTS over UDP | -0.502 | -0.010 | 0.096 | 0.452 | 2.327 | 0.180 |
| NTP over SSH, dedicated | -1.146 | 0.060 | 0.123 | 0.260 | 4.089 | 0.264 |
| NTP over SSH, shared with load | -0.817 | -0.003 | 0.083 | 0.548 | 1.404 | 0.148 |
| NTPv5 over UDP | -0.725 | -0.007 | 0.027 | 0.096 | 0.573 | 0.058 |
| NTPv5 over SSH, dedicated | -0.681 | 0.051 | 0.080 | 0.152 | 0.356 | 0.049 |
| NTPv5 over SSH, shared with load | -5.622 | -0.014 | 0.608 | 5.597 | 15.901 | 1.325 |
| NTP interleaved over UDP | -0.126 | -0.000 | 0.037 | 0.103 | 7.627 | 0.389 |
| NTP interleaved over SSH, dedicated | -0.494 | 0.056 | 0.083 | 0.095 | 0.168 | 0.036 |
| NTP interleaved over SSH, shared with load | -1.189 | 0.001 | 0.059 | 0.346 | 1.589 | 0.122 |
| NTPv5 interleaved over UDP | -0.099 | -0.010 | 0.017 | 0.040 | 0.088 | 0.021 |
| NTPv5 interleaved over SSH, dedicated | -0.859 | 0.060 | 0.093 | 0.150 | 0.389 | 0.071 |
| NTPv5 interleaved over SSH, shared with load | -1.332 | -0.001 | 0.063 | 0.452 | 0.533 | 0.105 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.013 | 0.067 | 0.382 | 4.170 | 0.229 |
| NTS over UDP | 0.000 | 0.015 | 0.131 | 0.506 | 2.327 | 0.173 |
| NTP over SSH, dedicated | 0.002 | 0.060 | 0.124 | 0.341 | 4.089 | 0.262 |
| NTP over SSH, shared with load | 0.000 | 0.021 | 0.198 | 0.688 | 1.404 | 0.138 |
| NTPv5 over UDP | 0.000 | 0.011 | 0.049 | 0.175 | 0.725 | 0.054 |
| NTPv5 over SSH, dedicated | 0.000 | 0.051 | 0.082 | 0.165 | 0.681 | 0.045 |
| NTPv5 over SSH, shared with load | 0.000 | 0.110 | 1.251 | 5.648 | 15.901 | 1.260 |
| NTP interleaved over UDP | 0.000 | 0.010 | 0.047 | 0.127 | 7.627 | 0.387 |
| NTP interleaved over SSH, dedicated | 0.000 | 0.056 | 0.084 | 0.099 | 0.494 | 0.032 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.017 | 0.083 | 0.436 | 1.589 | 0.116 |
| NTPv5 interleaved over UDP | 0.000 | 0.012 | 0.045 | 0.069 | 0.099 | 0.016 |
| NTPv5 interleaved over SSH, dedicated | 0.002 | 0.060 | 0.100 | 0.188 | 0.859 | 0.063 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.018 | 0.122 | 0.457 | 1.332 | 0.098 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.005 | 0.016 | 0.025 | 0.034 | 0.005 |
| NTS over UDP | 0.002 | 0.011 | 0.024 | 0.026 | 0.037 | 0.006 |
| NTP over SSH, dedicated | 0.012 | 0.059 | 0.083 | 0.123 | 0.129 | 0.019 |
| NTP over SSH, shared with load | 0.000 | 0.008 | 0.030 | 0.041 | 0.054 | 0.010 |
| NTPv5 over UDP | 0.000 | 0.006 | 0.013 | 0.018 | 0.019 | 0.004 |
| NTPv5 over SSH, dedicated | 0.003 | 0.053 | 0.070 | 0.074 | 0.079 | 0.016 |
| NTPv5 over SSH, shared with load | 0.000 | 0.016 | 0.330 | 0.347 | 0.375 | 0.078 |
| NTP interleaved over UDP | 0.000 | 0.004 | 0.018 | 0.027 | 0.053 | 0.007 |
| NTP interleaved over SSH, dedicated | 0.001 | 0.049 | 0.073 | 0.084 | 0.087 | 0.016 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.008 | 0.030 | 0.036 | 0.044 | 0.010 |
| NTPv5 interleaved over UDP | 0.000 | 0.005 | 0.013 | 0.014 | 0.015 | 0.004 |
| NTPv5 interleaved over SSH, dedicated | 0.002 | 0.060 | 0.079 | 0.087 | 0.087 | 0.018 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.009 | 0.029 | 0.032 | 0.063 | 0.009 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 171668 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 106652 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 1, of them 2 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 189753 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 2, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 174733 messages of 4000 octets answered in the other channel meanwhile
