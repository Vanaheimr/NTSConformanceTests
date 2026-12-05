# NTP over SSH against UDP, loopback, 2026-12-05 07:25 UTC

Unix 6.18.58.1, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.063 | 0.143 | 0.289 | 0.376 | 0.574 | 0.065 |
| NTS over UDP | 0.102 | 0.151 | 0.238 | 0.335 | 0.393 | 0.044 |
| NTP over SSH, dedicated | 0.288 | 0.464 | 0.692 | 0.955 | 1.120 | 0.123 |
| NTP over SSH, shared with load | 0.196 | 0.508 | 1.376 | 1.717 | 2.529 | 0.322 |
| NTPv5 over UDP | 0.066 | 0.127 | 0.221 | 0.277 | 0.356 | 0.041 |
| NTPv5 over SSH, dedicated | 0.126 | 0.332 | 0.494 | 0.564 | 2.377 | 0.160 |
| NTPv5 over SSH, shared with load | 0.176 | 0.498 | 0.918 | 1.583 | 2.896 | 0.268 |
| NTP interleaved over UDP | 0.036 | 0.137 | 0.212 | 0.264 | 0.620 | 0.045 |
| NTP interleaved over SSH, dedicated | 0.160 | 0.401 | 0.573 | 0.662 | 2.624 | 0.148 |
| NTP interleaved over SSH, shared with load | 0.200 | 0.529 | 1.544 | 2.091 | 3.779 | 0.409 |
| NTPv5 interleaved over UDP | 0.032 | 0.129 | 0.191 | 0.292 | 0.379 | 0.038 |
| NTPv5 interleaved over SSH, dedicated | 0.136 | 0.324 | 0.465 | 0.515 | 0.560 | 0.072 |
| NTPv5 interleaved over SSH, shared with load | 0.216 | 0.504 | 1.061 | 1.822 | 2.605 | 0.298 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -0.112 | -0.000 | 0.029 | 0.084 | 0.200 | 0.025 |
| NTS over UDP | -0.128 | -0.013 | 0.009 | 0.024 | 0.045 | 0.019 |
| NTP over SSH, dedicated | -0.159 | 0.066 | 0.112 | 0.150 | 0.183 | 0.034 |
| NTP over SSH, shared with load | -0.620 | -0.013 | 0.194 | 0.567 | 0.959 | 0.164 |
| NTPv5 over UDP | -0.068 | -0.005 | 0.015 | 0.027 | 0.114 | 0.016 |
| NTPv5 over SSH, dedicated | -0.975 | 0.038 | 0.065 | 0.087 | 0.999 | 0.074 |
| NTPv5 over SSH, shared with load | -0.640 | -0.029 | 0.141 | 0.580 | 0.676 | 0.147 |
| NTP interleaved over UDP | -0.077 | 0.001 | 0.021 | 0.056 | 0.217 | 0.019 |
| NTP interleaved over SSH, dedicated | -1.030 | 0.046 | 0.082 | 0.105 | 0.250 | 0.062 |
| NTP interleaved over SSH, shared with load | -1.155 | -0.019 | 0.234 | 0.607 | 1.587 | 0.213 |
| NTPv5 interleaved over UDP | -0.073 | -0.005 | 0.015 | 0.045 | 0.117 | 0.015 |
| NTPv5 interleaved over SSH, dedicated | -0.023 | 0.041 | 0.062 | 0.077 | 0.090 | 0.022 |
| NTPv5 interleaved over SSH, shared with load | -0.773 | -0.015 | 0.148 | 0.481 | 0.904 | 0.140 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.008 | 0.046 | 0.104 | 0.200 | 0.021 |
| NTS over UDP | 0.000 | 0.014 | 0.040 | 0.088 | 0.128 | 0.017 |
| NTP over SSH, dedicated | 0.001 | 0.066 | 0.113 | 0.152 | 0.183 | 0.032 |
| NTP over SSH, shared with load | 0.000 | 0.056 | 0.381 | 0.607 | 0.959 | 0.132 |
| NTPv5 over UDP | 0.000 | 0.007 | 0.032 | 0.059 | 0.114 | 0.012 |
| NTPv5 over SSH, dedicated | 0.000 | 0.039 | 0.066 | 0.094 | 0.999 | 0.070 |
| NTPv5 over SSH, shared with load | 0.000 | 0.059 | 0.304 | 0.595 | 0.676 | 0.117 |
| NTP interleaved over UDP | 0.000 | 0.007 | 0.035 | 0.061 | 0.217 | 0.016 |
| NTP interleaved over SSH, dedicated | 0.000 | 0.047 | 0.084 | 0.106 | 1.030 | 0.057 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.070 | 0.501 | 0.811 | 1.587 | 0.177 |
| NTPv5 interleaved over UDP | 0.000 | 0.007 | 0.027 | 0.060 | 0.117 | 0.012 |
| NTPv5 interleaved over SSH, dedicated | 0.000 | 0.041 | 0.062 | 0.077 | 0.090 | 0.021 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.052 | 0.240 | 0.615 | 0.904 | 0.113 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.006 | 0.015 | 0.019 | 0.021 | 0.004 |
| NTS over UDP | 0.001 | 0.012 | 0.024 | 0.028 | 0.037 | 0.007 |
| NTP over SSH, dedicated | 0.032 | 0.070 | 0.098 | 0.132 | 0.142 | 0.016 |
| NTP over SSH, shared with load | 0.000 | 0.028 | 0.073 | 0.109 | 0.120 | 0.025 |
| NTPv5 over UDP | 0.000 | 0.005 | 0.012 | 0.016 | 0.016 | 0.003 |
| NTPv5 over SSH, dedicated | 0.004 | 0.045 | 0.055 | 0.058 | 0.063 | 0.013 |
| NTPv5 over SSH, shared with load | 0.000 | 0.027 | 0.101 | 0.119 | 0.153 | 0.031 |
| NTP interleaved over UDP | 0.000 | 0.005 | 0.015 | 0.024 | 0.024 | 0.005 |
| NTP interleaved over SSH, dedicated | 0.001 | 0.055 | 0.068 | 0.073 | 0.081 | 0.010 |
| NTP interleaved over SSH, shared with load | 0.001 | 0.047 | 0.090 | 0.113 | 0.150 | 0.029 |
| NTPv5 interleaved over UDP | 0.000 | 0.005 | 0.011 | 0.018 | 0.018 | 0.003 |
| NTPv5 interleaved over SSH, dedicated | 0.001 | 0.049 | 0.057 | 0.058 | 0.063 | 0.008 |
| NTPv5 interleaved over SSH, shared with load | 0.001 | 0.040 | 0.105 | 0.116 | 0.148 | 0.031 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 71685 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 75309 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 69329 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 71287 messages of 4000 octets answered in the other channel meanwhile
