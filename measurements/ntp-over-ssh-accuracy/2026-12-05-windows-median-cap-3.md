# NTP over SSH against UDP, loopback, 2026-12-05 07:21 UTC

Microsoft Windows NT 10.0.26300.0, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.057 | 0.110 | 0.331 | 0.545 | 2.548 | 0.161 |
| NTS over UDP | 0.064 | 0.122 | 0.210 | 0.471 | 9.391 | 0.474 |
| NTP over SSH, dedicated | 0.163 | 0.310 | 0.503 | 0.725 | 0.896 | 0.093 |
| NTP over SSH, shared with load | 0.103 | 0.231 | 0.876 | 1.908 | 7.040 | 0.533 |
| NTPv5 over UDP | 0.053 | 0.111 | 0.192 | 0.244 | 0.591 | 0.049 |
| NTPv5 over SSH, dedicated | 0.068 | 0.298 | 0.412 | 0.496 | 1.477 | 0.084 |
| NTPv5 over SSH, shared with load | 0.092 | 0.230 | 1.319 | 2.418 | 14.098 | 0.805 |
| NTP interleaved over UDP | 0.042 | 0.107 | 0.214 | 0.425 | 1.251 | 0.088 |
| NTP interleaved over SSH, dedicated | 0.079 | 0.304 | 0.434 | 0.570 | 0.765 | 0.073 |
| NTP interleaved over SSH, shared with load | 0.088 | 0.290 | 1.750 | 6.269 | 21.690 | 1.883 |
| NTPv5 interleaved over UDP | 0.043 | 0.087 | 0.254 | 0.831 | 10.288 | 0.606 |
| NTPv5 interleaved over SSH, dedicated | 0.091 | 0.325 | 0.576 | 1.819 | 13.415 | 0.715 |
| NTPv5 interleaved over SSH, shared with load | 0.103 | 0.308 | 1.514 | 3.567 | 9.379 | 0.771 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -0.268 | -0.000 | 0.059 | 0.158 | 1.076 | 0.072 |
| NTS over UDP | -4.448 | -0.013 | 0.016 | 0.113 | 0.722 | 0.227 |
| NTP over SSH, dedicated | -0.058 | 0.062 | 0.095 | 0.124 | 0.273 | 0.032 |
| NTP over SSH, shared with load | -2.777 | -0.003 | 0.102 | 0.472 | 2.748 | 0.240 |
| NTPv5 over UDP | -0.138 | -0.013 | 0.017 | 0.031 | 0.237 | 0.025 |
| NTPv5 over SSH, dedicated | -0.513 | 0.052 | 0.082 | 0.102 | 0.114 | 0.037 |
| NTPv5 over SSH, shared with load | -1.378 | -0.004 | 0.185 | 0.727 | 6.500 | 0.380 |
| NTP interleaved over UDP | -0.145 | -0.002 | 0.032 | 0.099 | 0.581 | 0.039 |
| NTP interleaved over SSH, dedicated | -0.105 | 0.060 | 0.100 | 0.150 | 0.176 | 0.032 |
| NTP interleaved over SSH, shared with load | -10.720 | -0.004 | 0.386 | 0.734 | 1.279 | 0.939 |
| NTPv5 interleaved over UDP | -3.490 | 0.002 | 0.062 | 0.302 | 2.671 | 0.236 |
| NTPv5 interleaved over SSH, dedicated | -6.455 | 0.073 | 0.135 | 0.298 | 1.854 | 0.351 |
| NTPv5 interleaved over SSH, shared with load | -4.435 | -0.003 | 0.343 | 0.774 | 2.491 | 0.372 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.007 | 0.090 | 0.189 | 1.076 | 0.068 |
| NTS over UDP | 0.000 | 0.015 | 0.056 | 0.144 | 4.448 | 0.226 |
| NTP over SSH, dedicated | 0.000 | 0.062 | 0.095 | 0.124 | 0.273 | 0.030 |
| NTP over SSH, shared with load | 0.000 | 0.026 | 0.290 | 0.734 | 2.777 | 0.229 |
| NTPv5 over UDP | 0.000 | 0.015 | 0.047 | 0.060 | 0.237 | 0.020 |
| NTPv5 over SSH, dedicated | 0.001 | 0.052 | 0.083 | 0.105 | 0.513 | 0.032 |
| NTPv5 over SSH, shared with load | 0.000 | 0.023 | 0.485 | 1.027 | 6.500 | 0.367 |
| NTP interleaved over UDP | 0.000 | 0.011 | 0.046 | 0.124 | 0.581 | 0.034 |
| NTP interleaved over SSH, dedicated | 0.000 | 0.060 | 0.101 | 0.150 | 0.176 | 0.027 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.041 | 0.584 | 2.876 | 10.720 | 0.918 |
| NTPv5 interleaved over UDP | 0.000 | 0.005 | 0.070 | 0.349 | 3.490 | 0.234 |
| NTPv5 interleaved over SSH, dedicated | 0.002 | 0.073 | 0.154 | 0.646 | 6.455 | 0.341 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.043 | 0.613 | 1.555 | 4.435 | 0.342 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.003 | 0.011 | 0.021 | 0.022 | 0.004 |
| NTS over UDP | 0.001 | 0.011 | 0.018 | 0.020 | 0.023 | 0.005 |
| NTP over SSH, dedicated | 0.001 | 0.056 | 0.079 | 0.093 | 0.095 | 0.018 |
| NTP over SSH, shared with load | 0.000 | 0.011 | 0.040 | 0.059 | 0.059 | 0.012 |
| NTPv5 over UDP | 0.000 | 0.005 | 0.014 | 0.016 | 0.019 | 0.005 |
| NTPv5 over SSH, dedicated | 0.002 | 0.048 | 0.068 | 0.079 | 0.079 | 0.016 |
| NTPv5 over SSH, shared with load | 0.000 | 0.008 | 0.031 | 0.044 | 0.072 | 0.010 |
| NTP interleaved over UDP | 0.000 | 0.003 | 0.014 | 0.024 | 0.057 | 0.006 |
| NTP interleaved over SSH, dedicated | 0.000 | 0.057 | 0.074 | 0.078 | 0.085 | 0.016 |
| NTP interleaved over SSH, shared with load | 0.001 | 0.011 | 0.051 | 0.078 | 0.143 | 0.020 |
| NTPv5 interleaved over UDP | 0.000 | 0.002 | 0.017 | 0.021 | 0.026 | 0.005 |
| NTPv5 interleaved over SSH, dedicated | 0.005 | 0.067 | 0.082 | 0.085 | 0.088 | 0.014 |
| NTPv5 interleaved over SSH, shared with load | 0.001 | 0.013 | 0.046 | 0.052 | 0.090 | 0.015 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 1, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 158546 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 153396 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 1, of them 1 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 132256 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 132252 messages of 4000 octets answered in the other channel meanwhile
