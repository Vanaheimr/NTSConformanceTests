# NTP over SSH against UDP, loopback, 2026-12-05 05:29 UTC

Unix 6.18.58.1, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.091 | 0.188 | 0.358 | 0.654 | 33.983 | 1.720 |
| NTS over UDP | 0.116 | 0.204 | 0.295 | 0.382 | 23.516 | 1.166 |
| NTP over SSH, dedicated | 0.346 | 0.557 | 0.878 | 1.020 | 1.264 | 0.143 |
| NTP over SSH, shared with load | 0.153 | 3.117 | 28.130 | 59.753 | 152.795 | 13.380 |
| NTPv5 over UDP | 0.105 | 0.248 | 1.992 | 15.441 | 34.520 | 3.036 |
| NTPv5 over SSH, dedicated | 0.210 | 0.506 | 3.010 | 13.980 | 32.997 | 2.933 |
| NTPv5 over SSH, shared with load | 0.173 | 5.672 | 41.975 | 78.471 | 262.025 | 19.283 |
| NTP interleaved over UDP | -1.249 | 0.182 | 6.970 | 19.797 | 59.090 | 4.471 |
| NTP interleaved over SSH, dedicated | 0.129 | 0.387 | 0.593 | 1.093 | 13.207 | 0.660 |
| NTP interleaved over SSH, shared with load | 0.094 | 3.372 | 27.096 | 38.033 | 94.473 | 10.246 |
| NTPv5 interleaved over UDP | 0.031 | 0.169 | 0.254 | 0.343 | 1.125 | 0.075 |
| NTPv5 interleaved over SSH, dedicated | 0.238 | 0.368 | 0.561 | 6.149 | 17.716 | 1.187 |
| NTPv5 interleaved over SSH, shared with load | 0.077 | 3.385 | 25.125 | 35.614 | 53.027 | 8.438 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -0.249 | 0.009 | 0.046 | 0.182 | 16.925 | 0.860 |
| NTS over UDP | -0.073 | -0.003 | 0.021 | 0.048 | 11.541 | 0.577 |
| NTP over SSH, dedicated | -0.106 | 0.066 | 0.148 | 0.199 | 0.399 | 0.048 |
| NTP over SSH, shared with load | -67.228 | 0.075 | 9.452 | 19.853 | 29.611 | 6.166 |
| NTPv5 over UDP | -1.828 | 0.040 | 0.229 | 3.180 | 5.208 | 0.564 |
| NTPv5 over SSH, dedicated | -4.804 | 0.045 | 0.421 | 3.941 | 7.235 | 0.884 |
| NTPv5 over SSH, shared with load | -40.005 | 0.078 | 14.322 | 27.316 | 99.230 | 8.617 |
| NTP interleaved over UDP | -11.562 | 0.054 | 2.405 | 6.672 | 19.100 | 1.673 |
| NTP interleaved over SSH, dedicated | 0.030 | 0.110 | 0.198 | 0.386 | 6.496 | 0.326 |
| NTP interleaved over SSH, shared with load | -11.400 | 0.357 | 12.434 | 17.246 | 23.560 | 4.745 |
| NTPv5 interleaved over UDP | -0.063 | 0.055 | 0.085 | 0.108 | 0.543 | 0.036 |
| NTPv5 interleaved over SSH, dedicated | -2.996 | 0.096 | 0.175 | 1.779 | 8.768 | 0.549 |
| NTPv5 interleaved over SSH, shared with load | -11.135 | 0.526 | 10.752 | 15.699 | 26.089 | 4.180 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.013 | 0.052 | 0.249 | 16.925 | 0.859 |
| NTS over UDP | 0.000 | 0.009 | 0.036 | 0.063 | 11.541 | 0.577 |
| NTP over SSH, dedicated | 0.000 | 0.066 | 0.148 | 0.199 | 0.399 | 0.045 |
| NTP over SSH, shared with load | 0.002 | 0.807 | 10.830 | 26.336 | 67.228 | 5.545 |
| NTPv5 over UDP | 0.001 | 0.042 | 0.346 | 3.180 | 5.208 | 0.558 |
| NTPv5 over SSH, dedicated | 0.000 | 0.052 | 1.182 | 4.816 | 7.235 | 0.857 |
| NTPv5 over SSH, shared with load | 0.001 | 1.737 | 15.355 | 35.504 | 99.230 | 7.741 |
| NTP interleaved over UDP | 0.003 | 0.056 | 2.724 | 7.652 | 19.100 | 1.633 |
| NTP interleaved over SSH, dedicated | 0.030 | 0.110 | 0.198 | 0.386 | 6.496 | 0.326 |
| NTP interleaved over SSH, shared with load | 0.001 | 1.161 | 12.434 | 17.246 | 23.560 | 4.345 |
| NTPv5 interleaved over UDP | 0.002 | 0.055 | 0.085 | 0.108 | 0.543 | 0.035 |
| NTPv5 interleaved over SSH, dedicated | 0.004 | 0.097 | 0.180 | 1.804 | 8.768 | 0.543 |
| NTPv5 interleaved over SSH, shared with load | 0.002 | 1.180 | 11.145 | 15.699 | 26.089 | 3.878 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.007 | 0.026 | 0.028 | 0.029 | 0.007 |
| NTS over UDP | 0.000 | 0.010 | 0.032 | 0.033 | 0.044 | 0.008 |
| NTP over SSH, dedicated | 0.007 | 0.078 | 0.132 | 0.175 | 0.175 | 0.030 |
| NTP over SSH, shared with load | 0.002 | 0.077 | 0.252 | 0.559 | 1.574 | 0.140 |
| NTPv5 over UDP | 0.001 | 0.031 | 0.048 | 0.052 | 0.055 | 0.011 |
| NTPv5 over SSH, dedicated | 0.003 | 0.063 | 0.086 | 0.094 | 0.134 | 0.018 |
| NTPv5 over SSH, shared with load | 0.001 | 0.055 | 0.486 | 2.537 | 4.768 | 0.418 |
| NTP interleaved over UDP | 0.006 | 0.047 | 0.145 | 0.733 | 0.733 | 0.100 |
| NTP interleaved over SSH, dedicated | 0.030 | 0.103 | 0.123 | 0.134 | 0.146 | 0.013 |
| NTP interleaved over SSH, shared with load | 0.001 | 0.077 | 0.214 | 1.159 | 2.598 | 0.217 |
| NTPv5 interleaved over UDP | 0.004 | 0.048 | 0.059 | 0.061 | 0.066 | 0.007 |
| NTPv5 interleaved over SSH, dedicated | 0.050 | 0.097 | 0.116 | 0.125 | 0.125 | 0.016 |
| NTPv5 interleaved over SSH, shared with load | 0.002 | 0.070 | 0.277 | 0.997 | 1.533 | 0.182 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 18426 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 18260 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 10, of them 45 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 14, of them 27 picks; 28132 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 14, of them 21 picks; 24888 messages of 4000 octets answered in the other channel meanwhile
