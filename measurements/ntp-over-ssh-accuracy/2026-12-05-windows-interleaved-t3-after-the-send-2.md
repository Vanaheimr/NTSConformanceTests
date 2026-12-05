# NTP over SSH against UDP, loopback, 2026-12-05 04:48 UTC

Microsoft Windows NT 10.0.26300.0, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.048 | 0.119 | 0.491 | 2.106 | 8.776 | 0.571 |
| NTS over UDP | 0.059 | 0.157 | 0.852 | 2.565 | 13.285 | 0.806 |
| NTP over SSH, dedicated | 0.196 | 0.334 | 0.696 | 1.891 | 2.844 | 0.265 |
| NTP over SSH, shared with load | 0.095 | 0.305 | 1.543 | 3.988 | 10.284 | 0.769 |
| NTPv5 over UDP | 0.042 | 0.164 | 0.372 | 1.077 | 1.526 | 0.166 |
| NTPv5 over SSH, dedicated | 0.105 | 0.319 | 0.510 | 0.623 | 1.353 | 0.108 |
| NTPv5 over SSH, shared with load | 0.100 | 0.271 | 1.081 | 1.920 | 14.342 | 0.774 |
| NTP interleaved over UDP | 0.034 | 0.099 | 0.187 | 0.348 | 1.297 | 0.081 |
| NTP interleaved over SSH, dedicated | 0.047 | 0.251 | 0.431 | 1.519 | 19.586 | 0.984 |
| NTP interleaved over SSH, shared with load | -0.205 | 0.160 | 0.719 | 1.646 | 2.216 | 0.285 |
| NTPv5 interleaved over UDP | 0.018 | 0.118 | 0.402 | 11.203 | 44.482 | 2.904 |
| NTPv5 interleaved over SSH, dedicated | 0.069 | 0.268 | 0.455 | 2.255 | 12.653 | 0.864 |
| NTPv5 interleaved over SSH, shared with load | 0.043 | 0.201 | 1.540 | 2.873 | 29.068 | 1.631 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -0.314 | 0.000 | 0.117 | 0.610 | 4.252 | 0.275 |
| NTS over UDP | -0.904 | 0.005 | 0.180 | 0.954 | 6.320 | 0.371 |
| NTP over SSH, dedicated | -0.927 | 0.066 | 0.131 | 0.481 | 0.885 | 0.100 |
| NTP over SSH, shared with load | -1.762 | -0.004 | 0.274 | 0.729 | 4.869 | 0.353 |
| NTPv5 over UDP | -0.093 | 0.013 | 0.077 | 0.391 | 0.617 | 0.068 |
| NTPv5 over SSH, dedicated | -0.062 | 0.058 | 0.114 | 0.183 | 0.520 | 0.048 |
| NTPv5 over SSH, shared with load | -7.077 | -0.001 | 0.184 | 0.556 | 0.860 | 0.389 |
| NTP interleaved over UDP | -0.034 | 0.033 | 0.075 | 0.162 | 0.641 | 0.039 |
| NTP interleaved over SSH, dedicated | -0.380 | 0.090 | 0.150 | 0.669 | 9.747 | 0.491 |
| NTP interleaved over SSH, shared with load | -0.800 | 0.045 | 0.188 | 0.502 | 1.006 | 0.130 |
| NTPv5 interleaved over UDP | -0.118 | 0.044 | 0.173 | 5.581 | 22.222 | 1.451 |
| NTPv5 interleaved over SSH, dedicated | -0.573 | 0.091 | 0.169 | 0.561 | 6.268 | 0.421 |
| NTPv5 interleaved over SSH, shared with load | -14.126 | 0.038 | 0.539 | 1.241 | 5.356 | 0.803 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.013 | 0.160 | 0.610 | 4.252 | 0.272 |
| NTS over UDP | 0.000 | 0.015 | 0.308 | 0.954 | 6.320 | 0.364 |
| NTP over SSH, dedicated | 0.000 | 0.067 | 0.149 | 0.514 | 0.927 | 0.089 |
| NTP over SSH, shared with load | 0.000 | 0.036 | 0.481 | 1.046 | 4.869 | 0.329 |
| NTPv5 over UDP | 0.000 | 0.020 | 0.080 | 0.391 | 0.617 | 0.063 |
| NTPv5 over SSH, dedicated | 0.000 | 0.059 | 0.114 | 0.183 | 0.520 | 0.047 |
| NTPv5 over SSH, shared with load | 0.000 | 0.032 | 0.357 | 0.771 | 7.077 | 0.378 |
| NTP interleaved over UDP | 0.002 | 0.033 | 0.075 | 0.162 | 0.641 | 0.038 |
| NTP interleaved over SSH, dedicated | 0.009 | 0.090 | 0.162 | 0.669 | 9.747 | 0.490 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.051 | 0.287 | 0.666 | 1.006 | 0.114 |
| NTPv5 interleaved over UDP | 0.005 | 0.044 | 0.173 | 5.581 | 22.222 | 1.451 |
| NTPv5 interleaved over SSH, dedicated | 0.012 | 0.091 | 0.176 | 0.576 | 6.268 | 0.420 |
| NTPv5 interleaved over SSH, shared with load | 0.001 | 0.050 | 0.610 | 1.385 | 14.126 | 0.782 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.004 | 0.014 | 0.017 | 0.023 | 0.005 |
| NTS over UDP | 0.000 | 0.009 | 0.021 | 0.030 | 0.052 | 0.007 |
| NTP over SSH, dedicated | 0.003 | 0.065 | 0.084 | 0.093 | 0.096 | 0.014 |
| NTP over SSH, shared with load | 0.000 | 0.011 | 0.048 | 0.151 | 0.151 | 0.022 |
| NTPv5 over UDP | 0.000 | 0.009 | 0.032 | 0.036 | 0.042 | 0.010 |
| NTPv5 over SSH, dedicated | 0.005 | 0.057 | 0.075 | 0.079 | 0.083 | 0.014 |
| NTPv5 over SSH, shared with load | 0.000 | 0.012 | 0.045 | 0.050 | 0.062 | 0.014 |
| NTP interleaved over UDP | 0.002 | 0.019 | 0.034 | 0.049 | 0.092 | 0.010 |
| NTP interleaved over SSH, dedicated | 0.009 | 0.076 | 0.101 | 0.138 | 0.138 | 0.016 |
| NTP interleaved over SSH, shared with load | 0.002 | 0.030 | 0.070 | 0.206 | 0.206 | 0.032 |
| NTPv5 interleaved over UDP | 0.005 | 0.026 | 0.058 | 0.147 | 0.147 | 0.024 |
| NTPv5 interleaved over SSH, dedicated | 0.016 | 0.080 | 0.100 | 0.178 | 0.178 | 0.019 |
| NTPv5 interleaved over SSH, shared with load | 0.002 | 0.027 | 0.082 | 0.129 | 0.161 | 0.024 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 131514 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 150106 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 4, of them 9 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 3, of them 24 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 34, of them 109 picks; 153776 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 10, of them 32 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 2, of them 8 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 17, of them 55 picks; 131714 messages of 4000 octets answered in the other channel meanwhile

