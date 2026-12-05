# NTP over SSH against UDP, loopback, 2026-12-05 07:10 UTC

Unix 6.18.58.1, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.007 | 0.166 | 3.405 | 11.885 | 19.305 | 1.979 |
| NTS over UDP | 0.090 | 0.176 | 5.558 | 15.759 | 37.312 | 3.417 |
| NTP over SSH, dedicated | 0.274 | 0.500 | 11.327 | 30.089 | 59.462 | 5.784 |
| NTP over SSH, shared with load | 0.179 | 0.636 | 2.585 | 9.633 | 21.444 | 1.726 |
| NTPv5 over UDP | 0.023 | 0.136 | 0.224 | 1.154 | 7.666 | 0.401 |
| NTPv5 over SSH, dedicated | 0.182 | 0.388 | 4.356 | 11.115 | 20.172 | 2.010 |
| NTPv5 over SSH, shared with load | 0.201 | 1.534 | 17.519 | 32.616 | 45.727 | 6.660 |
| NTP interleaved over UDP | -0.009 | 0.139 | 1.355 | 10.058 | 28.407 | 2.318 |
| NTP interleaved over SSH, dedicated | 0.181 | 0.387 | 0.560 | 0.917 | 10.238 | 0.505 |
| NTP interleaved over SSH, shared with load | 0.237 | 1.037 | 19.888 | 32.587 | 39.941 | 6.964 |
| NTPv5 interleaved over UDP | 0.083 | 0.144 | 0.231 | 0.419 | 0.884 | 0.071 |
| NTPv5 interleaved over SSH, dedicated | 0.188 | 0.408 | 0.564 | 0.682 | 2.534 | 0.143 |
| NTPv5 interleaved over SSH, shared with load | 0.212 | 0.783 | 19.782 | 39.300 | 48.560 | 7.674 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -4.453 | 0.002 | 0.901 | 4.746 | 7.691 | 0.879 |
| NTS over UDP | -6.985 | -0.013 | 1.064 | 4.955 | 6.890 | 0.978 |
| NTP over SSH, dedicated | -10.469 | 0.078 | 3.141 | 6.130 | 29.533 | 2.269 |
| NTP over SSH, shared with load | -3.322 | -0.004 | 0.666 | 2.362 | 4.845 | 0.587 |
| NTPv5 over UDP | -0.779 | -0.002 | 0.017 | 0.060 | 0.775 | 0.076 |
| NTPv5 over SSH, dedicated | -2.591 | 0.057 | 0.332 | 3.684 | 6.912 | 0.714 |
| NTPv5 over SSH, shared with load | -15.081 | 0.017 | 6.252 | 13.678 | 21.959 | 3.207 |
| NTP interleaved over UDP | -3.148 | 0.003 | 0.205 | 2.283 | 10.135 | 0.690 |
| NTP interleaved over SSH, dedicated | -4.897 | 0.042 | 0.082 | 0.147 | 0.397 | 0.250 |
| NTP interleaved over SSH, shared with load | -5.668 | 0.019 | 7.273 | 15.015 | 19.811 | 3.144 |
| NTPv5 interleaved over UDP | -0.091 | -0.002 | 0.023 | 0.081 | 0.214 | 0.025 |
| NTPv5 interleaved over SSH, dedicated | -0.071 | 0.040 | 0.087 | 0.122 | 0.213 | 0.033 |
| NTPv5 interleaved over SSH, shared with load | -6.169 | 0.026 | 8.592 | 13.139 | 22.528 | 3.253 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.014 | 1.159 | 4.746 | 7.691 | 0.862 |
| NTS over UDP | 0.000 | 0.019 | 1.822 | 5.397 | 6.985 | 0.940 |
| NTP over SSH, dedicated | 0.000 | 0.084 | 4.088 | 8.251 | 29.533 | 2.197 |
| NTP over SSH, shared with load | 0.000 | 0.093 | 0.955 | 2.875 | 4.845 | 0.532 |
| NTPv5 over UDP | 0.000 | 0.007 | 0.072 | 0.390 | 0.779 | 0.073 |
| NTPv5 over SSH, dedicated | 0.000 | 0.061 | 1.337 | 3.684 | 6.912 | 0.685 |
| NTPv5 over SSH, shared with load | 0.000 | 0.307 | 6.830 | 14.942 | 21.959 | 2.932 |
| NTP interleaved over UDP | 0.000 | 0.013 | 0.376 | 2.845 | 10.135 | 0.678 |
| NTP interleaved over SSH, dedicated | 0.000 | 0.042 | 0.083 | 0.185 | 4.897 | 0.245 |
| NTP interleaved over SSH, shared with load | 0.001 | 0.223 | 7.273 | 15.015 | 19.811 | 2.966 |
| NTPv5 interleaved over UDP | 0.000 | 0.007 | 0.040 | 0.091 | 0.214 | 0.021 |
| NTPv5 interleaved over SSH, dedicated | 0.000 | 0.041 | 0.087 | 0.122 | 0.213 | 0.029 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.131 | 8.592 | 13.139 | 22.528 | 3.110 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.001 | 0.006 | 0.055 | 0.087 | 0.087 | 0.017 |
| NTS over UDP | 0.000 | 0.019 | 0.031 | 0.106 | 0.106 | 0.015 |
| NTP over SSH, dedicated | 0.002 | 0.077 | 0.110 | 0.153 | 0.153 | 0.025 |
| NTP over SSH, shared with load | 0.000 | 0.025 | 0.113 | 0.168 | 0.231 | 0.037 |
| NTPv5 over UDP | 0.000 | 0.005 | 0.021 | 0.077 | 0.104 | 0.015 |
| NTPv5 over SSH, dedicated | 0.008 | 0.057 | 0.074 | 0.092 | 0.099 | 0.013 |
| NTPv5 over SSH, shared with load | 0.000 | 0.050 | 0.214 | 0.299 | 0.353 | 0.060 |
| NTP interleaved over UDP | 0.000 | 0.008 | 0.109 | 0.116 | 0.118 | 0.040 |
| NTP interleaved over SSH, dedicated | 0.002 | 0.050 | 0.066 | 0.073 | 0.075 | 0.014 |
| NTP interleaved over SSH, shared with load | 0.003 | 0.051 | 0.155 | 0.207 | 0.257 | 0.045 |
| NTPv5 interleaved over UDP | 0.000 | 0.005 | 0.014 | 0.021 | 0.025 | 0.004 |
| NTPv5 interleaved over SSH, dedicated | 0.000 | 0.050 | 0.077 | 0.108 | 0.108 | 0.018 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.035 | 0.114 | 0.232 | 0.978 | 0.074 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 5, of them 27 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 3, of them 8 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 55662 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 13, of them 15 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 32132 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 38, of them 108 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 39558 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 45650 messages of 4000 octets answered in the other channel meanwhile
