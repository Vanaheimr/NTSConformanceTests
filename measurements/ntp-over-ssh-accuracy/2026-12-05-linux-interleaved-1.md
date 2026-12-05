# NTP over SSH against UDP, loopback, 2026-12-05 05:19 UTC

Unix 6.18.58.1, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.089 | 0.217 | 1.880 | 7.066 | 26.371 | 1.688 |
| NTS over UDP | 0.128 | 0.231 | 0.463 | 3.620 | 5.167 | 0.491 |
| NTP over SSH, dedicated | 0.336 | 0.471 | 0.836 | 1.047 | 1.324 | 0.137 |
| NTP over SSH, shared with load | 0.205 | 2.217 | 19.971 | 31.437 | 45.884 | 7.077 |
| NTPv5 over UDP | 0.103 | 0.188 | 2.529 | 48.023 | 143.733 | 9.739 |
| NTPv5 over SSH, dedicated | 0.167 | 0.534 | 0.753 | 1.765 | 2.420 | 0.235 |
| NTPv5 over SSH, shared with load | 0.202 | 2.335 | 29.424 | 79.863 | 156.858 | 16.111 |
| NTP interleaved over UDP | 0.031 | 0.157 | 0.302 | 0.544 | 1.715 | 0.108 |
| NTP interleaved over SSH, dedicated | 0.173 | 0.492 | 0.640 | 0.830 | 4.874 | 0.317 |
| NTP interleaved over SSH, shared with load | 0.222 | 1.451 | 20.539 | 27.895 | 31.034 | 6.814 |
| NTPv5 interleaved over UDP | 0.076 | 0.150 | 0.331 | 18.967 | 57.603 | 4.084 |
| NTPv5 interleaved over SSH, dedicated | 0.173 | 0.381 | 0.555 | 0.640 | 17.304 | 0.985 |
| NTPv5 interleaved over SSH, shared with load | 0.179 | 1.400 | 16.025 | 27.529 | 59.468 | 6.298 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -5.392 | 0.013 | 0.661 | 2.250 | 3.649 | 0.608 |
| NTS over UDP | -0.131 | 0.007 | 0.098 | 1.662 | 2.336 | 0.237 |
| NTP over SSH, dedicated | -0.067 | 0.087 | 0.135 | 0.191 | 0.430 | 0.042 |
| NTP over SSH, shared with load | -11.457 | 0.083 | 7.856 | 13.262 | 22.264 | 3.431 |
| NTPv5 over UDP | -23.798 | 0.018 | 0.376 | 15.841 | 71.780 | 4.884 |
| NTPv5 over SSH, dedicated | -0.227 | 0.019 | 0.111 | 0.248 | 0.556 | 0.062 |
| NTPv5 over SSH, shared with load | -67.995 | 0.096 | 11.773 | 29.086 | 39.763 | 6.955 |
| NTP interleaved over UDP | -0.076 | 0.028 | 0.070 | 0.216 | 0.726 | 0.049 |
| NTP interleaved over SSH, dedicated | -0.223 | 0.077 | 0.151 | 0.218 | 2.271 | 0.157 |
| NTP interleaved over SSH, shared with load | -9.136 | 0.049 | 8.851 | 13.746 | 15.298 | 3.412 |
| NTPv5 interleaved over UDP | -13.297 | 0.030 | 0.084 | 6.211 | 28.708 | 2.059 |
| NTPv5 interleaved over SSH, dedicated | -8.553 | 0.062 | 0.094 | 0.129 | 0.138 | 0.498 |
| NTPv5 interleaved over SSH, shared with load | -10.512 | 0.065 | 5.515 | 12.068 | 29.615 | 3.000 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.023 | 0.834 | 3.443 | 5.392 | 0.587 |
| NTS over UDP | 0.000 | 0.015 | 0.104 | 1.662 | 2.336 | 0.234 |
| NTP over SSH, dedicated | 0.001 | 0.087 | 0.135 | 0.191 | 0.430 | 0.041 |
| NTP over SSH, shared with load | 0.001 | 0.605 | 7.873 | 13.262 | 22.264 | 3.066 |
| NTPv5 over UDP | 0.000 | 0.020 | 1.175 | 23.846 | 71.780 | 4.863 |
| NTPv5 over SSH, dedicated | 0.000 | 0.022 | 0.113 | 0.248 | 0.556 | 0.056 |
| NTPv5 over SSH, shared with load | 0.001 | 0.653 | 12.552 | 34.361 | 67.995 | 6.469 |
| NTP interleaved over UDP | 0.000 | 0.029 | 0.072 | 0.216 | 0.726 | 0.045 |
| NTP interleaved over SSH, dedicated | 0.000 | 0.077 | 0.153 | 0.223 | 2.271 | 0.155 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.346 | 9.071 | 13.746 | 15.298 | 3.163 |
| NTPv5 interleaved over UDP | 0.000 | 0.030 | 0.100 | 9.392 | 28.708 | 2.034 |
| NTPv5 interleaved over SSH, dedicated | 0.001 | 0.062 | 0.096 | 0.134 | 8.553 | 0.490 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.292 | 6.139 | 12.068 | 29.615 | 2.768 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.009 | 0.026 | 0.042 | 0.044 | 0.008 |
| NTS over UDP | 0.000 | 0.006 | 0.023 | 0.033 | 0.040 | 0.007 |
| NTP over SSH, dedicated | 0.001 | 0.085 | 0.101 | 0.126 | 0.130 | 0.014 |
| NTP over SSH, shared with load | 0.001 | 0.037 | 0.183 | 0.664 | 0.664 | 0.090 |
| NTPv5 over UDP | 0.000 | 0.010 | 0.021 | 0.030 | 0.030 | 0.007 |
| NTPv5 over SSH, dedicated | 0.001 | 0.066 | 0.085 | 0.108 | 0.112 | 0.026 |
| NTPv5 over SSH, shared with load | 0.001 | 0.052 | 0.336 | 1.814 | 7.471 | 0.651 |
| NTP interleaved over UDP | 0.004 | 0.028 | 0.042 | 0.054 | 0.054 | 0.011 |
| NTP interleaved over SSH, dedicated | 0.001 | 0.074 | 0.109 | 0.120 | 0.128 | 0.020 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.045 | 0.119 | 0.655 | 3.130 | 0.248 |
| NTPv5 interleaved over UDP | 0.008 | 0.020 | 0.030 | 0.038 | 0.038 | 0.005 |
| NTPv5 interleaved over SSH, dedicated | 0.003 | 0.062 | 0.072 | 0.084 | 0.098 | 0.009 |
| NTPv5 interleaved over SSH, shared with load | 0.001 | 0.042 | 0.115 | 0.481 | 0.643 | 0.083 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 29968 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 30270 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 35410 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 36814 messages of 4000 octets answered in the other channel meanwhile
