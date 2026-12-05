# NTP over SSH against UDP, loopback, 2026-12-05 07:27 UTC

Unix 6.18.58.1, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.064 | 0.138 | 0.251 | 0.439 | 0.737 | 0.069 |
| NTS over UDP | 0.091 | 0.141 | 0.223 | 0.356 | 0.391 | 0.042 |
| NTP over SSH, dedicated | 0.231 | 0.380 | 0.601 | 0.776 | 1.291 | 0.115 |
| NTP over SSH, shared with load | 0.195 | 0.475 | 0.899 | 1.902 | 4.393 | 0.326 |
| NTPv5 over UDP | 0.043 | 0.135 | 0.218 | 0.304 | 0.448 | 0.045 |
| NTPv5 over SSH, dedicated | 0.155 | 0.358 | 0.482 | 0.594 | 2.450 | 0.133 |
| NTPv5 over SSH, shared with load | 0.178 | 0.497 | 1.347 | 1.897 | 2.408 | 0.300 |
| NTP interleaved over UDP | 0.042 | 0.122 | 0.198 | 0.272 | 0.504 | 0.040 |
| NTP interleaved over SSH, dedicated | 0.135 | 0.346 | 0.498 | 0.574 | 1.550 | 0.101 |
| NTP interleaved over SSH, shared with load | 0.227 | 0.582 | 12.117 | 23.149 | 30.871 | 4.265 |
| NTPv5 interleaved over UDP | 0.036 | 0.151 | 0.256 | 0.370 | 1.129 | 0.076 |
| NTPv5 interleaved over SSH, dedicated | 0.179 | 0.412 | 0.572 | 0.623 | 2.509 | 0.140 |
| NTPv5 interleaved over SSH, shared with load | 0.204 | 0.645 | 4.146 | 18.921 | 39.363 | 3.545 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -0.251 | -0.001 | 0.027 | 0.059 | 0.245 | 0.027 |
| NTS over UDP | -0.126 | -0.012 | 0.006 | 0.019 | 0.049 | 0.019 |
| NTP over SSH, dedicated | -0.048 | 0.059 | 0.092 | 0.128 | 0.152 | 0.028 |
| NTP over SSH, shared with load | -1.845 | -0.009 | 0.137 | 0.508 | 1.042 | 0.171 |
| NTPv5 over UDP | -0.105 | -0.004 | 0.020 | 0.056 | 0.159 | 0.018 |
| NTPv5 over SSH, dedicated | -1.020 | 0.035 | 0.066 | 0.093 | 0.307 | 0.060 |
| NTPv5 over SSH, shared with load | -0.837 | -0.012 | 0.152 | 0.574 | 0.786 | 0.164 |
| NTP interleaved over UDP | -0.134 | -0.002 | 0.018 | 0.041 | 0.069 | 0.016 |
| NTP interleaved over SSH, dedicated | -0.047 | 0.041 | 0.073 | 0.098 | 0.688 | 0.042 |
| NTP interleaved over SSH, shared with load | -4.270 | -0.011 | 4.721 | 9.156 | 15.208 | 1.998 |
| NTPv5 interleaved over UDP | -0.095 | 0.002 | 0.031 | 0.078 | 0.331 | 0.032 |
| NTPv5 interleaved over SSH, dedicated | -0.945 | 0.045 | 0.077 | 0.093 | 0.142 | 0.057 |
| NTPv5 interleaved over SSH, shared with load | -6.178 | -0.011 | 0.811 | 8.358 | 19.281 | 1.704 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.008 | 0.038 | 0.126 | 0.251 | 0.024 |
| NTS over UDP | 0.000 | 0.013 | 0.044 | 0.086 | 0.126 | 0.017 |
| NTP over SSH, dedicated | 0.001 | 0.059 | 0.092 | 0.128 | 0.152 | 0.025 |
| NTP over SSH, shared with load | 0.001 | 0.054 | 0.212 | 0.663 | 1.845 | 0.149 |
| NTPv5 over UDP | 0.000 | 0.007 | 0.034 | 0.057 | 0.159 | 0.014 |
| NTPv5 over SSH, dedicated | 0.000 | 0.036 | 0.066 | 0.094 | 1.020 | 0.056 |
| NTPv5 over SSH, shared with load | 0.000 | 0.055 | 0.429 | 0.709 | 0.837 | 0.135 |
| NTP interleaved over UDP | 0.000 | 0.006 | 0.029 | 0.069 | 0.134 | 0.013 |
| NTP interleaved over SSH, dedicated | 0.000 | 0.041 | 0.073 | 0.098 | 0.688 | 0.040 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.070 | 4.721 | 9.156 | 15.208 | 1.947 |
| NTPv5 interleaved over UDP | 0.000 | 0.008 | 0.051 | 0.096 | 0.331 | 0.028 |
| NTPv5 interleaved over SSH, dedicated | 0.000 | 0.047 | 0.078 | 0.114 | 0.945 | 0.052 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.077 | 1.445 | 8.358 | 19.281 | 1.651 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.005 | 0.014 | 0.019 | 0.019 | 0.004 |
| NTS over UDP | 0.001 | 0.014 | 0.026 | 0.029 | 0.034 | 0.007 |
| NTP over SSH, dedicated | 0.009 | 0.062 | 0.076 | 0.082 | 0.082 | 0.013 |
| NTP over SSH, shared with load | 0.001 | 0.035 | 0.076 | 0.114 | 0.141 | 0.026 |
| NTPv5 over UDP | 0.000 | 0.006 | 0.011 | 0.017 | 0.018 | 0.004 |
| NTPv5 over SSH, dedicated | 0.011 | 0.045 | 0.056 | 0.058 | 0.061 | 0.009 |
| NTPv5 over SSH, shared with load | 0.000 | 0.033 | 0.101 | 0.122 | 0.169 | 0.032 |
| NTP interleaved over UDP | 0.000 | 0.005 | 0.014 | 0.023 | 0.027 | 0.005 |
| NTP interleaved over SSH, dedicated | 0.001 | 0.050 | 0.062 | 0.066 | 0.072 | 0.010 |
| NTP interleaved over SSH, shared with load | 0.002 | 0.038 | 0.094 | 0.124 | 0.330 | 0.035 |
| NTPv5 interleaved over UDP | 0.001 | 0.005 | 0.017 | 0.021 | 0.021 | 0.005 |
| NTPv5 interleaved over SSH, dedicated | 0.005 | 0.057 | 0.078 | 0.080 | 0.090 | 0.010 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.044 | 0.135 | 0.251 | 1.024 | 0.069 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 75073 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 73986 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 57470 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 53932 messages of 4000 octets answered in the other channel meanwhile
