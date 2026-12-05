# NTP over SSH against UDP, loopback, 2026-12-05 07:02 UTC

Microsoft Windows NT 10.0.26300.0, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.015 | 0.103 | 0.388 | 2.267 | 27.931 | 1.429 |
| NTS over UDP | -0.044 | 0.115 | 0.325 | 1.145 | 12.013 | 0.640 |
| NTP over SSH, dedicated | 0.212 | 0.353 | 0.954 | 2.897 | 4.983 | 0.454 |
| NTP over SSH, shared with load | 0.094 | 0.286 | 1.336 | 3.062 | 8.485 | 0.653 |
| NTPv5 over UDP | 0.003 | 0.101 | 0.170 | 0.252 | 2.066 | 0.109 |
| NTPv5 over SSH, dedicated | 0.146 | 0.330 | 0.568 | 1.076 | 4.284 | 0.266 |
| NTPv5 over SSH, shared with load | 0.095 | 0.285 | 1.350 | 2.344 | 18.820 | 1.091 |
| NTP interleaved over UDP | 0.033 | 0.082 | 0.174 | 0.707 | 3.020 | 0.222 |
| NTP interleaved over SSH, dedicated | 0.084 | 0.325 | 0.613 | 2.204 | 16.423 | 1.020 |
| NTP interleaved over SSH, shared with load | 0.094 | 0.594 | 4.078 | 12.422 | 24.100 | 2.533 |
| NTPv5 interleaved over UDP | 0.027 | 0.091 | 0.186 | 0.753 | 3.940 | 0.218 |
| NTPv5 interleaved over SSH, dedicated | 0.083 | 0.312 | 0.456 | 1.054 | 5.928 | 0.361 |
| NTPv5 interleaved over SSH, shared with load | 0.091 | 0.252 | 1.308 | 3.276 | 6.808 | 0.681 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -14.110 | -0.009 | 0.021 | 0.352 | 1.641 | 0.718 |
| NTS over UDP | -5.166 | -0.017 | 0.014 | 0.280 | 0.596 | 0.285 |
| NTP over SSH, dedicated | -2.262 | 0.079 | 0.277 | 0.774 | 1.877 | 0.198 |
| NTP over SSH, shared with load | -2.412 | -0.006 | 0.180 | 0.712 | 4.164 | 0.336 |
| NTPv5 over UDP | -0.412 | -0.013 | 0.000 | 0.027 | 0.228 | 0.033 |
| NTPv5 over SSH, dedicated | -1.110 | 0.066 | 0.129 | 0.316 | 1.522 | 0.108 |
| NTPv5 over SSH, shared with load | -3.526 | -0.001 | 0.339 | 0.803 | 8.089 | 0.497 |
| NTP interleaved over UDP | -0.707 | 0.000 | 0.009 | 0.202 | 1.351 | 0.094 |
| NTP interleaved over SSH, dedicated | -7.988 | 0.080 | 0.144 | 0.294 | 1.104 | 0.508 |
| NTP interleaved over SSH, shared with load | -11.456 | -0.013 | 0.649 | 3.275 | 11.794 | 1.278 |
| NTPv5 interleaved over UDP | -0.413 | -0.007 | 0.006 | 0.160 | 1.852 | 0.105 |
| NTPv5 interleaved over SSH, dedicated | -2.714 | 0.062 | 0.096 | 0.210 | 1.811 | 0.175 |
| NTPv5 interleaved over SSH, shared with load | -3.292 | -0.007 | 0.191 | 0.389 | 1.134 | 0.339 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.011 | 0.137 | 0.594 | 14.110 | 0.715 |
| NTS over UDP | 0.001 | 0.018 | 0.113 | 0.474 | 5.166 | 0.283 |
| NTP over SSH, dedicated | 0.004 | 0.080 | 0.340 | 0.906 | 2.262 | 0.185 |
| NTP over SSH, shared with load | 0.000 | 0.041 | 0.544 | 1.347 | 4.164 | 0.311 |
| NTPv5 over UDP | 0.000 | 0.014 | 0.052 | 0.132 | 0.412 | 0.032 |
| NTPv5 over SSH, dedicated | 0.003 | 0.067 | 0.138 | 0.395 | 1.522 | 0.103 |
| NTPv5 over SSH, shared with load | 0.000 | 0.036 | 0.470 | 0.966 | 8.089 | 0.479 |
| NTP interleaved over UDP | 0.000 | 0.003 | 0.041 | 0.310 | 1.351 | 0.093 |
| NTP interleaved over SSH, dedicated | 0.000 | 0.081 | 0.184 | 0.796 | 7.988 | 0.492 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.146 | 1.459 | 5.916 | 11.794 | 1.204 |
| NTPv5 interleaved over UDP | 0.000 | 0.008 | 0.067 | 0.248 | 1.852 | 0.102 |
| NTPv5 interleaved over SSH, dedicated | 0.002 | 0.062 | 0.097 | 0.346 | 2.714 | 0.168 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.029 | 0.444 | 1.547 | 3.292 | 0.321 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.004 | 0.141 | 0.232 | 0.232 | 0.047 |
| NTS over UDP | 0.001 | 0.012 | 0.064 | 0.150 | 0.150 | 0.026 |
| NTP over SSH, dedicated | 0.021 | 0.073 | 0.092 | 0.106 | 0.112 | 0.013 |
| NTP over SSH, shared with load | 0.000 | 0.012 | 0.048 | 0.081 | 0.215 | 0.019 |
| NTPv5 over UDP | 0.000 | 0.008 | 0.131 | 0.156 | 0.156 | 0.033 |
| NTPv5 over SSH, dedicated | 0.005 | 0.066 | 0.083 | 0.086 | 0.090 | 0.016 |
| NTPv5 over SSH, shared with load | 0.001 | 0.016 | 0.050 | 0.065 | 0.069 | 0.014 |
| NTP interleaved over UDP | 0.000 | 0.002 | 0.028 | 0.242 | 0.242 | 0.034 |
| NTP interleaved over SSH, dedicated | 0.003 | 0.073 | 0.088 | 0.096 | 0.096 | 0.014 |
| NTP interleaved over SSH, shared with load | 0.001 | 0.011 | 0.120 | 0.177 | 0.196 | 0.038 |
| NTPv5 interleaved over UDP | 0.000 | 0.004 | 0.042 | 0.049 | 0.149 | 0.015 |
| NTPv5 interleaved over SSH, dedicated | 0.006 | 0.060 | 0.075 | 0.083 | 0.087 | 0.015 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.011 | 0.038 | 0.050 | 0.058 | 0.012 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 9, of them 32 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 8, of them 33 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 139121 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 9, of them 38 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 138500 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 2, of them 13 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 97904 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 10, of them 39 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 136925 messages of 4000 octets answered in the other channel meanwhile
