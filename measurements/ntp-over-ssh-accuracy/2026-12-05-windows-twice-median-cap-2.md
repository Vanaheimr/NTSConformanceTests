# NTP over SSH against UDP, loopback, 2026-12-05 06:59 UTC

Microsoft Windows NT 10.0.26300.0, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.001 | 0.103 | 0.496 | 2.910 | 9.441 | 0.563 |
| NTS over UDP | -0.030 | 0.112 | 0.194 | 0.342 | 33.058 | 1.647 |
| NTP over SSH, dedicated | 0.183 | 0.330 | 0.529 | 0.758 | 0.927 | 0.098 |
| NTP over SSH, shared with load | 0.091 | 0.347 | 3.044 | 7.289 | 10.975 | 1.321 |
| NTPv5 over UDP | 0.002 | 0.098 | 0.394 | 1.324 | 3.899 | 0.283 |
| NTPv5 over SSH, dedicated | 0.071 | 0.335 | 0.931 | 1.999 | 3.355 | 0.334 |
| NTPv5 over SSH, shared with load | 0.103 | 0.402 | 3.441 | 8.358 | 28.404 | 1.944 |
| NTP interleaved over UDP | -0.021 | 0.089 | 0.218 | 0.621 | 14.645 | 0.746 |
| NTP interleaved over SSH, dedicated | 0.085 | 0.335 | 0.719 | 3.988 | 15.198 | 0.903 |
| NTP interleaved over SSH, shared with load | 0.105 | 0.452 | 2.770 | 15.195 | 58.078 | 3.588 |
| NTPv5 interleaved over UDP | 0.006 | 0.094 | 0.278 | 1.048 | 26.216 | 1.581 |
| NTPv5 interleaved over SSH, dedicated | 0.093 | 0.332 | 0.679 | 1.499 | 9.212 | 0.558 |
| NTPv5 interleaved over SSH, shared with load | 0.129 | 0.248 | 1.066 | 2.552 | 18.844 | 1.278 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -1.579 | -0.005 | 0.018 | 0.178 | 1.228 | 0.147 |
| NTS over UDP | -16.487 | -0.017 | -0.005 | 0.017 | 0.073 | 0.824 |
| NTP over SSH, dedicated | -0.226 | 0.062 | 0.109 | 0.196 | 0.334 | 0.037 |
| NTP over SSH, shared with load | -3.420 | -0.006 | 0.477 | 1.851 | 5.229 | 0.611 |
| NTPv5 over UDP | -0.787 | -0.007 | 0.042 | 0.289 | 1.889 | 0.136 |
| NTPv5 over SSH, dedicated | -0.260 | 0.068 | 0.187 | 0.542 | 1.335 | 0.118 |
| NTPv5 over SSH, shared with load | -13.994 | -0.002 | 0.482 | 2.004 | 3.744 | 0.978 |
| NTP interleaved over UDP | -1.164 | -0.002 | 0.011 | 0.157 | 6.636 | 0.340 |
| NTP interleaved over SSH, dedicated | -7.398 | 0.078 | 0.172 | 1.001 | 2.847 | 0.450 |
| NTP interleaved over SSH, shared with load | -8.382 | -0.006 | 0.823 | 1.861 | 27.863 | 1.759 |
| NTPv5 interleaved over UDP | -0.467 | -0.005 | 0.011 | 0.134 | 12.969 | 0.719 |
| NTPv5 interleaved over SSH, dedicated | -1.587 | 0.066 | 0.144 | 0.395 | 2.364 | 0.158 |
| NTPv5 interleaved over SSH, shared with load | -7.820 | -0.003 | 0.103 | 0.491 | 2.286 | 0.523 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.007 | 0.194 | 0.548 | 1.579 | 0.143 |
| NTS over UDP | 0.001 | 0.017 | 0.060 | 0.142 | 16.487 | 0.823 |
| NTP over SSH, dedicated | 0.000 | 0.062 | 0.110 | 0.198 | 0.334 | 0.035 |
| NTP over SSH, shared with load | 0.001 | 0.053 | 1.245 | 2.854 | 5.229 | 0.558 |
| NTPv5 over UDP | 0.000 | 0.009 | 0.138 | 0.501 | 1.889 | 0.130 |
| NTPv5 over SSH, dedicated | 0.000 | 0.069 | 0.216 | 0.542 | 1.335 | 0.112 |
| NTPv5 over SSH, shared with load | 0.000 | 0.067 | 1.466 | 3.922 | 13.994 | 0.928 |
| NTP interleaved over UDP | 0.000 | 0.005 | 0.064 | 0.267 | 6.636 | 0.339 |
| NTP interleaved over SSH, dedicated | 0.001 | 0.080 | 0.190 | 1.750 | 7.398 | 0.439 |
| NTP interleaved over SSH, shared with load | 0.000 | 0.090 | 1.014 | 7.354 | 27.863 | 1.716 |
| NTPv5 interleaved over UDP | 0.000 | 0.008 | 0.072 | 0.285 | 12.969 | 0.716 |
| NTPv5 interleaved over SSH, dedicated | 0.000 | 0.067 | 0.168 | 0.444 | 2.364 | 0.150 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.028 | 0.356 | 0.956 | 7.820 | 0.513 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.003 | 0.032 | 0.230 | 0.230 | 0.034 |
| NTS over UDP | 0.002 | 0.011 | 0.073 | 0.158 | 0.158 | 0.026 |
| NTP over SSH, dedicated | 0.008 | 0.064 | 0.093 | 0.104 | 0.127 | 0.017 |
| NTP over SSH, shared with load | 0.001 | 0.018 | 0.080 | 0.227 | 0.295 | 0.036 |
| NTPv5 over UDP | 0.000 | 0.005 | 0.129 | 0.142 | 0.142 | 0.034 |
| NTPv5 over SSH, dedicated | 0.000 | 0.065 | 0.080 | 0.091 | 0.091 | 0.014 |
| NTPv5 over SSH, shared with load | 0.000 | 0.017 | 0.056 | 0.087 | 0.209 | 0.021 |
| NTP interleaved over UDP | 0.000 | 0.002 | 0.090 | 0.175 | 0.175 | 0.030 |
| NTP interleaved over SSH, dedicated | 0.003 | 0.071 | 0.089 | 0.093 | 0.095 | 0.015 |
| NTP interleaved over SSH, shared with load | 0.001 | 0.016 | 0.097 | 0.194 | 0.210 | 0.033 |
| NTPv5 interleaved over UDP | 0.000 | 0.003 | 0.046 | 0.165 | 0.165 | 0.032 |
| NTPv5 interleaved over SSH, dedicated | 0.001 | 0.065 | 0.081 | 0.084 | 0.089 | 0.018 |
| NTPv5 interleaved over SSH, shared with load | 0.001 | 0.015 | 0.038 | 0.056 | 0.279 | 0.025 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 16, of them 34 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 9, of them 45 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 114875 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 11, of them 52 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 116577 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 8, of them 25 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 105642 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 11, of them 51 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 162610 messages of 4000 octets answered in the other channel meanwhile
