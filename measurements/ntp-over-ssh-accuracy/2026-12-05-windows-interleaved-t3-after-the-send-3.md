# NTP over SSH against UDP, loopback, 2026-12-05 04:51 UTC

Microsoft Windows NT 10.0.26300.0, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.048 | 0.164 | 0.290 | 0.694 | 8.669 | 0.446 |
| NTS over UDP | 0.067 | 0.174 | 0.347 | 0.769 | 13.062 | 0.733 |
| NTP over SSH, dedicated | 0.209 | 0.344 | 0.591 | 1.434 | 4.137 | 0.284 |
| NTP over SSH, shared with load | 0.108 | 0.288 | 0.922 | 2.123 | 2.417 | 0.333 |
| NTPv5 over UDP | 0.048 | 0.164 | 0.257 | 0.356 | 0.998 | 0.084 |
| NTPv5 over SSH, dedicated | 0.108 | 0.327 | 0.528 | 0.855 | 2.153 | 0.144 |
| NTPv5 over SSH, shared with load | 0.095 | 0.342 | 2.352 | 8.732 | 16.208 | 1.519 |
| NTP interleaved over UDP | 0.028 | 0.188 | 0.275 | 0.828 | 2.680 | 0.171 |
| NTP interleaved over SSH, dedicated | 0.061 | 0.277 | 0.538 | 1.754 | 10.438 | 0.621 |
| NTP interleaved over SSH, shared with load | 0.004 | 0.170 | 0.846 | 1.491 | 1.788 | 0.270 |
| NTPv5 interleaved over UDP | 0.058 | 0.192 | 0.427 | 6.123 | 88.490 | 5.140 |
| NTPv5 interleaved over SSH, dedicated | 0.072 | 0.267 | 0.425 | 0.659 | 17.968 | 0.924 |
| NTPv5 interleaved over SSH, shared with load | 0.039 | 0.239 | 1.983 | 4.998 | 16.535 | 1.378 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -1.062 | 0.016 | 0.059 | 0.182 | 4.146 | 0.217 |
| NTS over UDP | -0.494 | 0.004 | 0.048 | 0.190 | 6.145 | 0.351 |
| NTP over SSH, dedicated | -1.647 | 0.063 | 0.114 | 0.274 | 1.305 | 0.125 |
| NTP over SSH, shared with load | -1.073 | -0.005 | 0.177 | 0.716 | 0.845 | 0.169 |
| NTPv5 over UDP | -0.400 | 0.008 | 0.044 | 0.071 | 0.188 | 0.036 |
| NTPv5 over SSH, dedicated | -0.280 | 0.060 | 0.109 | 0.251 | 0.358 | 0.050 |
| NTPv5 over SSH, shared with load | -5.299 | -0.006 | 0.655 | 1.887 | 7.929 | 0.723 |
| NTP interleaved over UDP | -0.471 | 0.076 | 0.116 | 0.253 | 1.310 | 0.081 |
| NTP interleaved over SSH, dedicated | -2.175 | 0.097 | 0.174 | 0.695 | 5.164 | 0.296 |
| NTP interleaved over SSH, shared with load | -0.731 | 0.041 | 0.203 | 0.644 | 0.856 | 0.137 |
| NTPv5 interleaved over UDP | -6.869 | 0.076 | 0.149 | 0.639 | 44.207 | 2.573 |
| NTPv5 interleaved over SSH, dedicated | -2.020 | 0.089 | 0.164 | 0.274 | 8.927 | 0.459 |
| NTPv5 interleaved over SSH, shared with load | -5.139 | 0.034 | 0.472 | 1.243 | 7.616 | 0.663 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.021 | 0.063 | 0.229 | 4.146 | 0.214 |
| NTS over UDP | 0.000 | 0.018 | 0.063 | 0.193 | 6.145 | 0.349 |
| NTP over SSH, dedicated | 0.000 | 0.063 | 0.120 | 0.359 | 1.647 | 0.117 |
| NTP over SSH, shared with load | 0.000 | 0.033 | 0.356 | 0.748 | 1.073 | 0.146 |
| NTPv5 over UDP | 0.000 | 0.017 | 0.050 | 0.093 | 0.400 | 0.029 |
| NTPv5 over SSH, dedicated | 0.001 | 0.060 | 0.112 | 0.278 | 0.358 | 0.044 |
| NTPv5 over SSH, shared with load | 0.000 | 0.052 | 0.878 | 4.157 | 7.929 | 0.684 |
| NTP interleaved over UDP | 0.002 | 0.076 | 0.117 | 0.348 | 1.310 | 0.079 |
| NTP interleaved over SSH, dedicated | 0.014 | 0.097 | 0.193 | 0.828 | 5.164 | 0.289 |
| NTP interleaved over SSH, shared with load | 0.003 | 0.048 | 0.273 | 0.731 | 0.856 | 0.120 |
| NTPv5 interleaved over UDP | 0.000 | 0.077 | 0.179 | 2.625 | 44.207 | 2.566 |
| NTPv5 interleaved over SSH, dedicated | 0.001 | 0.089 | 0.176 | 0.291 | 8.927 | 0.456 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.064 | 0.660 | 2.397 | 7.616 | 0.632 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.007 | 0.025 | 0.039 | 0.042 | 0.009 |
| NTS over UDP | 0.000 | 0.010 | 0.020 | 0.025 | 0.029 | 0.005 |
| NTP over SSH, dedicated | 0.006 | 0.066 | 0.084 | 0.096 | 0.114 | 0.015 |
| NTP over SSH, shared with load | 0.000 | 0.015 | 0.041 | 0.066 | 0.066 | 0.013 |
| NTPv5 over UDP | 0.000 | 0.009 | 0.025 | 0.036 | 0.036 | 0.008 |
| NTPv5 over SSH, dedicated | 0.004 | 0.060 | 0.076 | 0.079 | 0.080 | 0.014 |
| NTPv5 over SSH, shared with load | 0.000 | 0.013 | 0.035 | 0.056 | 0.085 | 0.012 |
| NTP interleaved over UDP | 0.002 | 0.057 | 0.078 | 0.092 | 0.092 | 0.014 |
| NTP interleaved over SSH, dedicated | 0.014 | 0.083 | 0.102 | 0.106 | 0.109 | 0.015 |
| NTP interleaved over SSH, shared with load | 0.004 | 0.034 | 0.094 | 0.120 | 0.120 | 0.024 |
| NTPv5 interleaved over UDP | 0.010 | 0.055 | 0.088 | 0.160 | 0.160 | 0.025 |
| NTPv5 interleaved over SSH, dedicated | 0.014 | 0.073 | 0.107 | 0.343 | 0.343 | 0.044 |
| NTPv5 interleaved over SSH, shared with load | 0.000 | 0.030 | 0.112 | 0.185 | 0.186 | 0.034 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 144640 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 119445 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 5, of them 7 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 1, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 22, of them 83 picks; 149156 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 2, of them 16 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 9, of them 24 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 16, of them 56 picks; 116787 messages of 4000 octets answered in the other channel meanwhile

