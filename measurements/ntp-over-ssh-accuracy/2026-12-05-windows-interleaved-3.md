# NTP over SSH against UDP, loopback, 2026-12-05 05:36 UTC

Microsoft Windows NT 10.0.26300.0, 16 processors, .NET 11.0.0; 400 samples per path, one every 20 ms; clock filter over 8 samples. All values in milliseconds.

## Round-trip delay

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.062 | 0.142 | 1.432 | 7.174 | 26.367 | 2.053 |
| NTS over UDP | 0.070 | 0.205 | 1.084 | 9.151 | 20.163 | 1.682 |
| NTP over SSH, dedicated | 0.241 | 0.420 | 1.753 | 9.204 | 40.522 | 2.872 |
| NTP over SSH, shared with load | 0.111 | 0.823 | 5.211 | 15.613 | 26.182 | 2.737 |
| NTPv5 over UDP | 0.049 | 0.176 | 0.752 | 3.561 | 7.982 | 0.625 |
| NTPv5 over SSH, dedicated | 0.110 | 0.340 | 0.785 | 1.396 | 6.658 | 0.398 |
| NTPv5 over SSH, shared with load | 0.093 | 0.462 | 4.034 | 13.752 | 53.046 | 3.270 |
| NTP interleaved over UDP | 0.031 | 0.154 | 0.898 | 4.660 | 9.150 | 0.828 |
| NTP interleaved over SSH, dedicated | 0.237 | 0.376 | 2.109 | 5.680 | 30.639 | 1.763 |
| NTP interleaved over SSH, shared with load | 0.080 | 0.982 | 4.822 | 21.482 | 46.168 | 4.402 |
| NTPv5 interleaved over UDP | 0.021 | 0.160 | 1.190 | 4.136 | 6.708 | 0.684 |
| NTPv5 interleaved over SSH, dedicated | 0.094 | 0.357 | 1.343 | 2.693 | 5.448 | 0.516 |
| NTPv5 interleaved over SSH, shared with load | 0.094 | 1.298 | 7.464 | 27.505 | 115.392 | 6.841 |

## Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | -13.138 | 0.004 | 0.255 | 1.087 | 4.713 | 0.993 |
| NTS over UDP | -9.810 | 0.022 | 0.181 | 1.469 | 8.739 | 0.834 |
| NTP over SSH, dedicated | -4.240 | 0.083 | 0.465 | 1.896 | 20.079 | 1.116 |
| NTP over SSH, shared with load | -12.916 | -0.014 | 0.947 | 3.294 | 8.805 | 1.387 |
| NTPv5 over UDP | -3.903 | 0.030 | 0.172 | 0.903 | 2.125 | 0.282 |
| NTPv5 over SSH, dedicated | -0.708 | 0.078 | 0.215 | 0.543 | 3.054 | 0.183 |
| NTPv5 over SSH, shared with load | -7.730 | -0.016 | 0.869 | 2.064 | 4.938 | 0.890 |
| NTP interleaved over UDP | -2.512 | 0.051 | 0.317 | 1.290 | 4.460 | 0.359 |
| NTP interleaved over SSH, dedicated | -3.733 | 0.089 | 0.720 | 1.605 | 15.101 | 0.868 |
| NTP interleaved over SSH, shared with load | -15.001 | -0.025 | 1.195 | 8.900 | 22.748 | 2.244 |
| NTPv5 interleaved over UDP | -3.255 | 0.056 | 0.328 | 1.150 | 2.468 | 0.297 |
| NTPv5 interleaved over SSH, dedicated | -2.492 | 0.084 | 0.449 | 0.958 | 2.192 | 0.240 |
| NTPv5 interleaved over SSH, shared with load | -16.628 | -0.016 | 1.526 | 4.382 | 56.502 | 3.384 |

## Error of the offset, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.014 | 0.465 | 3.108 | 13.138 | 0.978 |
| NTS over UDP | 0.000 | 0.027 | 0.331 | 4.422 | 9.810 | 0.821 |
| NTP over SSH, dedicated | 0.003 | 0.088 | 0.589 | 3.384 | 20.079 | 1.098 |
| NTP over SSH, shared with load | 0.001 | 0.195 | 1.935 | 7.698 | 12.916 | 1.287 |
| NTPv5 over UDP | 0.000 | 0.032 | 0.241 | 1.316 | 3.903 | 0.274 |
| NTPv5 over SSH, dedicated | 0.002 | 0.078 | 0.222 | 0.612 | 3.054 | 0.180 |
| NTPv5 over SSH, shared with load | 0.000 | 0.091 | 1.458 | 3.766 | 7.730 | 0.812 |
| NTP interleaved over UDP | 0.000 | 0.052 | 0.367 | 1.845 | 4.460 | 0.349 |
| NTP interleaved over SSH, dedicated | 0.007 | 0.090 | 0.838 | 2.683 | 15.101 | 0.856 |
| NTP interleaved over SSH, shared with load | 0.001 | 0.224 | 2.024 | 9.773 | 22.748 | 2.132 |
| NTPv5 interleaved over UDP | 0.001 | 0.058 | 0.431 | 1.333 | 3.255 | 0.284 |
| NTPv5 interleaved over SSH, dedicated | 0.001 | 0.086 | 0.485 | 1.111 | 2.492 | 0.222 |
| NTPv5 interleaved over SSH, shared with load | 0.001 | 0.364 | 2.908 | 12.963 | 56.502 | 3.259 |

## Error of the offset after the clock filter, absolute

| Path | min | median | p95 | p99 | max | std. dev. |
|---|---:|---:|---:|---:|---:|---:|
| NTP over UDP | 0.000 | 0.004 | 0.010 | 0.018 | 0.027 | 0.004 |
| NTS over UDP | 0.000 | 0.010 | 0.024 | 0.034 | 0.037 | 0.007 |
| NTP over SSH, dedicated | 0.039 | 0.078 | 0.113 | 0.119 | 0.159 | 0.015 |
| NTP over SSH, shared with load | 0.002 | 0.023 | 0.183 | 0.262 | 0.336 | 0.056 |
| NTPv5 over UDP | 0.001 | 0.018 | 0.032 | 0.039 | 0.052 | 0.011 |
| NTPv5 over SSH, dedicated | 0.006 | 0.067 | 0.083 | 0.085 | 0.107 | 0.017 |
| NTPv5 over SSH, shared with load | 0.000 | 0.014 | 0.065 | 0.191 | 0.446 | 0.039 |
| NTP interleaved over UDP | 0.000 | 0.036 | 0.053 | 0.064 | 0.067 | 0.013 |
| NTP interleaved over SSH, dedicated | 0.043 | 0.078 | 0.091 | 0.097 | 0.122 | 0.011 |
| NTP interleaved over SSH, shared with load | 0.001 | 0.027 | 0.153 | 0.348 | 0.366 | 0.059 |
| NTPv5 interleaved over UDP | 0.002 | 0.040 | 0.055 | 0.059 | 0.060 | 0.011 |
| NTPv5 interleaved over SSH, dedicated | 0.002 | 0.076 | 0.089 | 0.094 | 0.105 | 0.012 |
| NTPv5 interleaved over SSH, shared with load | 0.002 | 0.045 | 0.381 | 0.550 | 0.819 | 0.135 |

## Counts

- NTP over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTS over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 78167 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 93776 messages of 4000 octets answered in the other channel meanwhile
- NTP interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTP interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 77699 messages of 4000 octets answered in the other channel meanwhile
- NTPv5 interleaved over UDP: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, dedicated: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks
- NTPv5 interleaved over SSH, shared with load: 400 samples, 0 failed queries; T1 after the server's T2 in 0, of them 0 of the clock filter's 393 picks; T3 after the client's T4 in 0, of them 0 picks; 63578 messages of 4000 octets answered in the other channel meanwhile

