# Working on NTSConformanceTests

`NTSConformanceTests` is an adversarial conformance and interoperability test
suite for [Norn](libs/Norn), the Vanaheimr NTP/NTS implementation on .NET 11,
together with three standalone command line tools (`nts-server-report`,
`nts-load-test`, `evil-time-server`) and release packaging for them and `norn`.
Use English for code, comments, documentation and commit messages.

## Find the right file

| Area | Where |
| --- | --- |
| Shared MSBuild settings and release version | `build/CommonTestSettings.props` (imported by tier `Directory.Build.props`, never placed at repo root so submodule builds stay unaffected) |
| Release packaging | `build/package.sh`, `.github/workflows/release.yml` |
| Independent RFC 5905 / 7822 / AES-SIV codec | `src/NTSConformance.Core/RawNtp/` |
| Independent NTPv5 (draft-ietf-ntp-ntpv5-10) codec | `src/NTSConformance.Core/RawNtpV5/` |
| Independent NTS-KE codec, scripted servers, HKDF, SSH Key Binding | `src/NTSConformance.Core/RawNtsKe/` |
| Independent NTP over SSH & NTP over TLS codecs | `src/NTSConformance.Core/RawNtpOverSsh/`, `src/NTSConformance.Core/RawNtpOverTls/` |
| Independent RFC 10049 Roughtime codec & scripted server | `src/NTSConformance.Core/RawRoughtime/` |
| Fixtures (Norn, chrony, ntpd-rs, NTPv5 peers, OpenSSH, certs) | `src/NTSConformance.Core/Fixtures/` |
| Adversarial lying server (46 NTP/NTS + 18 Roughtime tricks) & CLI | `src/NTSConformance.Core/Evil/`, `src/EvilTimeServer/` |
| Compliance report scanner & CLI | `src/NTSConformance.Core/Report/`, `src/NTSServerReport/` |
| Private-network load generator & CLI | `src/NTSConformance.Core/Load/`, `src/NTSLoadTest/` |
| Mutation fuzzer & delta shrinker | `src/NTSConformance.Core/Fuzzing/` |
| Offline conformance test assemblies | `conformance/NTSConformance.*.Tests/` (WireFormat, Crypto, NTSKE, Client, Server, Cookies, CLI, Fuzzing) |
| Interop against Linux peers & public NTS servers | `interop/NTSInterop.LinuxTools.Tests/`, `interop/NTSInterop.PublicServers.Tests/` |
| OpenSSH ↔ UDP relay & NTPv5 peer builder | `interop/ntp-over-ssh-relay/`, `interop/setup-ntpv5-peers.sh` |
| Accuracy & UDP send-time measurements | `measurements/` |
| Pinned submodules (system under test & deps) | `libs/Norn`, `libs/Hermod`, `libs/Styx`, `libs/MetrologicalCBOR.NET`, `libs/TOTP.NET` |

## Build and test

You need the .NET 11 SDK and all five submodules initialized
(`git submodule update --init --recursive`). On Windows, enable long paths
(`git config --system core.longpaths true`) before checking out `libs/Hermod`.

Build the whole solution:

```sh
dotnet build NTSConformanceTests.slnx --configuration Release
```

Run the hermetic merge gate (no network, no WSL — must stay green):

```sh
dotnet test NTSConformanceTests.slnx --configuration Release --no-build --filter "TestCategory!=Online&TestCategory!=WSL&TestCategory!=KnownIssue"
```

Run the key-leakage guard in Debug (`Debug.WriteLine` is stripped in Release):

```sh
dotnet test conformance/NTSConformance.Crypto.Tests/NTSConformance.Crypto.Tests.csproj --configuration Debug
```

Other lanes:

- Single area: `dotnet test conformance/NTSConformance.Client.Tests`
- Single fixture: `--filter "FullyQualifiedName~ReplayRejectionTests"`
- Fuzzing with a random seed: set `NTS_FUZZ_SEED=random` and `NTS_FUZZ_FACTOR=20` before running `conformance/NTSConformance.Fuzzing.Tests`
- Linux peer interop (native on Linux, via WSL on Windows): `--filter "TestCategory=WSL"` (`NTS_INTEROP_SKIPS=fail` turns any skipped check into a failure)
- Public NTS servers: `--filter "TestCategory=Online"`
- Measurements (`[Explicit]`): `--filter "TestCategory=Measurement"`

CI (`ci.yml`) gates every push on Windows (SChannel) and Debian 13 (OpenSSL)
against the pinned submodules. `nightly.yml` runs the Linux interop peers,
20x random-seed fuzzing, upstream `chrony`/`ntpd-rs`, and referee jobs against
`master` of all five submodules.

## Rules to keep

- **Keep the reference codec independent.** `RawNtp`, `RawNtpV5`, `RawNtsKe`,
  `RawAesSiv` and `RawHkdf` are written from the RFCs on BCL primitives alone
  and must never share protocol or crypto code with Norn. A disagreement between
  the two is evidence; self-consistency proves nothing.
- **Pin deviations honestly.** When a new RFC deviation is found in Norn, write
  a failing test first, tag it `[Category(TestCategories.KnownIssue)]` while it
  is being fixed, and remove the tag once Norn conforms. Fix Norn in `libs/Norn`,
  not by weakening assertions here.
- **NUnit 4/5 constraint model only** (`Assert.That`, `Assert.Multiple`) — never
  `ClassicAssert`. Use guard clauses rather than null-forgiving operators.
- **Cite the specification and explain why.** Fixture doc comments name the RFC
  or draft section and why the rule matters. Failure messages carry evidence
  (decoded fields, hex dumps, server logs) rather than bare boolean mismatches.
- **Keep tests hermetic and deterministic.** Pass `MasterKeysFilePath: null` to
  `NTSServer` fixtures so tests never persist secrets to `masterKeys.json`.
  Inject `TestClock` or `ManualClock` instead of tolerating wall-clock drift,
  and allocate ports via `FreePort`.
- **Keep tools safe.** `nts-load-test` must continue to refuse public addresses;
  `nts-server-report` must stay gentle (rate-limited, non-destructive).
- **Submodule pins vs. working code.** Do not commit a submodule pointer that
  does not exist on the submodule's public `origin` remote — GitHub Actions
  checks out submodules recursively from GitHub.

## Style

Match `.editorconfig` and the surrounding Vanaheimr house style: block-scoped
namespaces (`csharp_style_namespace_declarations = block_scoped`), framework
type names (`String`, `UInt16`, `Boolean`), PascalCase parameters, aligned
columns, `#region` blocks and XML documentation on public members. Global
aliases in `build/CommonTestSettings.props` bind unqualified `IPAddress` and
`IPEndPoint` to `System.Net.*`; qualify Hermod's types explicitly when needed.
Comments explain why, not what.

## Prepare the change

- Update [README.md](README.md) (especially the RFC coverage tables and test
  counts) and [CHANGELOG.md](CHANGELOG.md) when user-facing tools or coverage
  change.
- Commit subjects are sentences stating what is true now; the body explains why.
- Vulnerabilities are reported privately. See [SECURITY.md](SECURITY.md).
- Report which lanes you ran and which you skipped.
