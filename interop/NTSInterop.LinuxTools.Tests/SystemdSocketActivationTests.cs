using System.Diagnostics;
using System.Reflection;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtsKe;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Norn.NTS;

namespace NTSInterop.LinuxTools.Tests
{

    /// <summary>
    /// <c>norn serve</c> under socket activation with real file descriptors: inside WSL, started by
    /// systemd's own <c>systemd-socket-activate</c>, which binds the sockets, waits for the first
    /// datagram, and execs the service with LISTEN_PID, LISTEN_FDS and LISTEN_FDNAMES set and the
    /// sockets from file descriptor 3 on - what a .socket unit does, without systemd as PID 1, which
    /// WSL does not run.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Two of them, one inside the other, as one unit with a ListenDatagram= and a ListenStream=:
    /// systemd-socket-activate listens on one kind at a time, and passes on what it was handed
    /// itself. The outer one binds UDP and wakes on the first request; the inner one takes that
    /// socket as file descriptor 3, binds TCP as 4, names both with --fdname, and wakes at once,
    /// as the request still waits in the UDP socket. norn is the same process all along - every
    /// step an exec - so its exit code is that of the process started here.
    /// </para>
    /// <para>
    /// norn is published for linux-x64, self-contained, because WSL has no .NET 11, and asked from
    /// Windows by this suite's own clients at the address of the VM. What the hermetic tests
    /// cannot show and this does: a socket made from a real inherited file descriptor, Norn's
    /// <c>SystemdSockets.FromEnvironment</c> reading the environment of a real activation, the
    /// request that woke the service answered by it, and SIGTERM - how systemd stops a service -
    /// ending it cleanly.
    /// </para>
    /// </remarks>
    [TestFixture]
    [Category(TestCategories.Wsl)]
    [Category(TestCategories.Slow)]
    public class SystemdSocketActivationTests
    {

        private String? directory;


        #region Set up and tear down

        /// <summary>
        /// norn, published for linux-x64 and copied into a directory of its own inside WSL, where
        /// it may be executed.
        /// </summary>
        [OneTimeSetUp]
        public void PublishNorn()
        {

            TestEnvironment.RequireWsl("systemd-socket-activate", "ss");

            var project   = typeof(SystemdSocketActivationTests).Assembly.
                                GetCustomAttributes<AssemblyMetadataAttribute>().
                                FirstOrDefault(attribute => attribute.Key == "NornCLIProject")?.Value
                                    ?? throw new InvalidOperationException("the build did not record where NornCLI is");

            var published = Path.Combine(Path.GetTempPath(), $"norn-linux-x64-{Guid.NewGuid():N}");

            // An artifacts path of its own, so that publishing for another runtime leaves the obj
            // and bin directories of the ordinary build alone. No build servers: the MSBuild nodes
            // kept for reuse inherit the standard output and error of the publish and hold them
            // open until they leave, idle, many minutes later - on Linux, where the nightly's
            // interop step waited 15 minutes for the end of an output whose process had ended.
            var publish   = Dotnet([ "publish", Path.GetFullPath(project),
                                     "-c", "Release", "-r", "linux-x64", "--self-contained",
                                     "--artifacts-path", Path.Combine(published, "artifacts"),
                                     "-o", Path.Combine(published, "norn"),
                                     "--disable-build-servers",
                                     "-nologo" ],
                                   TimeSpan.FromMinutes(5));

            if (publish.ExitCode != 0)
                Assert.Fail($"norn could not be published for linux-x64:\n{publish.Output}");

            directory = $"/tmp/norn-socket-activation-{Guid.NewGuid():N}";

            var copy  = Wsl.Run($"set -e; mkdir -p {directory}; cp -r '{Wsl.ToWslPath(Path.Combine(published, "norn"))}'/. {directory}/; " +
                                $"chmod +x {directory}/norn; {directory}/norn --version",
                                TimeSpan.FromMinutes(2));

            try { Directory.Delete(published, recursive: true); } catch { }

            if (!copy.Success)
                Assert.Fail($"norn does not run inside WSL:\n{copy}");

        }

        [OneTimeTearDown]
        public void RemoveNorn()
        {
            if (directory is not null)
                Wsl.Run($"rm -rf {directory}; true", TimeSpan.FromSeconds(30));
        }

        #endregion


        #region The sockets of a unit: answered, and SIGTERM

        /// <summary>
        /// The sockets named as a unit names them with FileDescriptorName=, or left with the name of
        /// their unit and sorted by their kind: the request that woke the service is answered on the
        /// UDP socket handed over, the key exchange on the TCP one names the port of the UDP one
        /// (not 123, and no host, as none was given to advertise), NTS is answered with its cookies,
        /// and SIGTERM ends norn with 0 after it shut down.
        /// </summary>
        [TestCase("ntp:nts-ke",              TestName = "UnderSocketActivation_NornServeAnswers_AndEndsOnSIGTERM(named ntp and nts-ke)")]
        [TestCase("norn.socket:norn.socket", TestName = "UnderSocketActivation_NornServeAnswers_AndEndsOnSIGTERM(named after the unit, by kind)")]
        public async Task UnderSocketActivation_NornServeAnswers_AndEndsOnSIGTERM(String FileDescriptorNames)
        {

            await using var activated = await Activated.StartAsync(directory!, FileDescriptorNames);

            var host     = Wsl.VmAddress ?? throw new InvalidOperationException("no address of the VM");

            // The request that wakes the service: it waits in the socket while norn starts.
            var request  = RawNtpPacket.ClientRequest();
            var response = RawNtpExchange.TryExchange(request, host, activated.NTPPort, timeout: TimeSpan.FromSeconds(30));

            Assert.That(response, Is.Not.Null, $"no answer to the request that woke the service\n{activated.Output()}");

            Assert.Multiple(() => {
                Assert.That(response!.Mode,            Is.EqualTo(RawNtpMode.Server),         "the mode of the answer");
                Assert.That(response.OriginTimestamp,  Is.EqualTo(request.TransmitTimestamp), "the answer is to another request");
            });

            var exchange = await RawNtsKeClient.ExchangeAsync(host, activated.NTSKEPort, RawNtsKeCodec.ClientRequest(), TimeSpan.FromSeconds(10));

            Assert.That(exchange.HandshakeSucceeded, Is.True, $"the key exchange on the TCP socket handed over\n{exchange}\n{activated.Output()}");

            var ports    = exchange.RecordsOfType(RawNtsKeRecordTypes.Ntpv4PortNegotiation).ToArray();

            Assert.Multiple(() => {
                Assert.That(exchange.FirstRecordOfType(RawNtsKeRecordTypes.NewCookieForNtpv4),  Is.Not.Null,           $"cookies\n{exchange}");
                Assert.That(ports,                                                              Has.Length.EqualTo(1), $"one NTPv4 Port Negotiation record\n{exchange}");
                Assert.That(ports.Length == 1 ? (UInt16) ((ports[0].Body[0] << 8) | ports[0].Body[1]) : 0,
                                                                                                Is.EqualTo(activated.NTPPort.ToUInt16()), "the port named is that of the UDP socket handed over");
                Assert.That(exchange.RecordsOfType(RawNtsKeRecordTypes.Ntpv4ServerNegotiation), Is.Empty,              $"and no host\n{exchange}");
            });

            // NTS end to end, with a client told no NTP port: it asks where the key exchange said.
            var client   = new NTSClient(DomainName.Parse(host),
                                         NTSKE_Port:                  activated.NTSKEPort,
                                         IPVersionPreference:         IPVersionPreference.IPv4Only,
                                         Timeout:                     TimeSpan.FromSeconds(10),
                                         RemoteCertificateValidator:  (sender, certificate, chain, tlsClient, policyErrors) => TLSValidationResult.Success());

            using var ke = await client.GetNTSKERecords(RequestNTSPublicKeys: false);

            Assert.That(ke.Success, Is.True, $"NTS-KE: {ke.ErrorMessage}");

            var query    = await client.QueryTime(NTSKEResponse: ke.Response!, Timeout: TimeSpan.FromSeconds(10));

            Assert.That(query.Success, Is.True, $"NTS: {query.ErrorMessage}");

            var exitCode = await activated.TerminateAsync();
            var output   = activated.Output();

            Assert.Multiple(() => {
                Assert.That(exitCode,  Is.Zero,                                                          $"the exit code after SIGTERM\n{output}");
                Assert.That(output,    Does.Contain($":{activated.NTSKEPort}/tcp, handed over by systemd"), "NTS-KE on the socket handed over");
                Assert.That(output,    Does.Contain($":{activated.NTPPort}/udp, handed over by systemd"),   "NTP on the socket handed over");
                Assert.That(output,    Does.Contain("Shutting down."),                                      "shut down, rather than killed");
            });

        }

        #endregion

        #region A socket for SSH

        /// <summary>
        /// A unit that hands <c>norn serve</c> a socket named "ssh" expects an SSH listener it has
        /// not: norn ends with 1 and says why, rather than leave the socket unanswered.
        /// </summary>
        [Test]
        public async Task UnderSocketActivation_ASocketForSSH_EndsNornServeWithOne()
        {

            await using var activated = await Activated.StartAsync(directory!, "ntp:ssh");

            var host = Wsl.VmAddress ?? throw new InvalidOperationException("no address of the VM");

            // Wakes it; no answer is expected.
            RawNtpExchange.TryExchange(RawNtpPacket.ClientRequest(), host, activated.NTPPort, timeout: TimeSpan.FromSeconds(2));

            var exitCode = await activated.WaitForExitAsync(TimeSpan.FromSeconds(30));
            var output   = activated.Output();

            Assert.Multiple(() => {
                Assert.That(exitCode,  Is.EqualTo(1),             $"the exit code\n{output}");
                Assert.That(output,    Does.Contain("'ssh'"),     "says which socket");
            });

        }

        #endregion


        #region (private) Activated

        /// <summary>
        /// norn serve under two systemd-socket-activate inside WSL, from start to SIGTERM.
        /// </summary>
        private sealed class Activated : IAsyncDisposable
        {

            private readonly String   directory;
            private readonly Process  process;

            public IPPort NTPPort    { get; }
            public IPPort NTSKEPort  { get; }

            private Activated(String directory, Process process, IPPort ntpPort, IPPort ntsKEPort)
            {
                this.directory  = directory;
                this.process    = process;
                this.NTPPort    = ntpPort;
                this.NTSKEPort  = ntsKEPort;
            }

            public static async Task<Activated> StartAsync(String nornDirectory, String fileDescriptorNames)
            {

                var ntpPort    = IPPort.Parse((UInt16) Random.Shared.Next(40000, 45000));
                var ntsKEPort  = IPPort.Parse((UInt16) Random.Shared.Next(45000, 50000));
                var directory  = $"{nornDirectory}/run-{Guid.NewGuid():N}";

                Wsl.Run($"mkdir -p {directory}", TimeSpan.FromSeconds(15));

                // exec all the way: the pid written is that of norn in the end.
                var process    = Wsl.StartDetached($"cd {directory} && echo $$ > serve.pid && " +
                                                   $"exec systemd-socket-activate --datagram --listen=0.0.0.0:{ntpPort} -- " +
                                                   $"systemd-socket-activate --listen=0.0.0.0:{ntsKEPort} --fdname={fileDescriptorNames} -- " +
                                                   $"{nornDirectory}/norn serve --quiet > {directory}/serve.out 2>&1",
                                                   asRoot: false);

                var activated  = new Activated(directory, process, ntpPort, ntsKEPort);
                var deadline   = DateTime.UtcNow + TimeSpan.FromSeconds(15);

                while (DateTime.UtcNow < deadline)
                {

                    var listening = Wsl.Run($"ss -lnu 2>/dev/null | grep -c ':{ntpPort} ' || true", TimeSpan.FromSeconds(10));

                    if (Int32.TryParse(listening.StdOut.Trim(), out var count) && count >= 1)
                        return activated;

                    if (process.HasExited)
                        break;

                    await Task.Delay(TimeSpan.FromMilliseconds(200));

                }

                var output = activated.Output();
                await activated.DisposeAsync();

                Assert.Fail($"systemd-socket-activate is not listening on UDP port {ntpPort}\n{output}");
                return activated;

            }

            /// <summary>
            /// What systemd-socket-activate and norn wrote.
            /// </summary>
            public String Output()
                => Wsl.Run($"cat {directory}/serve.out 2>/dev/null; true", TimeSpan.FromSeconds(15)).StdOut;

            /// <summary>
            /// SIGTERM, as systemd stops a service, and the exit code it ends with.
            /// </summary>
            public Task<Int32?> TerminateAsync()
            {
                Wsl.Run($"kill -TERM $(cat {directory}/serve.pid)", TimeSpan.FromSeconds(15));
                return WaitForExitAsync(TimeSpan.FromSeconds(30));
            }

            /// <summary>
            /// The exit code, or null when it did not end in time.
            /// </summary>
            public async Task<Int32?> WaitForExitAsync(TimeSpan Timeout)
            {

                using var timeout = new CancellationTokenSource(Timeout);

                try
                {
                    await process.WaitForExitAsync(timeout.Token);
                    return process.ExitCode;
                }
                catch (OperationCanceledException)
                {
                    return null;
                }

            }

            public async ValueTask DisposeAsync()
            {

                Wsl.Run($"test -f {directory}/serve.pid && kill -KILL $(cat {directory}/serve.pid) 2>/dev/null; rm -rf {directory}; true",
                        TimeSpan.FromSeconds(15));

                try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch { }

                await Task.CompletedTask;
                process.Dispose();

            }

        }

        #endregion


        #region (private static) Dotnet(Arguments, Timeout)

        /// <summary>
        /// Run the dotnet host this test runs on, with the given arguments, and what it printed.
        /// </summary>
        private static (Int32 ExitCode, String Output) Dotnet(IEnumerable<String> Arguments, TimeSpan Timeout)
        {

            var startInfo = new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet") {
                                RedirectStandardOutput  = true,
                                RedirectStandardError   = true,
                                UseShellExecute         = false
                            };

            foreach (var argument in Arguments)
                startInfo.ArgumentList.Add(argument);

            // What the test run's own MSBuild left in the environment would steer the publish.
            foreach (var name in new[] { "MSBUILD_EXE_PATH", "MSBuildExtensionsPath", "MSBuildSDKsPath", "MSBuildLoadMicrosoftTargetsReadOnly" })
                startInfo.Environment.Remove(name);

            startInfo.Environment["DOTNET_CLI_UI_LANGUAGE"]  = "en";

            // As --disable-build-servers does, for a node started all the same.
            startInfo.Environment["MSBUILDDISABLENODEREUSE"] = "1";

            using var process = Process.Start(startInfo)
                                    ?? throw new InvalidOperationException("dotnet could not be started");

            var stdOut = process.StandardOutput.ReadToEndAsync();
            var stdErr = process.StandardError. ReadToEndAsync();

            if (!process.WaitForExit(Timeout))
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                return (-1, $"timeout after {Timeout}\n{Printed(stdOut)}\n{Printed(stdErr)}");
            }

            return (process.ExitCode, $"{Printed(stdOut)}\n{Printed(stdErr)}");

        }

        /// <summary>
        /// What dotnet printed, once the output has ended - within a minute of its end. A process it
        /// started and left running may hold the output open after dotnet itself has ended; waiting
        /// for that cost the nightly 15 minutes once.
        /// </summary>
        private static String Printed(Task<String> Output)

            => Output.Wait(TimeSpan.FromMinutes(1))
                   ? Output.Result
                   : "(its output was still held open, a minute after dotnet had ended, by a process it started)";

        #endregion

    }

}
