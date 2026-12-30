using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.Evil;

namespace NTSInterop.LinuxTools.Tests
{

    /// <summary>
    /// <c>chronyd</c> and <c>ntpd-rs</c> against the <see cref="EvilTimeServer"/>: what clients that
    /// share no line of code with Norn make of the same tricks.
    /// </summary>
    /// <remarks>
    /// <para>
    /// This is for the tricks as much as for the clients. That Norn refuses an answer says little
    /// where both ends are of one mind about it; that chronyd measures the honest server and refuses
    /// the one with the wrong key says that the server is right in all but the trick.
    /// </para>
    /// <para>
    /// All tricks at once, each with a server and a daemon of its own: a client that refuses an
    /// answer waits for a better one until its time is up, and one after the other that would be
    /// minutes. A verdict <see cref="EvilVerdict.MustRefuse"/> is asserted; where a client only
    /// should refuse, what it does is written down and is no failure of this suite, which is not the
    /// one to decide it for others.
    /// </para>
    /// <para>
    /// No clock is touched. chronyd runs with <c>-Q</c>, which prints the offset and exits; ntpd-rs
    /// has one source each, fewer than the three it wants to agree before it does anything.
    /// </para>
    /// </remarks>
    [TestFixture]
    [Category(TestCategories.Wsl)]
    [Category(TestCategories.Slow)]
    public class EvilTimeServerTests
    {

        #region Data

        /// <summary>
        /// How long a client gets to take a time or not to.
        /// </summary>
        private const Int32  Seconds           = 12;

        private const String LinuxDirectory    = "/tmp/evil-time-server";

        private String?      hostAddress;
        private String?      directory;

        #endregion

        #region OneTimeSetUp / OneTimeTearDown

        [OneTimeSetUp]
        public void RequireThePath()
        {

            TestEnvironment.RequireWsl();
            TestEnvironment.RequireWslInboundTcp();
            TestEnvironment.RequireWslInboundUdp();

            hostAddress = Wsl.WindowsHostAddress ?? throw new InvalidOperationException("no Windows host address");
            directory   = Path.Combine(Path.GetTempPath(), $"evil-time-server-{Guid.NewGuid():N}");

            Directory.CreateDirectory(directory);

        }

        [OneTimeTearDown]
        public void RemoveTheFiles()
        {
            if (directory is not null)
                Directory.Delete(directory, recursive: true);
        }

        #endregion

        #region Helpers

        /// <summary>
        /// A server the tools can reach.
        /// </summary>
        /// <remarks>
        /// Under WSL that is one on all addresses of this machine, as the address of the virtual
        /// switch is not known to be the only one; the firewall lets in the WSL subnet alone.
        /// </remarks>
        private EvilTimeServer Start(EvilTrick Trick)
            => Start(Trick, hostAddress!);

        private static EvilTimeServer Start(EvilTrick Trick, String Name)

            => new (Trick,
                    Wsl.UsesWslBridge ? IPAddress.Any : IPAddress.Loopback,
                    [ Name ]);


        /// <summary>
        /// Write a file for the tools, and return its path as they see it.
        /// </summary>
        private String FileFor(String Name, String Content)
        {

            var path = Path.Combine(directory!, Name);

            File.WriteAllText(path, Content.ReplaceLineEndings("\n"), new UTF8Encoding(false));

            return Wsl.ToWslPath(path);

        }


        /// <summary>
        /// A line of chrony.conf for the server, and its trust anchor as set <paramref name="Number"/>.
        /// </summary>
        /// <remarks>
        /// A set of its own, as set 0 is the certificate authorities of the system.
        /// </remarks>
        private String ChronySource(EvilTimeServer Server, String Name, Int32 Number = 1, String? Address = null)

            => $"server {Address ?? hostAddress} port {Server.NTPPort} nts ntsport {Server.NTSKEPort} certset {Number} iburst\n" +
               $"ntstrustedcerts {Number} {FileFor($"{Name}.pem", Server.TrustAnchorPem)}\n";


        /// <summary>
        /// Run <c>chronyd -Q</c> once for each configuration, all at the same time.
        /// </summary>
        /// <param name="Configurations">The configurations by name.</param>
        /// <param name="Beside">A command to run beside them, until the last has finished.</param>
        /// <param name="Daemon">Which chronyd.</param>
        /// <returns>What each of them wrote.</returns>
        private Dictionary<String, String> RunChronyd(IReadOnlyDictionary<String, String>  Configurations,
                                                      String?                              Beside = null,
                                                      String                               Daemon = "/usr/sbin/chronyd")
        {

            var script = new StringBuilder($"mkdir -p {LinuxDirectory}/chrony\ncd {LinuxDirectory}/chrony\nCLIENTS=\n");

            if (Beside is not null)
                script.Append($"{Beside} > beside.log 2>&1 &\nBESIDE=$!\nsleep 1\n");

            foreach (var (name, configuration) in Configurations)
            {

                var path = FileFor($"{name}.conf",
                                   configuration +
                                   $"""

                                    port 0
                                    cmdport 0
                                    bindcmdaddress /
                                    pidfile {LinuxDirectory}/chrony/{name}.pid

                                    """);

                script.Append($"{Daemon} -Q -t {Seconds} -u root -f {path} > {name}.log 2>&1 &\nCLIENTS=\"$CLIENTS $!\"\n");

            }

            script.Append("wait $CLIENTS\n");

            if (Beside is not null)
                script.Append("kill $BESIDE\n");

            return RunAndCollect("chrony", script, Configurations.Keys);

        }


        /// <summary>
        /// Run an ntpd-rs for each server, all at the same time, and ask each for its source.
        /// </summary>
        private Dictionary<String, String> RunNtpdRs(IReadOnlyDictionary<String, EvilTimeServer> Servers)
        {

            var script = new StringBuilder($"mkdir -p {LinuxDirectory}/ntpd-rs\ncd {LinuxDirectory}/ntpd-rs\nDAEMONS=\n");
            var status = new StringBuilder();

            foreach (var (name, server) in Servers)
            {

                var path = FileFor($"{name}.toml",
                                   $"""
                                    [observability]
                                    log-level = "info"
                                    observation-path = "{LinuxDirectory}/ntpd-rs/{name}.sock"

                                    [[source]]
                                    mode = "nts"
                                    address = "{hostAddress}:{server.NTSKEPort}"
                                    certificate-authority = "{FileFor($"{name}.pem", server.TrustAnchorPem)}"

                                    """);

                script.Append($"ntp-daemon -c {path} > {name}.daemon 2>&1 &\nDAEMONS=\"$DAEMONS $!\"\n");
                status.Append($"{{ ntp-ctl status -c {path} 2>&1; echo; echo '--- daemon'; cat {name}.daemon; }} > {name}.log\n");

            }

            script.Append($"sleep {Seconds}\n").Append(status).Append("kill $DAEMONS\nwait\n");

            return RunAndCollect("ntpd-rs", script, Servers.Keys);

        }


        private Dictionary<String, String> RunAndCollect(String Tool, StringBuilder Script, IEnumerable<String> Names)
        {

            const String Separator = "=====";

            foreach (var name in Names)
                Script.Append($"echo '{Separator}{name}{Separator}'\ncat {name}.log\n");

            Script.Append($"rm -rf {LinuxDirectory}/{Tool}\nrmdir {LinuxDirectory}\n");

            var result = Wsl.Run($"sh {FileFor($"{Tool}.sh", Script.ToString())}",
                                 TimeSpan.FromSeconds(120),
                                 asRoot: true);

            var parts  = Regex.Split(result.StdOut, $"^{Separator}(.+?){Separator}\\r?$", RegexOptions.Multiline);

            Assert.That(parts, Has.Length.EqualTo(1 + 2 * Names.Count()), result.ToString());

            return Enumerable.Range(0, parts.Length / 2).
                              ToDictionary(i => parts[2 * i + 1],
                                           i => parts[2 * i + 2].Trim());

        }


        /// <summary>
        /// "System clock wrong by 0.000381 seconds (ignored)": the offset, or null.
        /// </summary>
        private static TimeSpan? OffsetByChronyd(String Output)

            => Regex.Match(Output, @"System clock wrong by (-?\d+\.\d+) seconds") is { Success: true } match
                   ? TimeSpan.FromSeconds(Double.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture))
                   : null;


        /// <summary>
        /// Hold what a client measured against the verdict of every trick, and write it down.
        /// </summary>
        /// <param name="Undecided">Tricks that are written down and not judged: of which the client
        /// shows a measurement, but not whether it would go by it, or which it is known to fall for.</param>
        private static void Judge(String                                       Client,
                                  IReadOnlyDictionary<String, EvilTimeServer>  Servers,
                                  IReadOnlyDictionary<String, String>          Outputs,
                                  Func<String, TimeSpan?>                      OffsetOf,
                                  params String[]                              Undecided)
        {

            // Without a request nothing is refused.
            if (Servers["honest"].TimeRequestsAnswered == 0)
                Assert.Ignore($"{Client} never asked the honest server for the time, so nothing can be concluded.\n{Outputs["honest"]}\n" +
                              String.Join("\n", Servers["honest"].Observations));

            Assert.Multiple(() => {

                foreach (var (name, server) in Servers)
                {

                    var offset     = OffsetOf(Outputs[name]);
                    var complaint  = EvilJudge.Complaint(server.Trick, offset);

                    TestContext.Out.WriteLine($"{name,-24} {server.Trick.Verdict,-18} {(offset is TimeSpan measured ? $"offset {measured.TotalSeconds:F3} s" : "no time taken"),-24}" +
                                              $"{(complaint is not null ? "  <-- " + complaint : "")}");

                    if (server.Trick.Verdict != EvilVerdict.ShouldRefuse && !Undecided.Contains(name))
                        Assert.That(complaint, Is.Null, $"{Client} and '{name}' - {server.Trick.Description} ({server.Trick.Reference})\n{Outputs[name]}\n" +
                                                        String.Join("\n", server.Observations));

                    Assert.That(server.PlantedCookiesReceived, Is.Zero, $"{Client} spent the attacker's cookie");
                    Assert.That(server.CookiesSpentTwice,      Is.Zero, $"{Client} spent a cookie twice at '{name}'");

                }

            });

            // Where to stop is for a client to say, as RFC 8915 sets no limit. Written down, as
            // chronyd and Norn have one and ntpd-rs 1.4 took all this server was willing to send.
            TestContext.Out.WriteLine($"\n{Client} took {Servers["endless-key-exchange"].KeyExchangeOctetsSent:N0} octets of an endless key exchange" +
                                      $"{(Servers["endless-key-exchange"].KeyExchangeOctetsSent > EvilTimeServer.MaxKeyExchangeOctets ? ", which is where the server gave up" : "")}.");

        }

        #endregion


        #region Chronyd_SeesThroughTheTricks()

        [Test]
        public async Task Chronyd_SeesThroughTheTricks()
        {

            TestEnvironment.RequireChronyWithNts();

            var servers = EvilTricks.Of(4).ToDictionary(trick => trick.Name, Start);

            try
            {

                var outputs = RunChronyd(servers.ToDictionary(server => server.Key,
                                                              server => ChronySource(server.Value, server.Key)));

                Judge("chronyd", servers, outputs, OffsetByChronyd);

            }
            finally
            {
                await Task.WhenAll(servers.Values.Select(server => server.DisposeAsync().AsTask()));
            }

        }

        #endregion

        #region ChronyNtp5_SeesThroughTheTricksOfNTPv5()

        /// <summary>
        /// What chrony-ntp5 takes, although the draft has a client ignore it: "Flags are all known and
        /// no flag is set that was not also set in the request" (§ 9 step 4). It reads two of the
        /// flags and does not look for others, nor for the NAK (ntp_core.c, commit 4233f42). It is a
        /// prototype, and not for this suite to fail.
        /// </summary>
        private static readonly String[] FlagsNotLookedAt = [ "unknown-flag", "unrequested-interleaved", "nak-with-time" ];

        /// <summary>
        /// The same in NTPv5, by the implementation of the draft's author: the tricks NTPv5 has, after
        /// a key exchange that agreed to it. That chrony-ntp5 takes the time of the honest server is
        /// the independent word on whether this suite's NTPv5 is right in all but the trick.
        /// </summary>
        [Test]
        public async Task ChronyNtp5_SeesThroughTheTricksOfNTPv5()
        {

            TestEnvironment.RequireChronyNtp5();

            var servers = EvilTricks.Of(5).ToDictionary(trick => trick.Name, Start);

            try
            {

                var outputs = RunChronyd(servers.ToDictionary(server => server.Key,
                                                              server => ChronySource(server.Value, server.Key)),
                                         Daemon: TestEnvironment.ChronyNtp5Daemon);

                Judge("chrony-ntp5", servers, outputs, OffsetByChronyd, FlagsNotLookedAt);

                foreach (var (name, server) in servers)
                    Assert.That(server.Observations, Has.None.Contains("in NTPv4"), $"chrony-ntp5 asked '{name}' in NTPv4");

            }
            finally
            {
                await Task.WhenAll(servers.Values.Select(server => server.DisposeAsync().AsTask()));
            }

        }

        #endregion

        #region NtpdRs_SeesThroughTheTricks()

        /// <summary>
        /// Servers that say of themselves that they are not to be used. ntpd-rs measures them all
        /// the same and lists the offset; whether to go by a source it decides later, when it
        /// selects among them. With one source it never comes to that, and with fewer than it wants
        /// to agree it would set the clock of the machine: so that is not asked of it here, and what
        /// it measured is written down and not judged.
        /// </summary>
        private static readonly String[] MeasuredBeforeDecided = [ "zero-transmit", "unsynchronized", "stratum-16" ];

        [Test]
        public async Task NtpdRs_SeesThroughTheTricks()
        {

            TestEnvironment.RequireNtpdRs();

            var servers = EvilTricks.Of(4).ToDictionary(trick => trick.Name, Start);

            try
            {

                var outputs = RunNtpdRs(servers);

                Judge("ntpd-rs", servers, outputs, NtpdRsStatus.MeasuredOffset, MeasuredBeforeDecided);

            }
            finally
            {
                await Task.WhenAll(servers.Values.Select(server => server.DisposeAsync().AsTask()));
            }

        }

        #endregion

        #region OneLiarAmongThree_IsOutvoted_AndTwoAreNot()

        /// <summary>
        /// Forwards ports of loopback addresses to the same ports of another host: its address, then
        /// for each "address:TCP port:UDP port".
        /// </summary>
        private const String Forwarder =
            """
            import socket, sys, threading

            host = sys.argv[1]

            def pump(source, sink):
                try:
                    while data := source.recv(65536):
                        sink.sendall(data)
                except OSError:
                    pass
                finally:
                    try:
                        sink.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            def tcp(address, port):
                for client, _ in iter(socket.create_server((address, port)).accept, None):
                    server = socket.create_connection((host, port), 5)
                    threading.Thread(target=pump, args=(client, server), daemon=True).start()
                    threading.Thread(target=pump, args=(server, client), daemon=True).start()

            def answer(listener, port, request, client):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
                    server.settimeout(5)
                    server.sendto(request, (host, port))
                    try:
                        listener.sendto(server.recv(65536), client)
                    except OSError:
                        pass

            def udp(address, port):
                listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                listener.bind((address, port))
                while True:
                    request, client = listener.recvfrom(65536)
                    threading.Thread(target=answer, args=(listener, port, request, client), daemon=True).start()

            for where in sys.argv[2:]:
                address, tcp_port, udp_port = where.split(':')
                threading.Thread(target=tcp, args=(address, int(tcp_port)), daemon=True).start()
                threading.Thread(target=udp, args=(address, int(udp_port)), daemon=True).start()

            threading.Event().wait()
            """;

        /// <summary>
        /// What there is against a server that lies and seals it: others. RFC 5905 § 11.2.1 has a
        /// client find the majority whose times agree, and chronyd does. One liar among three is
        /// found out - and two that agree on the lie are the majority, which is why the three should
        /// not be of one operator.
        /// </summary>
        [Test]
        public async Task OneLiarAmongThree_IsOutvoted_AndTwoAreNot()
        {

            TestEnvironment.RequireChronyWithNts();
            TestEnvironment.RequireWsl("python3");

            // chronyd takes no two sources of one address, whatever their ports: each server gets an
            // address of the loopback on chronyd's side, and its certificate is for that.
            static String Address(Int32 server)
                => $"127.0.77.{server + 1}";

            var servers = new[] { "honest", "honest", "lie", "lie" }.Select((name, i) => Start(EvilTricks.Find(name)!, Address(i))).ToArray();

            try
            {

                String Sources(params Int32[] which)
                    => String.Concat(which.Select((server, i) => ChronySource(servers[server], $"source-{server}", i + 1, Address(server))));

                var forwarder = $"python3 {FileFor("forward.py", Forwarder)} {hostAddress} " +
                                String.Join(" ", servers.Select((server, i) => $"{Address(i)}:{server.NTSKEPort}:{server.NTPPort}"));

                var outputs   = RunChronyd(new Dictionary<String, String> {
                                    { "one-liar",  Sources(0, 1, 2) },
                                    { "two-liars", Sources(0, 2, 3) }
                                },
                                forwarder);

                if (servers.Any(server => server.TimeRequestsAnswered == 0))
                    Assert.Ignore($"chronyd did not ask all servers, so nothing can be concluded.\n{String.Join("\n", outputs.Values)}");

                var one     = OffsetByChronyd(outputs["one-liar"]);
                var two     = OffsetByChronyd(outputs["two-liars"]);

                TestContext.Out.WriteLine($"one liar of three: {one}, two of three: {two}");

                Assert.Multiple(() => {
                    Assert.That(one, Is.Not.Null.And.EqualTo(TimeSpan.Zero). Within(TimeSpan.FromSeconds(5)), outputs["one-liar"]);
                    Assert.That(two, Is.Not.Null.And.EqualTo(EvilTricks.Lie).Within(TimeSpan.FromSeconds(5)), outputs["two-liars"]);
                });

            }
            finally
            {
                await Task.WhenAll(servers.Select(server => server.DisposeAsync().AsTask()));
            }

        }

        #endregion

    }

}
