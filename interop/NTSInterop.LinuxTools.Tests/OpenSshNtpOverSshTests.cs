using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.Fixtures;
using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtpOverSsh;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;

namespace NTSInterop.LinuxTools.Tests
{

    /// <summary>
    /// Where the relay of the test projects is: copied next to the assembly from
    /// <c>interop/ntp-over-ssh-relay</c>.
    /// </summary>
    internal static class Relay
    {

        public static String Script
            => Path.Combine(AppContext.BaseDirectory, OpenSshNtpServerFixture.RelayFileName);

        /// <summary>
        /// The offset chronyd -Q reports: "System clock wrong by 0.000089 seconds".
        /// </summary>
        public static Double? ChronydOffset(String output)
            => Regex.Match(output, @"System clock wrong by (?<offset>[-+]?\d+\.\d+) seconds") is { Success: true } match
                   ? Double.Parse(match.Groups["offset"].Value, CultureInfo.InvariantCulture)
                   : null;

        /// <summary>
        /// The largest offset between Windows and WSL that says nothing against a measurement: the
        /// 100 ms their clocks may differ by, and half of the delay measured with it. An offset is right
        /// to half the delay and no better, and on a busy machine the delay is what a thread waits for
        /// its turn.
        /// </summary>
        public static TimeSpan MaxOffset(TimeSpan delay)
            => TimeSpan.FromMilliseconds(100) + delay / 2;

    }


    /// <summary>
    /// Norn's client against NTP over SSH (section 10 of the white paper "NTS Key Establishment over
    /// SSH") served by software that knows nothing of it: OpenSSH's sshd, whose subsystem
    /// <c>ntp@open.charging.cloud</c> is the relay <c>interop/ntp-over-ssh-relay</c>, in front of
    /// Debian's chronyd on the loopback interface of WSL.
    /// </summary>
    /// <remarks>
    /// What only this can show: that the section's byte stream goes through an SSH server that is
    /// not Hermod, OpenSSH's channel windows, packet sizes and exit-status among it, and that a
    /// relay of a few dozen lines is all an operator needs to offer NTP over SSH with the NTP
    /// server they already run - so that the white paper's section 10 does not assume Norn at
    /// either end. The relay is held to section 10 as Norn's server is: exit-status 0 after the
    /// client's EOF, 1 after a length below 48.
    /// </remarks>
    [TestFixture]
    [Category(TestCategories.Wsl)]
    [Category(TestCategories.Slow)]
    public class NornClientThroughOpenSshTests
    {

        private OpenSshNtpServerFixture? server;

        [OneTimeSetUp]
        public async Task StartServer()
        {

            TestEnvironment.RequireWsl("sshd", "python3", "chronyd");

            server = await OpenSshNtpServerFixture.StartAsync(Relay.Script);

            if (server is null)
                Assert.Ignore("sshd and chronyd did not start in WSL");

        }

        [OneTimeTearDown]
        public async Task StopServer()
        {
            if (server is not null)
                await server.DisposeAsync();
        }

        private static NTSClient Client()

            => new (DomainName.Localhost,
                    IPVersionPreference:  IPVersionPreference.IPv4Only,
                    Timeout:              TimeSpan.FromSeconds(10));


        /// <summary>
        /// § 10.4: Norn's client asks through sshd and the relay, and chronyd's answer comes back:
        /// a measurement at the stratum chronyd was given, of an offset of next to nothing, as WSL
        /// keeps its clock with that of Windows.
        /// </summary>
        [Test]
        public async Task NTPv4_IsAnswered_ThroughOpenSsh()
        {

            await using var connection = await server!.ConnectAsync();
            await using var channel = await NTPOverSSHChannel.OpenAsync(connection);

            var started = Stopwatch.GetTimestamp();
            var result  = await Client().QueryTimeOverSSH(channel);
            var took    = Stopwatch.GetElapsedTime(started);

            Assert.That(result.Success, Is.True, $"{result.ErrorMessage}{Environment.NewLine}{server.Logs()}");

            Assert.Multiple(() => {
                Assert.That(result.Response!.Stratum,                    Is.EqualTo(10),                           "'local stratum 10'");
                Assert.That(result.Response.ClockOffset?.Duration(),     Is.LessThan(Relay.MaxOffset(result.Response.RoundTripDelay!.Value)), "WSL's clock follows Windows'");
                Assert.That(result.Response.RoundTripDelay?.Duration(),  Is.LessThan(took + TimeSpan.FromMilliseconds(1)), "no longer than the query");
            });

        }


        /// <summary>
        /// § 10.4: one channel for every query, as a client polling for the day keeps it.
        /// </summary>
        [Test]
        public async Task ManyQueries_OnOneChannel()
        {

            await using var connection = await server!.ConnectAsync();
            await using var channel = await NTPOverSSHChannel.OpenAsync(connection);

            var client = Client();

            for (var i = 1; i <= 8; i++)
            {
                var result = await client.QueryTimeOverSSH(channel);
                Assert.That(result.Success, Is.True, $"query {i}: {result.ErrorMessage}{Environment.NewLine}{server.Logs()}");
            }

            Assert.That(channel.IsOpen, Is.True);

        }


        /// <summary>
        /// § 10.3: SSH does not keep the writes of a client apart; a request that comes one octet
        /// at a time is answered whole.
        /// </summary>
        [Test]
        public async Task ARequest_WrittenOctetByOctet_IsAnswered()
        {

            await using var connection = await server!.ConnectAsync();
            await using var channel = await RawNtpOverSsh.OpenAsync(connection)
                                      ?? throw new AssertionException($"sshd refused the subsystem{Environment.NewLine}{server.Logs()}");

            var request = RawNtpPacket.ClientRequest();

            foreach (var octet in RawNtpOverSsh.Frame(RawNtpWriter.Write(request)))
                await channel.SendRawAsync([ octet ]);

            var message = await channel.ReceiveAsync(TimeSpan.FromSeconds(5));

            Assert.That(message, Is.Not.Null, server.Logs());
            Assert.That(RawNtpReader.TryRead(message!, out var response, out var error), Is.True, error);
            Assert.That(response!.OriginTimestamp, Is.EqualTo(request.TransmitTimestamp));

        }


        /// <summary>
        /// § 10.5: the client's EOF after a request; the answer still comes, and sshd ends the channel
        /// with the relay's exit status 0.
        /// </summary>
        [Test]
        public async Task TheClientsEof_IsExitStatusZero_AfterTheAnswer()
        {

            await using var connection = await server!.ConnectAsync();
            await using var channel = await RawNtpOverSsh.OpenAsync(connection)
                                      ?? throw new AssertionException("sshd refused the subsystem");

            await channel.SendAsync(RawNtpWriter.Write(RawNtpPacket.ClientRequest()));
            await channel.SendEofAsync();

            var answer      = await channel.ReceiveAsync(TimeSpan.FromSeconds(5));
            var exitStatus  = await channel.ExitStatusAsync(TimeSpan.FromSeconds(10));

            Assert.Multiple(() => {
                Assert.That(answer,     Is.Not.Null,     $"the answer to the request before the EOF{Environment.NewLine}{server.Logs()}");
                Assert.That(exitStatus, Is.EqualTo(0u),  server.Logs());
            });

        }


        /// <summary>
        /// § 10.3 and § 10.5: a length below 48 is a protocol error, and the channel ends with exit
        /// status 1.
        /// </summary>
        [Test]
        public async Task ALengthBelow48_IsExitStatusOne()
        {

            await using var connection = await server!.ConnectAsync();
            await using var channel = await RawNtpOverSsh.OpenAsync(connection)
                                      ?? throw new AssertionException("sshd refused the subsystem");

            await channel.SendRawAsync(RawNtpOverSsh.FrameWithLength(47, new Byte[47]));

            var exitStatus = await channel.ExitStatusAsync(TimeSpan.FromSeconds(10));

            Assert.That(exitStatus, Is.EqualTo(1u), server.Logs());

        }

    }


    /// <summary>
    /// Norn's client in NTPv5 through OpenSSH's sshd and the relay to chrony-ntp5 (draft-ietf-ntp-ntpv5-10
    /// § 14), built from source by interop/setup-ntpv5-peers.sh: NTPv5 itself, and the change from
    /// NTPv4 that § 12 describes, whose offer the channel protects.
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Wsl)]
    [Category(TestCategories.Slow)]
    public class NornNTPv5ClientThroughOpenSshTests
    {

        private OpenSshNtpServerFixture? server;

        [OneTimeSetUp]
        public async Task StartServer()
        {

            TestEnvironment.RequireWsl("sshd", "python3");
            TestEnvironment.RequireChronyNtp5();

            server = await OpenSshNtpServerFixture.StartAsync(Relay.Script, chronyd: TestEnvironment.ChronyNtp5Daemon);

            if (server is null)
                Assert.Ignore("sshd and chrony-ntp5 did not start in WSL");

        }

        [OneTimeTearDown]
        public async Task StopServer()
        {
            if (server is not null)
                await server.DisposeAsync();
        }

        private static NTSClient Client()

            => new (DomainName.Localhost,
                    IPVersionPreference:  IPVersionPreference.IPv4Only,
                    Timeout:              TimeSpan.FromSeconds(10)) {
                   NTPv5 = NTPv5Support.Draft
               };


        /// <summary>
        /// draft § 9 over § 10.4: an NTPv5 request is answered in NTPv5.
        /// </summary>
        [Test]
        public async Task NTPv5_IsAnswered_ThroughOpenSsh()
        {

            await using var connection = await server!.ConnectAsync();
            await using var channel = await NTPOverSSHChannel.OpenAsync(connection);

            var result = await Client().QueryNTPv5OverSSH(channel);

            Assert.That(result.Success, Is.True, $"{result.ErrorMessage}{Environment.NewLine}{server.Logs()}");
            Assert.That(result.Measurement?.BestOffset.Duration(), Is.LessThan(Relay.MaxOffset(result.Measurement!.BestDelay)), "WSL's clock follows Windows'");

        }


        /// <summary>
        /// draft § 12 over § 10.4: asked in NTPv4 with the offer, chrony-ntp5 echoes it, and the next
        /// query is in NTPv5 - on the same channel.
        /// </summary>
        [Test]
        public async Task TheNegotiation_SwitchesToNTPv5_ThroughOpenSsh()
        {

            await using var connection = await server!.ConnectAsync();
            await using var channel = await NTPOverSSHChannel.OpenAsync(connection);

            var client       = Client();
            var negotiation  = new NTPv5VersionNegotiation();

            var first        = await client.QueryNegotiatedOverSSH(channel, negotiation);
            var second       = await client.QueryNegotiatedOverSSH(channel, negotiation);

            Assert.Multiple(() => {
                Assert.That(first.NTPv4?.ServerAdvertisesNTPv5, Is.True, $"{first.NTPv4?.ErrorMessage}{Environment.NewLine}{server.Logs()}");
                Assert.That(second.NTPv5?.Success,              Is.True, second.NTPv5?.ErrorMessage);
            });

        }

    }


    /// <summary>
    /// Norn's server of NTP over SSH asked by software that knows nothing of it: chronyd, and
    /// chrony-ntp5 where it is built, ask a UDP port on 127.0.0.1 inside WSL, behind which the
    /// relay's client role runs OpenSSH's <c>ssh -s</c> to Norn's SSH listener on the Windows host.
    /// Norn answers only NTS on UDP, so a measurement can only have come through the channel.
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Wsl)]
    [Category(TestCategories.Slow)]
    public class OpenSshClientAgainstNornTests
    {

        private NornServerFixture?     norn;
        private OpenSshNtpClientRelay? relay;

        [OneTimeSetUp]
        public async Task StartServer()
        {

            TestEnvironment.RequireWsl("ssh", "python3", "chronyd");

            // ssh inside WSL connects to Norn's SSH listener on the Windows host.
            TestEnvironment.RequireWslInboundTcp();

            var host       = Wsl.WindowsHostAddress
                                 ?? throw new InvalidOperationException("no Windows host address");

            var clientKey  = SshHostKey.GenerateEd25519();

            norn  = await NornServerFixture.StartAsync(sshClientKey:  clientKey,
                                                       ntpOverSsh:    true,
                                                       plainNtp:      false,
                                                       ntpv5:         NTPv5Support.Draft);

            relay = await OpenSshNtpClientRelay.StartAsync(Relay.Script,
                                                           host,
                                                           norn.SSHPort!.Value,
                                                           norn.Server.SSHHostKeys[0].PublicKeyBlob,
                                                           clientKey);

            if (relay is null)
                Assert.Ignore("the relay with ssh behind it did not start in WSL");

        }

        [OneTimeTearDown]
        public async Task StopServer()
        {

            if (relay is not null)
                await relay.DisposeAsync();

            if (norn is not null)
                await norn.DisposeAsync();

        }


        /// <summary>
        /// § 10.4: chronyd asks the relay's port, ssh carries the requests to Norn, and chronyd takes
        /// Norn's answers for a measurement - which Norn counts as requests of NTP over SSH.
        /// </summary>
        [Test]
        public void Chronyd_MeasuresNorn_ThroughOpenSsh()
        {

            var before = norn!.Server.Metrics.NTPOverSSHRequestsReceived;

            var output = Wsl.Run($"printf '%s\\n' 'server 127.0.0.1 port {relay!.Port} iburst' 'cmdport 0' 'bindcmdaddress /' " +
                                 $"'pidfile /tmp/ntp-over-ssh-chronyd-{relay.Port}.pid' 'user root' > /tmp/ntp-over-ssh-chronyd-{relay.Port}.conf && " +
                                 $"/usr/sbin/chronyd -Q -t 15 -f /tmp/ntp-over-ssh-chronyd-{relay.Port}.conf 2>&1; " +
                                 $"rm -f /tmp/ntp-over-ssh-chronyd-{relay.Port}.conf; true",
                                 TimeSpan.FromSeconds(45),
                                 asRoot: true).StdOut;

            var after  = norn.Server.Metrics.NTPOverSSHRequestsReceived;
            var offset = Relay.ChronydOffset(output);

            Assert.Multiple(() => {
                Assert.That(offset,         Is.Not.Null,          $"chronyd measured nothing:{Environment.NewLine}{output}{Environment.NewLine}--- relay{Environment.NewLine}{relay.Log()}{Environment.NewLine}{norn.Server.Metrics}");
                Assert.That(Math.Abs(offset ?? 1), Is.LessThan(0.1), "WSL's clock follows Windows'");
                Assert.That(after - before, Is.GreaterThan(0),    $"Norn counted no request over SSH: {norn.Server.Metrics}");
                Assert.That(relay.IsRunning, Is.True,             $"the relay or ssh ended: {relay.Log()}");
            });

        }


        /// <summary>
        /// draft § 9 over § 10.4: chrony-ntp5 told to speak NTPv5 does, through ssh, and takes Norn's
        /// answers as valid.
        /// </summary>
        [Test]
        public void ChronyNtp5_SpeaksNTPv5_ToNorn_ThroughOpenSsh()
        {

            TestEnvironment.RequireChronyNtp5();

            var report = NTPv5Peers.QueryWithChronyNtp5($"server 127.0.0.1 port {relay!.Port} iburst minpoll -1 maxpoll -1 version 5");

            Assert.Multiple(() => {
                Assert.That(report.Version,        Is.EqualTo(5),     $"{report}{Environment.NewLine}--- relay{Environment.NewLine}{relay.Log()}");
                Assert.That(report.ValidResponses, Is.GreaterThan(0), report.ToString());
                Assert.That(Math.Abs(report.OffsetSeconds ?? 1), Is.LessThan(0.1), report.ToString());
            });

        }

    }

}
