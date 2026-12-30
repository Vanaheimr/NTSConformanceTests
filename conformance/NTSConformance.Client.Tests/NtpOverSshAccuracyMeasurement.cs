using System.Globalization;
using System.Text;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.Fixtures;
using NTSConformance.Core.RawNtpOverSsh;
using NTSConformance.Core.RawNtpV5;

using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;

namespace NTSConformance.Client.Tests
{

    /// <summary>
    /// How much accuracy NTP over SSH costs against NTP and NTS over UDP, section 10.6 of the white
    /// paper "NTS Key Establishment over SSH" - measured, not asserted.
    ///
    /// <para>
    /// One Norn server and Norn's client on the loopback interface, so that both read the same
    /// clock: the true offset is zero, and every offset the client measures is the error of its
    /// path. Thirteen paths, each asked the same number of times at the same pace:
    /// </para>
    /// <list type="bullet">
    ///   <item>NTP over UDP, without protection;</item>
    ///   <item>NTS over UDP;</item>
    ///   <item>NTP over SSH on a connection of its own (<c>SSHConnection</c> <c>Dedicated</c>);</item>
    ///   <item>NTP over SSH on a connection shared with a second channel that carries traffic all
    ///         the time, as OCPP would: NTPv5 requests of 4 KB padded to the length the server
    ///         reads, eight in flight, each answered as long as it is - the long message in another
    ///         channel ahead of the response of section 10.6;</item>
    ///   <item>NTPv5 over UDP, and the same two ways over SSH - NTPv5 does not carry T1 in the
    ///         request, so nothing but section 10.6 says when its client reads it;</item>
    ///   <item>the interleaved mode of RFC 9769 and of NTPv5 over the same three ways each, which
    ///         section 10.6 has "as on UDP": a server in it sends the transmit timestamp of its
    ///         previous response, read once that one was written, and a write over SSH returns when
    ///         SSH and the other channels let it. Only the interleaved measurements count, not the
    ///         responses in the basic mode that start the association.</item>
    /// </list>
    ///
    /// <para>
    /// For each path the report shows the round-trip delay and the error of the offset, raw and
    /// after the clock filter of RFC 5905 section 10 that section 10.6 requires of a client of NTP
    /// over SSH: of every eight samples in a row, the offset of the one with the shortest delay. It
    /// counts the samples whose T1 came after the server's T2, which on one clock means a T1 read
    /// after the request had arrived, and those whose T3 came after the client's T4, a T3 read
    /// after the response had arrived; and how many of each the clock filter kept: a late T1 or T3
    /// makes the delay short, so the filter prefers just those.
    /// </para>
    ///
    /// <para>
    /// Loopback shows what TCP, SSH and the implementation add, not what a station network adds:
    /// no loss, no retransmission timeout, no window to wait for. The white paper's ToDo of a
    /// measurement on a station network stays open. Run with
    /// <c>--filter TestCategory=Measurement</c>; the sample count comes from the environment
    /// variable <c>NTS_MEASURE_SAMPLES</c> (default 400). The report is written to the test output
    /// and to <c>ntp-over-ssh-accuracy.md</c> in the test's work directory.
    /// </para>
    /// </summary>
    [TestFixture]
    [Explicit("A measurement: run it with --filter TestCategory=Measurement")]
    [Category(TestCategories.Measurement)]
    [Category(TestCategories.Loopback)]
    public class NtpOverSshAccuracyMeasurement
    {

        private static readonly ISshHostKey ClientKey     = SshHostKey.GenerateEd25519();
        private static readonly TimeSpan    Pace          = TimeSpan.FromMilliseconds(20);
        private const           Int32       FilterWindow  = 8;
        private const           Int32       LoadInFlight  = 8;
        private const           Int32       LoadLength    = 4000;

        private static Int32 Samples
            => Int32.TryParse(Environment.GetEnvironmentVariable("NTS_MEASURE_SAMPLES"), out var samples) && samples >= FilterWindow
                   ? samples
                   : 400;


        #region (private) samples and statistics

        /// <param name="LateMs">T1 less the server's T2. Both read one clock here, so a T1 after
        /// T2 - a positive value - was read after the request had arrived: late, by a stall of the
        /// client once its request had left, which also shortens the delay.</param>
        /// <param name="T3LateMs">The server's T3 less the client's T4: positive for a T3 read after
        /// the response had arrived, as a server in the interleaved mode can, which reads it once
        /// the write has returned. It shortens the delay too.</param>
        private sealed record Sample(Double DelayMs, Double OffsetMs, Double LateMs, Double T3LateMs);

        private const Double MsPerNTPUnit = 1000.0 / 4294967296.0;

        private static Double Ms(UInt64 a, UInt64 b)
            => ((Int64) (a - b)) * MsPerNTPUnit;

        /// <param name="Interleaved">Whether the path is one in the interleaved mode: then only an
        /// interleaved measurement is a sample, and a response in the basic mode none.</param>
        private static Sample? From(NTSQueryResult result, Boolean Interleaved = false)
        {

            if (!result.Success || result.Response is not { } response)
                return null;

            if (Interleaved)
                return result.InterleavedMeasurement is { } measurement
                           ? new Sample(measurement.RoundtripDelay.TotalMilliseconds,
                                        measurement.ClockOffset.TotalMilliseconds,
                                        Ms(measurement.T1, measurement.T2),
                                        Ms(measurement.T3, measurement.T4))
                           : null;

            if (response.RoundTripDelay       is not TimeSpan delay  ||
                response.ClockOffset          is not TimeSpan offset ||
                response.TransmitTimestamp    is not UInt64   t3     ||
                response.DestinationTimestamp is not UInt64   t4)
                return null;

            var t1 = response.RequestTransmitTimestamp ?? response.OriginateTimestamp;

            return new Sample(delay.TotalMilliseconds,
                              offset.TotalMilliseconds,
                              Ms(t1, response.ReceiveTimestamp),
                              Ms(t3, t4));

        }

        private static Sample? From(NTPv5QueryResult result, Boolean Interleaved = false)
            => result.Success && result.Measurement is { } measurement && measurement.Interleaved == Interleaved
                   ? new Sample(measurement.Delay.TotalMilliseconds,
                                measurement.Offset.TotalMilliseconds,
                                (measurement.T1 - measurement.T2).TotalMilliseconds,
                                (measurement.T3 - measurement.T4).TotalMilliseconds)
                   : null;

        private sealed record PathResult(String Path, IReadOnlyList<Sample> Samples, Int32 Failures, Int64 LoadMessages = 0);

        private static Double Percentile(IReadOnlyList<Double> sorted, Double p)
        {

            if (sorted.Count == 0)
                return Double.NaN;

            var rank  = p * (sorted.Count - 1);
            var lower = (Int32) Math.Floor(rank);
            var upper = (Int32) Math.Ceiling(rank);

            return sorted[lower] + (sorted[upper] - sorted[lower]) * (rank - lower);

        }

        private static Double StandardDeviation(IReadOnlyList<Double> values)
        {

            if (values.Count < 2)
                return 0;

            var mean = values.Average();

            return Math.Sqrt(values.Sum(value => (value - mean) * (value - mean)) / (values.Count - 1));

        }

        /// <summary>
        /// The clock filter of RFC 5905 section 10 in its simplest form: of every window of eight
        /// samples in a row, the one with the shortest delay. The windows slide by one sample, as a
        /// client polling all the time keeps its last eight.
        /// </summary>
        private static IReadOnlyList<Sample> Filtered(IReadOnlyList<Sample> samples)
        {

            var filtered = new List<Sample>();

            for (var end = FilterWindow; end <= samples.Count; end++)
                filtered.Add(samples.Skip(end - FilterWindow).Take(FilterWindow).MinBy(sample => sample.DelayMs)!);

            return filtered;

        }

        private static String Ms(Double value)
            => value.ToString("0.000", CultureInfo.InvariantCulture);

        private static String Row(String what, IReadOnlyList<Double> values)
        {

            var sorted = values.Order().ToList();

            return $"| {what} | {Ms(sorted.FirstOrDefault())} | {Ms(Percentile(sorted, 0.5))} | {Ms(Percentile(sorted, 0.95))} | {Ms(Percentile(sorted, 0.99))} | {Ms(sorted.LastOrDefault())} | {Ms(StandardDeviation(values))} |";

        }

        private static String Report(IReadOnlyList<PathResult> results)
        {

            var report = new StringBuilder();

            report.AppendLine($"# NTP over SSH against UDP, loopback, {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC");
            report.AppendLine();
            report.AppendLine($"{Environment.OSVersion}, {Environment.ProcessorCount} processors, .NET {Environment.Version}; " +
                              $"{Samples} samples per path, one every {Pace.TotalMilliseconds:0} ms; " +
                              $"clock filter over {FilterWindow} samples. All values in milliseconds.");
            report.AppendLine();

            foreach (var (title, select) in new (String, Func<IReadOnlyList<Sample>, IReadOnlyList<Double>>)[] {
                         ("Round-trip delay",                        samples => samples.Select(sample => sample.DelayMs).ToList()),
                         ("Offset, with its sign (the true one is zero, so a median away from it is a bias of the path)",
                                                                     samples => samples.Select(sample => sample.OffsetMs).ToList()),
                         ("Error of the offset, absolute",           samples => samples.Select(sample => Math.Abs(sample.OffsetMs)).ToList()),
                         ("Error of the offset after the clock filter, absolute",
                                                                     samples => Filtered(samples).Select(sample => Math.Abs(sample.OffsetMs)).ToList())
                     })
            {

                report.AppendLine($"## {title}");
                report.AppendLine();
                report.AppendLine("| Path | min | median | p95 | p99 | max | std. dev. |");
                report.AppendLine("|---|---:|---:|---:|---:|---:|---:|");

                foreach (var result in results)
                    report.AppendLine(Row(result.Path, select(result.Samples)));

                report.AppendLine();

            }

            report.AppendLine("## Counts");
            report.AppendLine();

            foreach (var result in results)
                report.AppendLine($"- {result.Path}: {result.Samples.Count} samples, {result.Failures} failed queries; " +
                                  $"T1 after the server's T2 in {result.Samples.Count(sample => sample.LateMs > 0)}, " +
                                  $"of them {Filtered(result.Samples).Count(sample => sample.LateMs > 0)} of the clock filter's {Filtered(result.Samples).Count} picks; " +
                                  $"T3 after the client's T4 in {result.Samples.Count(sample => sample.T3LateMs > 0)}, " +
                                  $"of them {Filtered(result.Samples).Count(sample => sample.T3LateMs > 0)} picks" +
                                  (result.LoadMessages > 0 ? $"; {result.LoadMessages} messages of {LoadLength} octets answered in the other channel meanwhile" : ""));

            return report.ToString();

        }

        #endregion

        #region (private) measuring

        private static async Task<PathResult> Measure(String path, Func<Task<Sample?>> query, Func<Int64>? loadMessages = null)
        {

            var samples  = new List<Sample>(Samples);
            var failures = 0;

            // A few queries first, which pay for the JIT and the first allocations of the path.
            for (var i = 0; i < FilterWindow; i++)
                await query();

            var loadBefore = loadMessages?.Invoke() ?? 0;

            while (samples.Count < Samples && failures < Samples / 10 + 5)
            {

                if (await query() is Sample sample)
                    samples.Add(sample);
                else
                    failures++;

                await Task.Delay(Pace);

            }

            return new PathResult(path, samples, failures, (loadMessages?.Invoke() ?? 0) - loadBefore);

        }


        /// <summary>
        /// Keeps <see cref="LoadInFlight"/> NTPv5 requests of <see cref="LoadLength"/> octets in
        /// flight in a channel of its own on the given connection, and counts the answers.
        /// </summary>
        private sealed class Load : IAsyncDisposable
        {

            private readonly RawNtpOverSshChannel     channel;
            private readonly CancellationTokenSource  stop     = new();
            private readonly Task                     running;
            private          Int64                    answered;

            public Int64 Answered
                => Interlocked.Read(ref answered);

            private Load(RawNtpOverSshChannel channel)
            {
                this.channel = channel;
                this.running = Task.Run(RunAsync);
            }

            public static async Task<Load> StartAsync(org.GraphDefined.Vanaheimr.Hermod.SSH.Client.SSHClient connection)
            {

                var channel = await RawNtpOverSsh.OpenAsync(connection);

                Assert.That(channel, Is.Not.Null, "the second channel, the one that carries the load");

                return new Load(channel!);

            }

            private static Byte[] Request()
            {

                var request = RawNtpV5Packet.ClientRequest(Flags: RawNtpV5Draft.Unsynchronized);
                var room    = LoadLength - request.Write().Length;

                request.ExtensionFields.Add(RawNtpV5ExtensionField.Padding(room - 4));

                return request.Write();

            }

            private async Task RunAsync()
            {

                try
                {

                    for (var i = 0; i < LoadInFlight; i++)
                        await channel.SendAsync(Request(), stop.Token);

                    while (!stop.IsCancellationRequested)
                    {

                        var answer = await channel.ReceiveAsync(TimeSpan.FromSeconds(5), stop.Token);

                        if (answer is null)
                            break;

                        Interlocked.Increment(ref answered);

                        await channel.SendAsync(Request(), stop.Token);

                    }

                }
                catch (OperationCanceledException)
                { }

            }

            public async ValueTask DisposeAsync()
            {

                stop.Cancel();

                try { await running; } catch { }

                await channel.DisposeAsync();

                stop.Dispose();

            }

        }

        #endregion


        [Test]
        public async Task NtpOverSsh_AgainstUdp_OnLoopback()
        {

            await using var fixture = await NornServerFixture.StartAsync(sshClientKey:  ClientKey,
                                                                         ntpOverSsh:    true,
                                                                         ntpv5:         NTPv5Support.Draft);

            var client  = fixture.CreateClient(TimeSpan.FromSeconds(5));
            var results = new List<PathResult>();

            // ──── NTP over UDP ────
            results.Add(await Measure("NTP over UDP", async () => From(await client.QueryTime())));

            // ──── NTS over UDP ────
            // The key exchange is not measured, and it is the first of this process: it compiles
            // some 2,000 methods of the TLS library, 0.6 to 0.9 s of CPU on an idle machine, which a
            // machine busy with other test runs stretched past the 5 s of the queries in 2 of 9 runs.
            // So it has a minute of its own.
            var keys = await client.GetNTSKERecords(Timeout: TimeSpan.FromMinutes(1));
            Assert.That(keys.Success, Is.True, $"the key exchange: {keys.ErrorMessage}");

            results.Add(await Measure("NTS over UDP", async () => From(await client.QueryTime(NTSKEResponse: keys.Response!))));

            // ──── NTP over SSH, a connection of its own ────
            await using (var connection = await fixture.ConnectSshAsync(ClientKey))
            await using (var channel    = await NTPOverSSHChannel.OpenAsync(connection))
            {
                results.Add(await Measure("NTP over SSH, dedicated", async () => From(await client.QueryTimeOverSSH(channel))));
            }

            // ──── NTP over SSH, a connection shared with traffic in another channel ────
            await using (var connection = await fixture.ConnectSshAsync(ClientKey))
            await using (var channel    = await NTPOverSSHChannel.OpenAsync(connection))
            await using (var load       = await Load.StartAsync(connection))
            {
                results.Add(await Measure("NTP over SSH, shared with load", async () => From(await client.QueryTimeOverSSH(channel)), () => load.Answered));
            }

            // ──── NTPv5, which does not carry T1 in the request: over UDP and the same two ways over SSH ────
            results.Add(await Measure("NTPv5 over UDP", async () => From(await client.QueryNTPv5())));

            await using (var connection = await fixture.ConnectSshAsync(ClientKey))
            await using (var channel    = await NTPOverSSHChannel.OpenAsync(connection))
            {
                results.Add(await Measure("NTPv5 over SSH, dedicated", async () => From(await client.QueryNTPv5OverSSH(channel))));
            }

            await using (var connection = await fixture.ConnectSshAsync(ClientKey))
            await using (var channel    = await NTPOverSSHChannel.OpenAsync(connection))
            await using (var load       = await Load.StartAsync(connection))
            {
                results.Add(await Measure("NTPv5 over SSH, shared with load", async () => From(await client.QueryNTPv5OverSSH(channel)), () => load.Answered));
            }

            // ──── The interleaved mode, NTPv4 and NTPv5, over the same three ways: a client of its own for each ────
            {
                var interleaved = fixture.CreateClient(TimeSpan.FromSeconds(5), interleavedMode: true);
                results.Add(await Measure("NTP interleaved over UDP", async () => From(await interleaved.QueryTime(), Interleaved: true)));
            }

            await using (var connection = await fixture.ConnectSshAsync(ClientKey))
            await using (var channel    = await NTPOverSSHChannel.OpenAsync(connection))
            {
                var interleaved = fixture.CreateClient(TimeSpan.FromSeconds(5), interleavedMode: true);
                results.Add(await Measure("NTP interleaved over SSH, dedicated", async () => From(await interleaved.QueryTimeOverSSH(channel), Interleaved: true)));
            }

            await using (var connection = await fixture.ConnectSshAsync(ClientKey))
            await using (var channel    = await NTPOverSSHChannel.OpenAsync(connection))
            await using (var load       = await Load.StartAsync(connection))
            {
                var interleaved = fixture.CreateClient(TimeSpan.FromSeconds(5), interleavedMode: true);
                results.Add(await Measure("NTP interleaved over SSH, shared with load", async () => From(await interleaved.QueryTimeOverSSH(channel), Interleaved: true), () => load.Answered));
            }

            {
                var interleaved = fixture.CreateClient(TimeSpan.FromSeconds(5), ntpv5Interleaved: new NTPv5InterleavedAssociation());
                results.Add(await Measure("NTPv5 interleaved over UDP", async () => From(await interleaved.QueryNTPv5(), Interleaved: true)));
            }

            await using (var connection = await fixture.ConnectSshAsync(ClientKey))
            await using (var channel    = await NTPOverSSHChannel.OpenAsync(connection))
            {
                var interleaved = fixture.CreateClient(TimeSpan.FromSeconds(5), ntpv5Interleaved: new NTPv5InterleavedAssociation());
                results.Add(await Measure("NTPv5 interleaved over SSH, dedicated", async () => From(await interleaved.QueryNTPv5OverSSH(channel), Interleaved: true)));
            }

            await using (var connection = await fixture.ConnectSshAsync(ClientKey))
            await using (var channel    = await NTPOverSSHChannel.OpenAsync(connection))
            await using (var load       = await Load.StartAsync(connection))
            {
                var interleaved = fixture.CreateClient(TimeSpan.FromSeconds(5), ntpv5Interleaved: new NTPv5InterleavedAssociation());
                results.Add(await Measure("NTPv5 interleaved over SSH, shared with load", async () => From(await interleaved.QueryNTPv5OverSSH(channel), Interleaved: true), () => load.Answered));
            }

            var report = Report(results);

            TestContext.Out.WriteLine(report);

            var file = Path.Combine(TestContext.CurrentContext.WorkDirectory, "ntp-over-ssh-accuracy.md");
            await File.WriteAllTextAsync(file, report);
            TestContext.Out.WriteLine($"Written to {file}");

            Assert.Multiple(() => {

                foreach (var result in results)
                    Assert.That(result.Samples, Has.Count.EqualTo(Samples), $"{result.Path}: samples taken");

                foreach (var result in results.Where(result => result.Path.EndsWith("with load")))
                    Assert.That(result.LoadMessages, Is.GreaterThan(0), $"{result.Path}: messages answered in the loaded channel meanwhile");

            });

        }

    }

}
