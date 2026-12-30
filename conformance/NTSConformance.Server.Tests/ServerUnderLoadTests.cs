using System.Collections.Concurrent;
using System.Diagnostics.Metrics;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Norn.NTS;

using NTSConformance.Core;
using NTSConformance.Core.Fixtures;
using NTSConformance.Core.Load;

namespace NTSConformance.Server.Tests
{

    /// <summary>
    /// Norn's server while many ask at once.
    /// </summary>
    /// <remarks>
    /// How fast it is depends on the machine and on what else that does, so nothing here is said of
    /// that: <c>nts-load-test</c> measures it. What has to hold however fast it goes is that every
    /// answer is the right one, that none is missing, and that nothing is left open afterwards.
    /// </remarks>
    [TestFixture]
    [Category(TestCategories.Loopback)]
    public class ServerUnderLoadTests
    {

        /// <summary>
        /// So long that only an answer that never comes is lost, on a busy machine as well.
        /// </summary>
        private static readonly TimeSpan patience = TimeSpan.FromSeconds(20);


        #region (private) Read(Server, Name)

        /// <summary>
        /// What the server's meter says right now, over all tags of the instrument.
        /// </summary>
        private static Int64 Read(NTSServer Server, String Name)
        {

            var port            = (Int32) Server.UDPPort.ToUInt16();
            var values          = new ConcurrentBag<Int64>();

            using var listener  = new MeterListener {
                                      InstrumentPublished = (instrument, me) => {
                                          if (instrument.Meter.Name == NTSServerMeter.MeterName && instrument.Name == Name)
                                              me.EnableMeasurementEvents(instrument);
                                      }
                                  };

            listener.SetMeasurementEventCallback<Int64>((_, value, tags, _) => {
                foreach (var tag in tags)
                    if (tag.Key == "server.port" && Equals(tag.Value, port))
                        values.Add(value);
            });

            listener.Start();
            listener.RecordObservableInstruments();

            Assert.That(values, Is.Not.Empty, $"nobody publishes {Name} for port {port}");

            return values.Sum();

        }

        private static async Task<Int64> ReadUntil(NTSServer Server, String Name, Int64 Expected)
        {

            var deadline = DateTime.UtcNow + patience;

            while (Read(Server, Name) != Expected && DateTime.UtcNow < deadline)
                await Task.Delay(20);

            return Read(Server, Name);

        }

        #endregion


        #region EveryRequestIsAnswered_WithItsOwnAnswer(Kind)

        [TestCase(LoadKind.Ntp)]
        [TestCase(LoadKind.Nts)]
        public async Task EveryRequestIsAnswered_WithItsOwnAnswer(LoadKind Kind)
        {

            await using var fixture  = await NornServerFixture.StartAsync();

            var result               = await new NtsLoadGenerator(System.Net.IPAddress.Loopback, fixture.NTPPort.ToUInt16(), fixture.NTSKEPort.ToUInt16()).
                                                 Run(Kind, Clients: 32, TimeSpan.FromSeconds(2), patience);

            TestContext.Out.WriteLine($"{result.PerSecond:N0} answers/s, half of them within {result.Percentile(0.5) * 1000:0.000} ms, 99 % within {result.Percentile(0.99) * 1000:0.000} ms");

            // The server counts a response once it was sent, which may be after it was received.
            var sent                 = await ReadUntil(fixture.Server, "norn.ntp.server.responses", result.Answered);

            Assert.Multiple(() => {
                Assert.That(result.Wrong,                                         Is.Zero, result.FirstProblem);
                Assert.That(result.Lost,                                          Is.Zero, result.FirstProblem);
                Assert.That(result.Answered,                                      Is.GreaterThanOrEqualTo(32));
                Assert.That(sent,                                                 Is.EqualTo(result.Answered), "the server counts what the clients count");
                Assert.That(fixture.Server.Metrics.NTPRequestsReceived,           Is.EqualTo(result.Answered), fixture.Server.Metrics.ToString());
            });

            Assert.That(await ReadUntil(fixture.Server, "norn.ntp.server.requests.active", 0), Is.Zero, "requests that are never done with take the server's places one by one");

        }

        #endregion

        #region KeyExchanges_AndTime_AtTheSameTime()

        /// <summary>
        /// A key exchange costs the server a hundred times what a time request does. Neither may keep
        /// the other from being answered.
        /// </summary>
        [Test]
        public async Task KeyExchanges_AndTime_AtTheSameTime()
        {

            // One address may have eight open by default, and one is closed only after its client is gone.
            await using var fixture  = await NornServerFixture.StartAsync(maxNtsKeConnectionsPerClient: 64);

            var generator            = new NtsLoadGenerator(System.Net.IPAddress.Loopback, fixture.NTPPort.ToUInt16(), fixture.NTSKEPort.ToUInt16());

            var both                 = await Task.WhenAll(
                                                 generator.Run(LoadKind.Nts,         Clients: 8, TimeSpan.FromSeconds(3), patience),
                                                 generator.Run(LoadKind.KeyExchange, Clients: 4, TimeSpan.FromSeconds(3), patience)
                                             );

            foreach (var result in both)
            {

                TestContext.Out.WriteLine($"{result.Kind}: {result.PerSecond:N0}/s, 99 % within {result.Percentile(0.99) * 1000:0.0} ms");

                Assert.Multiple(() => {
                    Assert.That(result.Wrong,     Is.Zero, $"{result.Kind}: {result.FirstProblem}");
                    Assert.That(result.Lost,      Is.Zero, $"{result.Kind}: {result.FirstProblem}");
                    Assert.That(result.Answered,  Is.Positive);
                });

            }

            Assert.That(await ReadUntil(fixture.Server, "norn.ntske.server.connections.active", 0), Is.Zero, "key exchanges that are never closed take the server's places one by one");

        }

        #endregion

        #region OnlyAServerOfOnesOwnIsLoaded(Address, Allowed)

        [TestCase("127.0.0.1",         true)]
        [TestCase("::1",               true)]
        [TestCase("10.1.2.3",          true)]
        [TestCase("172.16.0.1",        true)]
        [TestCase("172.31.255.255",    true)]
        [TestCase("192.168.1.1",       true)]
        [TestCase("169.254.1.1",       true)]
        [TestCase("fe80::1",           true)]
        [TestCase("fd00::1",           true)]
        [TestCase("::ffff:10.0.0.1",   true)]
        [TestCase("172.32.0.1",        false)]
        [TestCase("172.15.0.1",        false)]
        [TestCase("192.169.0.1",       false)]
        [TestCase("11.0.0.1",          false)]
        [TestCase("192.0.2.1",         false)]
        [TestCase("2001:db8::1",       false)]
        [TestCase("::ffff:192.0.2.1",  false)]
        public void OnlyAServerOfOnesOwnIsLoaded(String Address, Boolean Allowed)
        {

            var address = System.Net.IPAddress.Parse(Address);

            Assert.That(NtsLoadGenerator.IsPrivate(address), Is.EqualTo(Allowed));

            if (!Allowed)
                Assert.That(() => new NtsLoadGenerator(address, 123, 4460), Throws.ArgumentException);

        }

        #endregion

        #region TheCommandLine(...)

        [Test]
        public async Task TheCommandLine_MeasuresAServer_AndRefusesWhatMakesNoSense()
        {

            await using var fixture  = await NornServerFixture.StartAsync();

            // Bound, and nobody reads what arrives.
            using var silent         = FreePort.ReserveUdp();

            static async Task<(Int32 ExitCode, String Output, String Errors)> Run(params String[] arguments)
            {
                var output   = new StringWriter();
                var errors   = new StringWriter();
                return (await NTSLoadTestCLI.Program.Run(arguments, output, errors, CancellationToken.None), output.ToString(), errors.ToString());
            }

            var good      = await Run("127.0.0.1", "--port", $"{fixture.NTPPort}", "--ke-port", $"{fixture.NTSKEPort}", "--kind", "nts,ke", "--clients", "2", "--seconds", "1", "--timeout", "20000");
            var foreign   = await Run("192.0.2.1");
            var nonsense  = await Run("127.0.0.1", "--clients", "0");
            var nobody    = await Run("127.0.0.1", "--port", $"{silent.Port}", "--kind", "ntp", "--clients", "1", "--seconds", "1", "--timeout", "200");

            Assert.Multiple(() => {
                Assert.That(good.ExitCode,       Is.Zero, good.Output + good.Errors);
                Assert.That(good.Output,         Does.Contain("| NTS | 2 |").And.Contain("| NTS-KE | 2 |"));
                Assert.That(foreign.ExitCode,    Is.EqualTo(2));
                Assert.That(foreign.Errors,      Does.Contain("192.0.2.1 is a public address"));
                Assert.That(nonsense.ExitCode,   Is.EqualTo(2));
                Assert.That(nobody.ExitCode,     Is.EqualTo(1), "nobody answered, and that is no success");
            });

        }

        #endregion

    }

}
