using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using org.GraphDefined.Vanaheimr.Norn.Monitoring;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.TimeSync;

using NTSConformance.Core;
using NTSConformance.Core.Evil;
using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtpV5;

namespace NTSConformance.Client.Tests
{

    /// <summary>
    /// RFC 5905 § 11.2.1, the selection among several servers, by Norn's <see cref="TimeSourceGroup"/>
    /// against servers of which some lie.
    /// </summary>
    /// <remarks>
    /// NTS says who speaks and not that it is true, so <c>lie</c> is what
    /// <see cref="ClientAgainstTheEvilTimeServerTests"/> cannot expect a client to see through. This is
    /// where it can: others are asked as well.
    /// </remarks>
    [TestFixture]
    [Category(TestCategories.Loopback)]
    public class ClientAmongSeveralServersTests
    {

        #region Helpers

        /// <summary>
        /// An authentic server that is off by the given time, and right in all else.
        /// </summary>
        private static EvilTrick OffBy(Double Seconds)

            => new ($"off-by-{Seconds}", EvilAttacker.TheServer, EvilVerdict.CannotTell, "RFC 5905 § 11.2", "") {
                   Answer = exchange => {

                                var packet = exchange.Truth();
                                var off    = TimeSpan.FromSeconds(Seconds);

                                packet.ReferenceTimestamp  = RawNtpTimestamp.FromDateTime(exchange.ReceivedAt + off - TimeSpan.FromSeconds(16));
                                packet.ReceiveTimestamp    = RawNtpTimestamp.FromDateTime(exchange.ReceivedAt + off);
                                packet.TransmitTimestamp   = RawNtpTimestamp.FromDateTime(DateTime.UtcNow     + off);

                                return [ new ScriptedDatagram(exchange.Write(packet)) ];

                            }
               };


        /// <summary>
        /// Ask servers that are off by the given times, each at an address of its own.
        /// </summary>
        /// <returns>The verdict, and the servers set aside by their position in the list.</returns>
        private static async Task<(TimeSyncVerdict Verdict, Int32[] SetAside)> Ask(TimeSourceAgreement  Agreement,
                                                                                  Byte                 MinServers,
                                                                                  params Double[]      OffBySeconds)
        {

            // One address each, as what is known of a server is known of its name.
            var servers = OffBySeconds.Select((seconds, i) => new EvilTimeServer(OffBy(seconds), IPAddress.Parse($"127.0.78.{i + 1}"))).ToArray();

            try
            {

                var endpoints = servers.Select((server, i) => new NTSServerEndpoint(
                                                                  DomainName.Parse($"127.0.78.{i + 1}"),
                                                                  server.NTSKEPort,
                                                                  server.NTPPort,
                                                                  RootCAs: [ X509Certificate2.CreateFromPem(server.TrustAnchorPem) ]
                                                              )).ToArray();

                var group     = new TimeSourceGroup("test", endpoints, MinServers, Agreement: Agreement);

                var engine    = new MeasurementEngine(new MonitoringConfig {
                                                          NTPTimeout    = TimeSpan.FromSeconds(30),
                                                          NTSKETimeout  = TimeSpan.FromSeconds(30)
                                                      });

                using var noNameServers = new DNSClient(SearchForIPv4DNSServers: false, SearchForIPv6DNSServers: false);

                TimeSyncVerdict verdict;
                var             rounds  = 0;

                // On a busy machine an answer may take so long that it says too little to be counted,
                // which is right and not what is asked here: then once more.
                do
                {
                    verdict = await group.Measure(engine, noNameServers);
                }
                while (verdict.Results.Any(result => result.NTP?.RootDistanceSeconds > 0.4) && ++rounds < 10);

                TestContext.Out.WriteLine($"{String.Join(", ", OffBySeconds)} s: {verdict}");

                foreach (var result in verdict.Results)
                    Assert.That(result.Success, Is.True, $"{result.ServerHostname}: {result.ErrorMessage}");

                return (verdict,
                        [ .. verdict.SetAside.Select(result => Array.FindIndex(endpoints, endpoint => endpoint.Hostname == result.ServerHostname)).Order() ]);

            }
            finally
            {
                foreach (var server in servers)
                    await server.DisposeAsync();
            }

        }

        #endregion


        #region OneLiarAmongThree_IsOutvoted_AndNamed(Seconds)

        /// <summary>
        /// The smallest number in which one that is wrong is outvoted - by five seconds, which the
        /// MaxDeviation of a minute does not notice, as well as by an hour.
        /// </summary>
        [TestCase(5)]
        [TestCase(-50)]
        [TestCase(3600)]
        public async Task OneLiarAmongThree_IsOutvoted_AndNamed(Double Seconds)
        {

            var (verdict, setAside) = await Ask(TimeSourceAgreement.WithinRootDistance, 2, 0, Seconds, 0);

            Assert.Multiple(() => {
                Assert.That(verdict.Outcome,             Is.EqualTo(TimeSyncOutcome.Usable), verdict.ToString());
                Assert.That(verdict.Offset?.Duration(),  Is.LessThan(TimeSpan.FromMilliseconds(500)));
                Assert.That(setAside,                    Is.EqualTo(new[] { 1 }), "the liar, and nobody else");
            });

        }

        #endregion

        #region WithoutAMajority_ThereIsNoTime(...)

        /// <summary>
        /// One against one, two against two, and three that each say something else: somebody lies,
        /// and it is not known who.
        /// </summary>
        [TestCase(new Double[] { 0, 50 })]
        [TestCase(new Double[] { 0, 0, 50, 50 })]
        [TestCase(new Double[] { 0, 5, 10 })]
        public async Task WithoutAMajority_ThereIsNoTime(Double[] OffBySeconds)
        {

            var (verdict, setAside) = await Ask(TimeSourceAgreement.WithinRootDistance, 2, OffBySeconds);

            Assert.Multiple(() => {
                Assert.That(verdict.Outcome,  Is.EqualTo(TimeSyncOutcome.ServersDisagree), verdict.ToString());
                Assert.That(verdict.Offset,   Is.Null);
                Assert.That(setAside,         Is.Empty);
            });

        }

        #endregion

        #region HonestServers_Agree(Agreement)

        /// <summary>
        /// The control: nobody lies, nobody is set aside.
        /// </summary>
        [Test]
        public async Task HonestServers_Agree([Values] TimeSourceAgreement Agreement)
        {

            var (verdict, setAside) = await Ask(Agreement, 4, 0, 0, 0, 0);

            Assert.Multiple(() => {
                Assert.That(verdict.Outcome,             Is.EqualTo(TimeSyncOutcome.Usable), verdict.ToString());
                Assert.That(verdict.Agreeing,            Is.EqualTo(4));
                Assert.That(verdict.Offset?.Duration(),  Is.LessThan(TimeSpan.FromMilliseconds(500)));
                Assert.That(setAside,                    Is.Empty);
            });

        }

        #endregion

        #region WithinMaxDeviation_WhatIsBeyondItIsOutvoted()

        /// <summary>
        /// The rule to be asked for, without the errors the servers admit: a liar an hour off is outvoted
        /// and named.
        /// </summary>
        [Test]
        public async Task WithinMaxDeviation_WhatIsBeyondItIsOutvoted()
        {

            var (verdict, setAside) = await Ask(TimeSourceAgreement.WithinMaxDeviation, 2, 3600, 0, 0);

            Assert.Multiple(() => {
                Assert.That(verdict.Outcome,             Is.EqualTo(TimeSyncOutcome.Usable), verdict.ToString());
                Assert.That(verdict.Offset?.Duration(),  Is.LessThan(TimeSpan.FromMilliseconds(500)));
                Assert.That(setAside,                    Is.EqualTo(new[] { 0 }));
            });

        }

        #endregion

        #region AMajorityOfLiars_IsBelieved()

        /// <summary>
        /// What no selection helps against, and why the servers should be of different operators.
        /// </summary>
        [Test]
        public async Task AMajorityOfLiars_IsBelieved()
        {

            var (verdict, setAside) = await Ask(TimeSourceAgreement.WithinRootDistance, 2, 0, 5, 5);

            Assert.That(verdict.Offset,  Is.EqualTo(TimeSpan.FromSeconds(5)).Within(TimeSpan.FromMilliseconds(500)), verdict.ToString());
            Assert.That(setAside,        Is.EqualTo(new[] { 0 }), "the honest one");

        }

        #endregion

    }

}
