using Newtonsoft.Json.Linq;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.Evil;
using NTSConformance.Core.Fixtures;
using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtpV5;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;
using org.GraphDefined.Vanaheimr.Norn.NTS;

namespace NTSConformance.CLI.Tests
{

    /// <summary>
    /// End-to-end process tests for the full protocol surface exposed by <c>norn</c>:
    /// NTPv5 (<c>--ntpv5</c>, <c>--negotiate</c>), NTP over TLS (<c>--tls</c>, <c>serve --tls-port</c>),
    /// NTS-KE and NTP over SSH (<c>--ssh</c>, <c>--ke-ssh</c>), signed responses (<c>--signed</c>),
    /// and multi-server consensus (<c>norn group</c>).
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Loopback)]
    public class ProtocolParityTests
    {

        #region NTPv5 (--ntpv5 and --negotiate)

        [Test]
        public async Task KeAndQuery_WithNtPv5_NegotiatesAndMeasuresNtPv5()
        {

            await using var fixture = await NornServerFixture.StartAsync(ntpv5: NTPv5Support.Draft);

            var ke = Norn.Run([ "ke", "127.0.0.1",
                                "--ke-port", fixture.NTSKEPort.ToString(),
                                "--ntpv5", "--insecure", "--ipv4", "--timeout", "30", "--json" ]);

            Assert.That(ke.ExitCode, Is.Zero, ke.Transcript);

            var keDoc = JObject.Parse(ke.StdOut);
            var protocols = keDoc["nextProtocols"]!.Values<Int32>().ToArray();
            Assert.That(protocols, Does.Contain((Int32) NTPv5Draft.NTSNextProtocolId),
                        $"expected NTPv5 next protocol in NTS-KE JSON:\n{ke.StdOut}");

            var query = Norn.Run([ "query", "127.0.0.1",
                                   "--ke-port", fixture.NTSKEPort.ToString(),
                                   "--port",    fixture.NTPPort.ToString(),
                                   "--ntpv5", "--insecure", "--ipv4", "--timeout", "30", "--json" ]);

            Assert.That(query.ExitCode, Is.Zero, query.Transcript);

            var queryDoc = JObject.Parse(query.StdOut);
            Assert.Multiple(() => {
                Assert.That(queryDoc["success"]?.Value<Boolean>(), Is.True,       query.StdOut);
                Assert.That(queryDoc["version"]?.Value<Int32>(),   Is.EqualTo(5), query.StdOut);
                Assert.That(queryDoc["nts"]?.Value<Boolean>(),     Is.True,       query.StdOut);
                Assert.That(fixture.Server.Metrics.NTPv5AuthenticatedResponsesSent, Is.GreaterThanOrEqualTo(1));
            });

        }

        [Test]
        public async Task Query_PlainNegotiate_UpgradesToNtPv5OnSecondQuery()
        {

            await using var fixture = await NornServerFixture.StartAsync(ntpv5: NTPv5Support.Draft);

            var query = Norn.Run([ "query", "127.0.0.1",
                                   "--port", fixture.NTPPort.ToString(),
                                   "--plain", "--negotiate", "--count", "2", "--interval", "0.05",
                                   "--ipv4", "--timeout", "30", "--json" ]);

            Assert.That(query.ExitCode, Is.Zero, query.Transcript);

            var doc          = JObject.Parse(query.StdOut);
            var measurements = (JArray) doc["measurements"]!;

            Assert.Multiple(() => {
                Assert.That(measurements.Count,                           Is.EqualTo(2));
                Assert.That(measurements[0]["version"]?.Value<Int32>(),   Is.EqualTo(4), "first exchange advertises in NTPv4");
                Assert.That(measurements[1]["version"]?.Value<Int32>(),   Is.EqualTo(5), "second exchange upgrades to NTPv5");
                Assert.That(fixture.Server.Metrics.NTPv5ResponsesSent,    Is.GreaterThanOrEqualTo(1));
            });

        }

        #endregion

        #region NTP over TLS (query --tls and serve --tls-port --ntpv5)

        [Test]
        public void ServeWithTlsPortAndNtPv5_AnsweredByQueryTlsInV4AndV5()
        {

            IPPort ntpPort, kePort, tlsPort;

            using (var tcpKe  = FreePort.ReserveTcp())
            using (var tcpTls = FreePort.ReserveTcp())
            using (var udp    = FreePort.ReserveUdp())
            {
                kePort  = tcpKe.Port;
                tlsPort = tcpTls.Port;
                ntpPort = udp.Port;
            }

            using var server = Norn.Start([ "serve",
                                            "--listen",   "127.0.0.1",
                                            "--port",     ntpPort.ToString(),
                                            "--ke-port",  kePort.ToString(),
                                            "--tls-port", tlsPort.ToString(),
                                            "--ntpv5" ]);

            Assert.That(server.WaitForOutput("Ctrl-C to stop."), Is.True, $"serve did not start:\n{server.Snapshot}");
            Assert.That(server.Snapshot, Does.Contain($"NTP over TLS listening on 127.0.0.1:{tlsPort}/tcp"));

            var v4 = Norn.Run([ "query", "127.0.0.1",
                                "--tls", "--port", tlsPort.ToString(),
                                "--insecure", "--ipv4", "--timeout", "30", "--json" ]);

            Assert.That(v4.ExitCode, Is.Zero, v4.Transcript);
            var v4Doc = JObject.Parse(v4.StdOut);

            var v5 = Norn.Run([ "query", "127.0.0.1",
                                "--tls", "--ntpv5", "--port", tlsPort.ToString(),
                                "--insecure", "--ipv4", "--timeout", "30", "--json" ]);

            Assert.That(v5.ExitCode, Is.Zero, v5.Transcript);
            var v5Doc = JObject.Parse(v5.StdOut);

            Assert.Multiple(() => {
                Assert.That(v4Doc["transport"]?.Value<String>(), Is.EqualTo("tls"));
                Assert.That(v4Doc["version"]?.Value<Int32>(),    Is.EqualTo(4));
                Assert.That(v4Doc["success"]?.Value<Boolean>(),  Is.True);
                Assert.That(v5Doc["transport"]?.Value<String>(), Is.EqualTo("tls"));
                Assert.That(v5Doc["version"]?.Value<Int32>(),    Is.EqualTo(5));
                Assert.That(v5Doc["success"]?.Value<Boolean>(),  Is.True);
            });

        }

        #endregion

        #region NTS-KE over SSH and NTP over SSH (ke --ssh, query --ssh, query --ke-ssh)

        [Test]
        public async Task KeAndQuery_OverSsh_WorkWithPinnedHostKey()
        {

            var clientKey  = SshHostKey.GenerateEd25519();
            var keyPath    = Path.Combine(Path.GetTempPath(), $"norn-cli-ssh-{Guid.NewGuid():N}.key");

            await SshKeyGenerator.WriteKeyPairAsync(clientKey, keyPath);

            try
            {

                await using var fixture = await NornServerFixture.StartAsync(
                                                    sshClientKey: clientKey,
                                                    ntpOverSsh:   true,
                                                    ntpv5:        NTPv5Support.Draft
                                                );

                var hostKeyFp = SshFingerprint.Sha256(fixture.Server.SSHHostKeys[0].PublicKeyBlob);
                var sshPort   = fixture.SSHPort!.Value.ToString();

                var ke = Norn.Run([ "ke", "127.0.0.1",
                                    "--ssh",
                                    "--ssh-port",     sshPort,
                                    "--ssh-user",     "ntsuser",
                                    "--ssh-key",      keyPath,
                                    "--ssh-host-key", hostKeyFp,
                                    "--ipv4", "--timeout", "30", "--json" ]);

                Assert.That(ke.ExitCode, Is.Zero, ke.Transcript);
                var keDoc = JObject.Parse(ke.StdOut);

                var ntpOverSsh = Norn.Run([ "query", "127.0.0.1",
                                            "--ssh", "--ntpv5",
                                            "--ssh-port",     sshPort,
                                            "--ssh-user",     "ntsuser",
                                            "--ssh-key",      keyPath,
                                            "--ssh-host-key", hostKeyFp,
                                            "--ipv4", "--timeout", "30", "--json" ]);

                Assert.That(ntpOverSsh.ExitCode, Is.Zero, ntpOverSsh.Transcript);
                var sshDoc = JObject.Parse(ntpOverSsh.StdOut);

                var keSshUdp = Norn.Run([ "query", "127.0.0.1",
                                          "--ke-ssh",
                                          "--port",         fixture.NTPPort.ToString(),
                                          "--ssh-port",     sshPort,
                                          "--ssh-user",     "ntsuser",
                                          "--ssh-key",      keyPath,
                                          "--ssh-host-key", hostKeyFp,
                                          "--ipv4", "--timeout", "30", "--json" ]);

                Assert.That(keSshUdp.ExitCode, Is.Zero, keSshUdp.Transcript);
                var keSshDoc = JObject.Parse(keSshUdp.StdOut);

                Assert.Multiple(() => {
                    Assert.That(keDoc["transport"]?.Value<String>(),      Is.EqualTo("ssh"));
                    Assert.That(keDoc["success"]?.Value<Boolean>(),       Is.True);
                    Assert.That(keDoc["ssh"]?["hostKey"]?.Value<String>(),Is.EqualTo(hostKeyFp));

                    Assert.That(sshDoc["transport"]?.Value<String>(),     Is.EqualTo("ssh"));
                    Assert.That(sshDoc["version"]?.Value<Int32>(),        Is.EqualTo(5));
                    Assert.That(sshDoc["success"]?.Value<Boolean>(),      Is.True);

                    Assert.That(keSshDoc["transport"]?.Value<String>(),   Is.EqualTo("ke-ssh"));
                    Assert.That(keSshDoc["nts"]?.Value<Boolean>(),        Is.True);
                    Assert.That(keSshDoc["success"]?.Value<Boolean>(),    Is.True);
                });

            }
            finally
            {
                try { File.Delete(keyPath); } catch { }
                try { File.Delete(keyPath + ".pub"); } catch { }
            }

        }

        #endregion

        #region Signed responses (query --signed)

        [Test]
        public async Task Query_WithSigned_VerifiesServerSignatureInV4AndV5()
        {

            var signingKey = KeyPair.GenerateECKeys(7, "secp256r1");

            await using var fixture = await NornServerFixture.StartAsync(
                                                keyPairs: [ signingKey ],
                                                ntpv5:    NTPv5Support.Draft
                                            );

            var v4 = Norn.Run([ "query", "127.0.0.1",
                                "--ke-port",        fixture.NTSKEPort.ToString(),
                                "--port",           fixture.NTPPort.ToString(),
                                "--signed",
                                "--signing-key-id", "7",
                                "--insecure", "--ipv4", "--timeout", "30", "--json" ]);

            Assert.That(v4.ExitCode, Is.Zero, v4.Transcript);
            var v4Doc = JObject.Parse(v4.StdOut);

            var v5 = Norn.Run([ "query", "127.0.0.1",
                                "--ke-port",        fixture.NTSKEPort.ToString(),
                                "--port",           fixture.NTPPort.ToString(),
                                "--ntpv5",
                                "--signed",
                                "--signing-key-id", "7",
                                "--insecure", "--ipv4", "--timeout", "30", "--json" ]);

            Assert.That(v5.ExitCode, Is.Zero, v5.Transcript);
            var v5Doc = JObject.Parse(v5.StdOut);

            Assert.Multiple(() => {
                Assert.That(v4Doc["measurements"]?[0]?["signature"]?.Value<String>(),    Is.EqualTo("Verified"), v4.StdOut);
                Assert.That(v4Doc["measurements"]?[0]?["signingKeyId"]?.Value<Int32>(),  Is.EqualTo(7),          v4.StdOut);
                Assert.That(v5Doc["measurements"]?[0]?["signature"]?.Value<String>(),    Is.EqualTo("Verified"), v5.StdOut);
                Assert.That(v5Doc["measurements"]?[0]?["signingKeyId"]?.Value<Int32>(),  Is.EqualTo(7),          v5.StdOut);
            });

        }

        #endregion

        #region Multi-server consensus (norn group)

        [Test]
        public async Task Group_OutvotesALyingServerAmongThree()
        {

            static EvilTrick OffBy(Double seconds)
                => new ($"off-{seconds}", EvilAttacker.TheServer, EvilVerdict.CannotTell, "RFC 5905 § 11.2", "") {
                       Answer = exchange => {
                           var packet = exchange.Truth();
                           var off    = TimeSpan.FromSeconds(seconds);
                           packet.ReferenceTimestamp = RawNtpTimestamp.FromDateTime(exchange.ReceivedAt + off - TimeSpan.FromSeconds(16));
                           packet.ReceiveTimestamp   = RawNtpTimestamp.FromDateTime(exchange.ReceivedAt + off);
                           packet.TransmitTimestamp  = RawNtpTimestamp.FromDateTime(DateTime.UtcNow     + off);
                           return [ new ScriptedDatagram(exchange.Write(packet)) ];
                       }
                   };

            await using var honest1 = new EvilTimeServer(OffBy(0),    IPAddress.Parse("127.0.79.1"));
            await using var honest2 = new EvilTimeServer(OffBy(0),    IPAddress.Parse("127.0.79.2"));
            await using var liar    = new EvilTimeServer(OffBy(3600), IPAddress.Parse("127.0.79.3"));

            var run = Norn.Run([ "group",
                                 $"127.0.79.1:{honest1.NTSKEPort}/{honest1.NTPPort}",
                                 $"127.0.79.2:{honest2.NTSKEPort}/{honest2.NTPPort}",
                                 $"127.0.79.3:{liar.NTSKEPort}/{liar.NTPPort}",
                                 "--min-servers", "2",
                                 "--insecure", "--ipv4", "--timeout", "30", "--json" ]);

            Assert.That(run.ExitCode, Is.Zero, run.Transcript);

            var doc      = JObject.Parse(run.StdOut);
            var setAside = doc["setAside"]!.Values<String>().ToArray();

            Assert.Multiple(() => {
                Assert.That(doc["usable"]?.Value<Boolean>(),     Is.True,       run.StdOut);
                Assert.That(doc["outcome"]?.Value<String>(),     Is.EqualTo("Usable"));
                Assert.That(doc["agreeing"]?.Value<Int32>(),     Is.EqualTo(2));
                Assert.That(setAside,                            Is.EqualTo(new[] { "127.0.79.3" }),
                            $"expected the lying server 127.0.79.3 to be set aside:\n{run.StdOut}");
                Assert.That(Math.Abs(doc["offsetMilliseconds"]!.Value<Double>()), Is.LessThan(500.0),
                            "consensus offset must follow the two honest servers, not the 1-hour lie");
            });

        }

        #endregion

    }

}
