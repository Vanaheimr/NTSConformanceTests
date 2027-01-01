using Newtonsoft.Json.Linq;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.Evil;
using NTSConformance.Core.Fixtures;
using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtpV5;
using NTSConformance.Core.RawRoughtime;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.Roughtime;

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

        #region Roughtime (norn roughtime & query --bootstrap-roughtime)

        [Test]
        public async Task RoughtimeCli_ListsSuites_QueriesEd448AndMLDsa_DetectsAndVerifiesMalfeasance_AndBootstrapsQuery()
        {

            // 1. --list-suites must include Ed25519, Ed448 and PQC/hybrid suites.
            var list = Norn.Run([ "roughtime", "--list-suites", "--json" ]);
            Assert.That(list.ExitCode, Is.Zero, list.Transcript);
            var suitesDoc  = JObject.Parse(list.StdOut);
            var suiteNames = suitesDoc["suites"]!.Select(s => s["publicKeyType"]!.Value<String>()).ToArray();
            Assert.That(suiteNames, Does.Contain("ed25519"));
            Assert.That(suiteNames, Does.Contain("ed448"));
            Assert.That(suiteNames, Does.Contain("ml-dsa-65"));
            Assert.That(suiteNames, Does.Contain("ed448+ml-dsa-87"));
            Assert.That(suiteNames, Does.Contain("slh-dsa-sha2-128s"));

            // 2. Query an independent Ed448 scripted server directly.
            await using var ed448Srv = new ScriptedRoughtimeServer(RawRoughtimeConstants.VerEd448);
            var single = Norn.Run([ "roughtime", "127.0.0.1",
                                    "--port",       ed448Srv.UdpPort.ToString(),
                                    "--public-key", Convert.ToBase64String(ed448Srv.PublicKey),
                                    "--suite",      "ed448",
                                    "--udp", "--json" ]);
            Assert.That(single.ExitCode, Is.Zero, single.Transcript);
            var singleDoc = JObject.Parse(single.StdOut);
            Assert.That(singleDoc["success"]?.Value<Boolean>(), Is.True, single.StdOut);

            // 3. Chain 3 servers where 1 lies, emit malfeasance JSON, then verify it via --verify-malfeasance.
            await using var honest1 = new ScriptedRoughtimeServer(RawRoughtimeConstants.VerV1_Ed25519);
            await using var liar2   = new ScriptedRoughtimeServer(RawRoughtimeConstants.VerV1_Ed25519, ClockOffset: TimeSpan.FromHours(2));
            await using var honest3 = new ScriptedRoughtimeServer(RawRoughtimeConstants.VerMLDsa65, EnableUdp: false, EnableTcp: true);

            var serversFile     = Path.Combine(Path.GetTempPath(), $"rt-servers-{Guid.NewGuid():N}.json");
            var honestFile      = Path.Combine(Path.GetTempPath(), $"rt-honest-{Guid.NewGuid():N}.json");
            var malfeasanceFile = Path.Combine(Path.GetTempPath(), $"rt-malfeasance-{Guid.NewGuid():N}.json");

            try
            {
                var mixedList = RoughtimeServerEndpoint.ToServerListJson([
                    new RoughtimeServerEndpoint("h1", RoughtimeSuites.Ed25519, honest1.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", IPPort.Parse(honest1.UdpPort)) ]),
                    new RoughtimeServerEndpoint("l2", RoughtimeSuites.Ed25519, liar2.PublicKey,   [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", IPPort.Parse(liar2.UdpPort)) ]),
                    new RoughtimeServerEndpoint("h3", RoughtimeSuites.MLDsa65, honest3.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Tcp, "127.0.0.1", IPPort.Parse(honest3.TcpPort)) ])
                ]);
                await File.WriteAllTextAsync(serversFile, mixedList);

                var chainRun = Norn.Run([ "roughtime",
                                          "--servers",         serversFile,
                                          "--no-repeat",
                                          "--min-servers",     "3",
                                          "--malfeasance-out", malfeasanceFile,
                                          "--json" ]);
                Assert.That(chainRun.ExitCode, Is.EqualTo(1), "Malfeasance must yield non-zero exit code.");
                Assert.That(File.Exists(malfeasanceFile), Is.True, "Malfeasance report file must be written.");

                var verifyRun = Norn.Run([ "roughtime", "--verify-malfeasance", malfeasanceFile, "--json" ]);
                Assert.That(verifyRun.ExitCode, Is.Zero, verifyRun.Transcript);
                var verifyDoc = JObject.Parse(verifyRun.StdOut);
                Assert.That(verifyDoc["validProof"]?.Value<Boolean>(), Is.True, verifyRun.StdOut);

                // 4. norn query --bootstrap-roughtime against an honest 3-server list (RFC 10049 § 8.1) + local NTS server.
                var honestList = RoughtimeServerEndpoint.ToServerListJson([
                    new RoughtimeServerEndpoint("h1", RoughtimeSuites.Ed25519, honest1.PublicKey,  [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", IPPort.Parse(honest1.UdpPort)) ]),
                    new RoughtimeServerEndpoint("h2", RoughtimeSuites.Ed448,   ed448Srv.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", IPPort.Parse(ed448Srv.UdpPort)) ]),
                    new RoughtimeServerEndpoint("h3", RoughtimeSuites.MLDsa65, honest3.PublicKey,  [ new RoughtimeAddress(RoughtimeTransport.Tcp, "127.0.0.1", IPPort.Parse(honest3.TcpPort)) ])
                ]);
                await File.WriteAllTextAsync(honestFile, honestList);

                await using var nts = await NornServerFixture.StartAsync();
                var queryRun = Norn.Run([ "query", "127.0.0.1",
                                          "--ke-port",             nts.NTSKEPort.ToString(),
                                          "--port",                nts.NTPPort.ToString(),
                                          "--bootstrap-roughtime", honestFile,
                                          "--insecure", "--ipv4", "--timeout", "30", "--json" ]);
                Assert.That(queryRun.ExitCode, Is.Zero, queryRun.Transcript);
                var queryDoc = JObject.Parse(queryRun.StdOut);
                Assert.That(queryDoc["success"]?.Value<Boolean>(), Is.True, queryRun.StdOut);
            }
            finally
            {
                try { File.Delete(serversFile); }     catch { }
                try { File.Delete(honestFile); }      catch { }
                try { File.Delete(malfeasanceFile); } catch { }
            }

        }

        [Test]
        public void Serve_WithRoughtimeKeys_PersistsAndReloadsStableIdentityAcrossRestarts()
        {

            static IPPort FreeUdpAndTcpPort()
            {
                for (var attempt = 0; attempt < 20; attempt++)
                {
                    using var tcp = FreePort.ReserveTcp();
                    try
                    {
                        using var udp = new System.Net.Sockets.UdpClient(new IPEndPoint(IPAddress.Loopback, tcp.Port.ToUInt16()));
                        return tcp.Port;
                    }
                    catch (System.Net.Sockets.SocketException)
                    {
                        // Retry if the TCP-free port is reserved/in-use on UDP.
                    }
                }
                throw new InvalidOperationException("Could not find a loopback port free on both TCP and UDP.");
            }

            var keysFile = Path.Combine(Path.GetTempPath(), $"norn-serve-rtkeys-{Guid.NewGuid():N}.json");

            try
            {

                IPPort ntpPort1, kePort1;
                using (var tcpKe = FreePort.ReserveTcp())
                using (var udp   = FreePort.ReserveUdp())
                {
                    kePort1  = tcpKe.Port;
                    ntpPort1 = udp.Port;
                }
                var rtPort1 = FreeUdpAndTcpPort();

                String firstEd25519Key;
                String firstEd448Key;

                using (var srv1 = Norn.Start([ "serve",
                                               "--listen",           "127.0.0.1",
                                               "--port",             ntpPort1.ToString(),
                                               "--ke-port",          kePort1.ToString(),
                                               "--roughtime-port",   rtPort1.ToString(),
                                               "--roughtime-keys",   keysFile,
                                               "--roughtime-suites", "ed25519,ed448" ]))
                {
                    Assert.That(srv1.WaitForOutput("Ctrl-C to stop."), Is.True, $"serve #1 did not start:\n{srv1.Snapshot}");
                    Assert.That(File.Exists(keysFile), Is.True, "First start must create the persistent Roughtime key file.");

                    var keys1 = RoughtimeKeyStore.Load(keysFile);
                    Assert.That(keys1.Count, Is.EqualTo(2));
                    firstEd25519Key = keys1[0].PublicKeyBase64;
                    firstEd448Key   = keys1[1].PublicKeyBase64;

                    // Private key bytes must NEVER appear on stdout/stderr.
                    Assert.That(srv1.Snapshot, Does.Not.Contain(Convert.ToBase64String(keys1[0].PrivateKey)));
                    Assert.That(srv1.Snapshot, Does.Not.Contain(Convert.ToBase64String(keys1[1].PrivateKey)));

                    var q1 = Norn.Run([ "roughtime", "127.0.0.1",
                                        "--port",       rtPort1.ToString(),
                                        "--public-key", firstEd448Key,
                                        "--suite",      "ed448",
                                        "--tcp", "--json" ]);
                    Assert.That(q1.ExitCode, Is.Zero, q1.Transcript);
                }

                IPPort ntpPort2, kePort2;
                using (var tcpKe = FreePort.ReserveTcp())
                using (var udp   = FreePort.ReserveUdp())
                {
                    kePort2  = tcpKe.Port;
                    ntpPort2 = udp.Port;
                }
                var rtPort2 = FreeUdpAndTcpPort();

                using (var srv2 = Norn.Start([ "serve",
                                               "--listen",           "127.0.0.1",
                                               "--port",             ntpPort2.ToString(),
                                               "--ke-port",          kePort2.ToString(),
                                               "--roughtime-port",   rtPort2.ToString(),
                                               "--roughtime-keys",   keysFile ]))
                {
                    Assert.That(srv2.WaitForOutput("Ctrl-C to stop."), Is.True, $"serve #2 did not start:\n{srv2.Snapshot}");
                    Assert.That(srv2.Snapshot, Does.Contain("loaded from"));

                    var q2 = Norn.Run([ "roughtime", "127.0.0.1",
                                        "--port",       rtPort2.ToString(),
                                        "--public-key", firstEd25519Key,
                                        "--suite",      "ed25519",
                                        "--udp", "--json" ]);
                    Assert.That(q2.ExitCode, Is.Zero, q2.Transcript);

                    var q3 = Norn.Run([ "roughtime", "127.0.0.1",
                                        "--port",       rtPort2.ToString(),
                                        "--public-key", firstEd448Key,
                                        "--suite",      "ed448",
                                        "--tcp", "--json" ]);
                    Assert.That(q3.ExitCode, Is.Zero, q3.Transcript);
                }

            }
            finally
            {
                try { File.Delete(keysFile); } catch { }
            }

        }

        #endregion

    }

}
