using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.RawRoughtime;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Norn.Roughtime;

namespace NTSConformance.Server.Tests
{

    /// <summary>
    /// Independent RFC 10049 server conformance tests against Norn's <see cref="RoughtimeServer"/>.
    /// Requests are built and responses are cryptographically verified solely by
    /// <see cref="RawRoughtimeWire"/> and <see cref="RawRoughtimeCrypto"/> (sharing zero protocol
    /// or crypto helpers with Norn).
    /// </summary>
    [TestFixture]
    public class RoughtimeServerTests
    {

        #region All 8 signature suites verified independently (RFC 10049 § 5.2, § 5.3, § 9.5)

        [TestCase("ed25519",           RawRoughtimeConstants.VerV1_Ed25519,      true)]
        [TestCase("ed448",             RawRoughtimeConstants.VerEd448,           true)]
        [TestCase("ml-dsa-44",         RawRoughtimeConstants.VerMLDsa44,         false)]
        [TestCase("ml-dsa-65",         RawRoughtimeConstants.VerMLDsa65,         false)]
        [TestCase("ml-dsa-87",         RawRoughtimeConstants.VerMLDsa87,         false)]
        [TestCase("ed25519+ml-dsa-65", RawRoughtimeConstants.VerHybridEd25519,   false)]
        [TestCase("ed448+ml-dsa-87",   RawRoughtimeConstants.VerHybridEd448,     false)]
        [TestCase("slh-dsa-sha2-128s", RawRoughtimeConstants.VerSlhDsaSha2_128s, false)]
        public async Task ServerResponse_VerifiesIndependentlyForEverySuite(String   SuiteName,
                                                                            UInt32   ExpectedVersionId,
                                                                            Boolean  AlsoTestUdp)
        {

            Assert.That(RoughtimeSuites.TryGetByPublicKeyType(SuiteName, out var suite), Is.True);
            var rootKey = suite!.GenerateKeyPair();

            await using var server = new RoughtimeServer(
                                         RootKeys:       [ rootKey ],
                                         Port:           IPPort.Zero,
                                         ListenAddress:  IPAddress.Loopback,
                                         EnableUdp:      AlsoTestUdp,
                                         EnableTcp:      true
                                     );
            await server.StartAsync();

            // Build an independent request with RawRoughtimeWire (no Norn request builder).
            var nonce      = RandomNumberGenerator.GetBytes(32);
            var srvId      = RawRoughtimeCrypto.ServerId(rootKey.PublicKey);
            var tcpReqBody = RawRoughtimeWire.EncodeMessage([
                                 (RawRoughtimeConstants.TagVER,  RawRoughtimeWire.UInt32ListLe(ExpectedVersionId)),
                                 (RawRoughtimeConstants.TagSRV,  srvId),
                                 (RawRoughtimeConstants.TagNONC, nonce),
                                 (RawRoughtimeConstants.TagTYPE, RawRoughtimeWire.UInt32Le(0U))
                             ]);
            var tcpReqPkt  = RawRoughtimeWire.WrapPacket(tcpReqBody);

            // SLH-DSA-SHA2-128s signs both DELE and SREP in software and can exceed 10 s under parallel CI load.
            var tcpRespPkt = await RawRoughtimeWire.ExchangeTcpAsync(IPAddress.Loopback, server.TcpPort!.Value.ToUInt16(), tcpReqPkt, TimeSpan.FromSeconds(30));
            VerifyResponseIndependently(tcpRespPkt, tcpReqPkt, nonce, ExpectedVersionId, rootKey.PublicKey);

            if (AlsoTestUdp)
            {
                // Pad UDP request to >= 1024 octets with ZZZZ (RFC 10049 § 5.1, § 9.7).
                var padLen     = 1024 - tcpReqBody.Length - 8;
                var udpReqBody = RawRoughtimeWire.EncodeMessage([
                                     (RawRoughtimeConstants.TagVER,  RawRoughtimeWire.UInt32ListLe(ExpectedVersionId)),
                                     (RawRoughtimeConstants.TagSRV,  srvId),
                                     (RawRoughtimeConstants.TagNONC, nonce),
                                     (RawRoughtimeConstants.TagTYPE, RawRoughtimeWire.UInt32Le(0U)),
                                     (RawRoughtimeConstants.TagZZZZ, new Byte[Math.Max(0, padLen)])
                                 ]);
                var udpReqPkt  = RawRoughtimeWire.WrapPacket(udpReqBody);

                var udpRespPkt = await RawRoughtimeWire.ExchangeUdpAsync(IPAddress.Loopback, server.UdpPort!.Value.ToUInt16(), udpReqPkt, TimeSpan.FromSeconds(10));
                Assert.That(udpRespPkt.Length, Is.LessThanOrEqualTo(udpReqPkt.Length),
                            "RFC 10049 § 9.7: UDP response MUST NOT exceed UDP request size.");
                VerifyResponseIndependently(udpRespPkt, udpReqPkt, nonce, ExpectedVersionId, rootKey.PublicKey);
            }

        }

        #endregion

        #region RFC 10049 § 5.1 / § 9.7 negative request handling

        [Test]
        public void Server_SilentlyDropsShortUdpRequest_AndInvalidRequests()
        {

            var key = RoughtimeSuites.Ed25519.GenerateKeyPair();
            using var server = new RoughtimeServer([ key ], Port: IPPort.Zero, ListenAddress: IPAddress.Loopback);

            var nonce = RandomNumberGenerator.GetBytes(32);
            var srvId = RawRoughtimeCrypto.ServerId(key.PublicKey);

            // 1. Short unpadded UDP request whose response would exceed the request length MUST be
            //    dropped to prevent amplification (RFC 10049 § 5.1, § 9.7).
            var shortReq = RawRoughtimeWire.WrapPacket(RawRoughtimeWire.EncodeMessage([
                               (RawRoughtimeConstants.TagVER,  RawRoughtimeWire.UInt32ListLe(RawRoughtimeConstants.VerV1_Ed25519)),
                               (RawRoughtimeConstants.TagSRV,  srvId),
                               (RawRoughtimeConstants.TagNONC, nonce),
                               (RawRoughtimeConstants.TagTYPE, RawRoughtimeWire.UInt32Le(0U))
                           ]));
            Assert.That(server.HandleRequestPacket(shortReq, RoughtimeTransport.Udp), Is.Null,
                        "UDP request shorter than its response must be dropped to prevent amplification (RFC 10049 § 9.7).");
            Assert.That(server.Metrics.AmplificationRefused, Is.EqualTo(1));

            // Same unpadded request MUST succeed over TCP (RFC 10049 § 5).
            var tcpReply = server.HandleRequestPacket(shortReq, RoughtimeTransport.Tcp);
            Assert.That(tcpReply, Is.Not.Null);
            VerifyResponseIndependently(tcpReply!, shortReq, nonce, RawRoughtimeConstants.VerV1_Ed25519, key.PublicKey);

            // 2. TYPE=1 in a request MUST be ignored (RFC 10049 § 5.1.3).
            var badType = RawRoughtimeWire.WrapPacket(RawRoughtimeWire.EncodeMessage([
                              (RawRoughtimeConstants.TagVER,  RawRoughtimeWire.UInt32ListLe(RawRoughtimeConstants.VerV1_Ed25519)),
                              (RawRoughtimeConstants.TagSRV,  srvId),
                              (RawRoughtimeConstants.TagNONC, nonce),
                              (RawRoughtimeConstants.TagTYPE, RawRoughtimeWire.UInt32Le(1U))
                          ]));
            Assert.That(server.HandleRequestPacket(badType, RoughtimeTransport.Tcp), Is.Null,
                        "Request with TYPE=1 MUST be ignored (RFC 10049 § 5.1.3).");

            // 3. Unknown SRV MUST be ignored (RFC 10049 § 5.1.4).
            var unknownSrv = RawRoughtimeWire.WrapPacket(RawRoughtimeWire.EncodeMessage([
                                 (RawRoughtimeConstants.TagVER,  RawRoughtimeWire.UInt32ListLe(RawRoughtimeConstants.VerV1_Ed25519)),
                                 (RawRoughtimeConstants.TagSRV,  RandomNumberGenerator.GetBytes(32)),
                                 (RawRoughtimeConstants.TagNONC, nonce),
                                 (RawRoughtimeConstants.TagTYPE, RawRoughtimeWire.UInt32Le(0U))
                             ]));
            Assert.That(server.HandleRequestPacket(unknownSrv, RoughtimeTransport.Tcp), Is.Null,
                        "Request with unknown SRV MUST be ignored (RFC 10049 § 5.1.4).");

            // 4. Unsorted tags MUST be rejected (RFC 10049 § 4.2).
            var unsorted = RawRoughtimeWire.WrapPacket(RawRoughtimeWire.EncodeMessageRaw([
                               (RawRoughtimeConstants.TagTYPE, RawRoughtimeWire.UInt32Le(0U)),
                               (RawRoughtimeConstants.TagVER,  RawRoughtimeWire.UInt32ListLe(RawRoughtimeConstants.VerV1_Ed25519)),
                               (RawRoughtimeConstants.TagNONC, nonce)
                           ]));
            Assert.That(server.HandleRequestPacket(unsorted, RoughtimeTransport.Tcp), Is.Null,
                        "Request with unsorted tags MUST be rejected (RFC 10049 § 4.2).");

            // 5. Wrong NONC length (16 bytes instead of 32) MUST be ignored (RFC 10049 § 5.1.2).
            var shortNonce = RawRoughtimeWire.WrapPacket(RawRoughtimeWire.EncodeMessage([
                                 (RawRoughtimeConstants.TagVER,  RawRoughtimeWire.UInt32ListLe(RawRoughtimeConstants.VerV1_Ed25519)),
                                 (RawRoughtimeConstants.TagNONC, RandomNumberGenerator.GetBytes(16)),
                                 (RawRoughtimeConstants.TagTYPE, RawRoughtimeWire.UInt32Le(0U))
                             ]));
            Assert.That(server.HandleRequestPacket(shortNonce, RoughtimeTransport.Tcp), Is.Null,
                        "Request with 16-byte NONC MUST be ignored (RFC 10049 § 5.1.2).");

        }

        #endregion

        #region Merkle batch signing verified independently (RFC 10049 § 5.3)

        [Test]
        public void ServerBatch_FiveRequests_EveryMerkleProofVerifiesIndependently()
        {

            var key = RoughtimeSuites.Ed448.GenerateKeyPair();
            using var server = new RoughtimeServer([ key ], Port: IPPort.Zero, ListenAddress: IPAddress.Loopback);

            var srvId    = RawRoughtimeCrypto.ServerId(key.PublicKey);
            var nonces   = Enumerable.Range(0, 5).Select(_ => RandomNumberGenerator.GetBytes(32)).ToArray();
            var requests = nonces.Select(n => RawRoughtimeWire.WrapPacket(RawRoughtimeWire.EncodeMessage([
                               (RawRoughtimeConstants.TagVER,  RawRoughtimeWire.UInt32ListLe(RawRoughtimeConstants.VerEd448)),
                               (RawRoughtimeConstants.TagSRV,  srvId),
                               (RawRoughtimeConstants.TagNONC, n),
                               (RawRoughtimeConstants.TagTYPE, RawRoughtimeWire.UInt32Le(0U))
                           ]))).ToArray();

            var batch     = requests.Zip(nonces, (req, nonce) => (req, nonce)).ToArray();
            var responses = server.BuildBatchForKey(key, batch);
            Assert.That(responses.Count, Is.EqualTo(5));

            for (var i = 0; i < 5; i++)
                VerifyResponseIndependently(responses[i], requests[i], nonces[i], RawRoughtimeConstants.VerEd448, key.PublicKey);

        }

        #endregion

        #region TCP connection flood, per-IP limit & slowloris lifetime hardening

        [Test]
        public async Task ServerTcp_BoundsHalfOpenConnectionsPerIp_AndReapsSlowlorisByLifetime()
        {

            var key = RoughtimeSuites.Ed25519.GenerateKeyPair();

            await using var server = new RoughtimeServer(
                                         RootKeys:                     [ key ],
                                         Port:                         IPPort.Zero,
                                         ListenAddress:                IPAddress.Any,
                                         EnableUdp:                    false,
                                         EnableTcp:                    true,
                                         MaxConcurrentTcpConnections:  4,
                                         MaxTcpConnectionsPerClient:   2,
                                         TcpIdleTimeout:               TimeSpan.FromMilliseconds(250),
                                         MaxTcpConnectionLifetime:     TimeSpan.FromMilliseconds(400)
                                     );
            await server.StartAsync();

            var port = server.TcpPort!.Value.ToUInt16();

            // Open 6 half-open sockets from 127.0.0.1 simultaneously: server must never hold more
            // than MaxTcpConnectionsPerClient (2) and must reject the rest immediately.
            var sockets = new List<System.Net.Sockets.TcpClient>();
            try
            {
                for (var i = 0; i < 6; i++)
                {
                    var tcp = new System.Net.Sockets.TcpClient(new IPEndPoint(IPAddress.Parse("127.0.0.1"), 0));
                    await tcp.ConnectAsync(IPAddress.Parse("127.0.0.1"), port);
                    sockets.Add(tcp);
                }

                Assert.That(() => server.Metrics.TcpConnectionsRejected, Is.GreaterThanOrEqualTo(4).After(5000, 20),
                            "Per-IP cap (2) must reject excess half-open TCP connections from one address.");
                Assert.That(server.OpenTcpConnections, Is.LessThanOrEqualTo(2));

                // Meanwhile an honest client on 127.0.0.2 still gets a valid independent RFC 10049 response.
                var nonce  = RandomNumberGenerator.GetBytes(32);
                var reqPkt = RawRoughtimeWire.WrapPacket(RawRoughtimeWire.EncodeMessage([
                                 (RawRoughtimeConstants.TagVER,  RawRoughtimeWire.UInt32ListLe(RawRoughtimeConstants.VerV1_Ed25519)),
                                 (RawRoughtimeConstants.TagSRV,  RawRoughtimeCrypto.ServerId(key.PublicKey)),
                                 (RawRoughtimeConstants.TagNONC, nonce),
                                 (RawRoughtimeConstants.TagTYPE, RawRoughtimeWire.UInt32Le(0U))
                             ]));

                using var honest = new System.Net.Sockets.TcpClient(new IPEndPoint(IPAddress.Parse("127.0.0.2"), 0));
                await honest.ConnectAsync(IPAddress.Parse("127.0.0.2"), port);
                await honest.GetStream().WriteAsync(reqPkt);
                await honest.GetStream().FlushAsync();

                var header = new Byte[RawRoughtimeConstants.HeaderSize];
                await RawRoughtimeWire.ReadExactAsync(honest.GetStream(), header, CancellationToken.None);
                var len = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(8, 4));
                var rep = new Byte[RawRoughtimeConstants.HeaderSize + len];
                header.CopyTo(rep, 0);
                await RawRoughtimeWire.ReadExactAsync(honest.GetStream(), rep.AsMemory(RawRoughtimeConstants.HeaderSize, (Int32) len), CancellationToken.None);

                VerifyResponseIndependently(rep, reqPkt, nonce, RawRoughtimeConstants.VerV1_Ed25519, key.PublicKey);
            }
            finally
            {
                foreach (var s in sockets)
                    try { s.Dispose(); } catch { }
            }

            // All connections (including any remaining half-open ones) must be reaped cleanly.
            Assert.That(() => server.OpenTcpConnections, Is.EqualTo(0).After(5000, 25));

        }

        #endregion

        #region Independent verifier helper

        private static void VerifyResponseIndependently(Byte[]  ResponsePacket,
                                                        Byte[]  RequestPacket,
                                                        Byte[]  ExpectedNonce,
                                                        UInt32  ExpectedVersion,
                                                        Byte[]  RootPublicKey)
        {

            Assert.That(RawRoughtimeWire.TryUnwrapPacket(ResponsePacket, out var respMsgBytes, out var unwrapErr),
                        Is.True,
                        $"Unwrap failed: {unwrapErr}");

            Assert.That(RawRoughtimeWire.TryParseMessage(respMsgBytes, out var top, out var parseErr),
                        Is.True,
                        $"Top-level parse failed: {parseErr}");

            Assert.Multiple(() => {
                Assert.That(BinaryPrimitives.ReadUInt32LittleEndian(top[RawRoughtimeConstants.TagTYPE]), Is.EqualTo(1U), "TYPE must be 1");
                Assert.That(top[RawRoughtimeConstants.TagNONC], Is.EqualTo(ExpectedNonce), "NONC must echo request nonce");
            });

            Assert.That(RawRoughtimeWire.TryParseMessage(top[RawRoughtimeConstants.TagSREP], out var srep, out var srepErr), Is.True, srepErr);
            Assert.That(RawRoughtimeWire.TryParseMessage(top[RawRoughtimeConstants.TagCERT], out var cert, out var certErr), Is.True, certErr);
            Assert.That(RawRoughtimeWire.TryParseMessage(cert[RawRoughtimeConstants.TagDELE], out var dele, out var deleErr), Is.True, deleErr);

            var ver  = BinaryPrimitives.ReadUInt32LittleEndian(srep[RawRoughtimeConstants.TagVER]);
            var radi = BinaryPrimitives.ReadUInt32LittleEndian(srep[RawRoughtimeConstants.TagRADI]);
            var midp = BinaryPrimitives.ReadUInt64LittleEndian(srep[RawRoughtimeConstants.TagMIDP]);
            var root = srep[RawRoughtimeConstants.TagROOT];
            var mint = BinaryPrimitives.ReadUInt64LittleEndian(dele[RawRoughtimeConstants.TagMINT]);
            var maxt = BinaryPrimitives.ReadUInt64LittleEndian(dele[RawRoughtimeConstants.TagMAXT]);
            var indx = BinaryPrimitives.ReadUInt32LittleEndian(top[RawRoughtimeConstants.TagINDX]);
            var path = top[RawRoughtimeConstants.TagPATH];

            var (pkSize, sigSize)  = RawRoughtimeCrypto.SizesFor(ExpectedVersion);
            var (deleCtx, respCtx) = RawRoughtimeCrypto.ContextsFor(ExpectedVersion);

            var certSigWire = cert[RawRoughtimeConstants.TagSIG];
            var pubkWire    = dele[RawRoughtimeConstants.TagPUBK];
            var respSigWire = top[RawRoughtimeConstants.TagSIG];

            Assert.Multiple(() => {
                Assert.That(ver,  Is.EqualTo(ExpectedVersion), "SREP.VER mismatch");
                Assert.That(radi, Is.GreaterThan(0U), "RFC 10049 § 5.2.5 forbids RADI=0");
                Assert.That(midp, Is.GreaterThanOrEqualTo(mint).And.LessThanOrEqualTo(maxt), "MIDP outside [MINT, MAXT]");

                // Verify 4-byte alignment padding octets are zero.
                Assert.That(certSigWire.Skip(sigSize).All(b => b == 0), Is.True, "Non-zero pad in CERT.SIG");
                Assert.That(pubkWire.Skip(pkSize).All(b => b == 0),     Is.True, "Non-zero pad in DELE.PUBK");
                Assert.That(respSigWire.Skip(sigSize).All(b => b == 0), Is.True, "Non-zero pad in SIG");

                // Independent Merkle proof verification.
                Assert.That(RawRoughtimeCrypto.VerifyMerklePath(RequestPacket, indx, path, root), Is.True,
                            "Independent Merkle path verification failed (RFC 10049 § 5.3.1).");

                // Independent delegation and response signature verification.
                Assert.That(RawRoughtimeCrypto.Verify(ExpectedVersion, RootPublicKey, deleCtx, cert[RawRoughtimeConstants.TagDELE], certSigWire.AsSpan(0, sigSize)),
                            Is.True, "Independent CERT.SIG verification failed (RFC 10049 § 5.2.6).");
                Assert.That(RawRoughtimeCrypto.Verify(ExpectedVersion, pubkWire.AsSpan(0, pkSize), respCtx, top[RawRoughtimeConstants.TagSREP], respSigWire.AsSpan(0, sigSize)),
                            Is.True, "Independent root SIG verification failed (RFC 10049 § 5.2.1).");
            });

        }

        #endregion

    }

}
