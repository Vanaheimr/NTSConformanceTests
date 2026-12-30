using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;

using NTSConformance.Core;
using NTSConformance.Core.Fixtures;
using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtpOverTls;
using NTSConformance.Core.RawNtpV5;

namespace NTSConformance.Server.Tests
{

    /// <summary>
    /// Norn's server of NTP over TLS after chapter 7 of BSI TR-03109-5, held to the guideline by
    /// this suite's NTP codec over the platform's own TLS - SChannel or OpenSSL, not the
    /// BouncyCastle both ends of Norn run on.
    ///
    /// <para>
    /// Chapter 7 says what is in the 48 octets, chapter 6 how the connection is made: TLS 1.2 a
    /// MUST (REQ.TA.TLS.Handshake.10), 1.3 a SHOULD with the fallback to 1.2
    /// (REQ.TA.TLS.OpenHanSessionAsServer.10, REQ.TA.TLS.Handshake.180). The requests here are
    /// both kinds Table 7.1 describes: the ordinary one of RFC 5905, and the minimized one its
    /// note says "RFC5905-konforme NTP-Server akzeptieren".
    /// </para>
    /// <para>
    /// NTPv5 is not the guideline's but section 6.1 of the white paper "Secure Time
    /// Synchronization": an NTPv5 message behind a big-endian uint16 of its length, NTPv4 bare as
    /// before, the first octet telling which, and the offer of draft-ietf-ntp-ntpv5 § 12 echoed in
    /// NTPv4 by a server that speaks NTPv5.
    /// </para>
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Loopback)]
    public class NtpOverTlsServerTests
    {

        #region (private) Start(...)

        private static Task<NTSServer> Start(TestCertificate?                                         certificate                 = null,
                                             RemoteTLSClientCertificateValidationHandler<NTSServer>?  clientCertificateValidator  = null,
                                             NTPv5Support                                             ntpv5                       = NTPv5Support.Disabled,
                                             Boolean                                                  plainNtp                    = true)

            => FreePort.WithFreePorts(async (tcpPort, udpPort) => {

                   IPPort tlsPort;

                   using (var reservation = FreePort.ReserveTcp())
                       tlsPort = reservation.Port;

                   var cert   = certificate ?? TestCertificate.Generate("ntp-tls.test", [ "ntp-tls.test", "localhost" ]);

                   var server = new NTSServer(NTSKEPort:                             tcpPort,
                                              NTSPort:                               udpPort,
                                              MasterKeysFilePath:                    null,
                                              TLSCertificate:                        cert.Certificate,
                                              TLSPrivateKey:                         cert.PrivateKey,
                                              TLSCertificateChain:                   cert.IntermediateCertificates,
                                              PlainNTP:                              plainNtp,
                                              NTPv5:                                 ntpv5,
                                              NTPOverTLSPort:                        tlsPort,
                                              NTPOverTLSClientCertificateValidator:  clientCertificateValidator);

                   await server.Start();

                   return server;

               });

        private static Byte[] OrdinaryRequest(out UInt64 transmit)
        {
            var request = RawNtpPacket.ClientRequest();
            transmit    = request.TransmitTimestamp;
            return RawNtpWriter.WriteHeaderOnly(request);
        }

        /// <summary>
        /// Table 7.1's column "Datenminimierung": version 4, mode 3, precision 32, a random transmit
        /// timestamp, and zero everywhere else.
        /// </summary>
        private static Byte[] MinimizedRequest(out UInt64 transmit)
        {

            transmit = BitConverter.ToUInt64(System.Security.Cryptography.RandomNumberGenerator.GetBytes(8)) | 1;

            return RawNtpWriter.WriteHeaderOnly(new RawNtpPacket {
                                                    Version            = 4,
                                                    Mode               = RawNtpMode.Client,
                                                    Precision          = 32,
                                                    TransmitTimestamp  = transmit
                                                });

        }

        private static RawNtpPacket Read(Byte[] response)
        {
            Assert.That(response, Has.Length.EqualTo(48), "a response of 48 octets");
            Assert.That(RawNtpReader.TryRead(response, out var packet, out var error), Is.True, error);
            return packet!;
        }

        /// <summary>
        /// The number of responses the server has counted, once it has counted the expected one or
        /// two seconds have passed. Norn counts a response after it has written it, so the client
        /// can hold the answer before the server has counted it (nightly of 2026-11-30).
        /// </summary>
        private static async Task<Int64> CountedAsync(NTSServer server, Int64 expected)
        {

            var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(2);

            while (server.Metrics.NTPOverTLSResponsesSent != expected && DateTime.UtcNow < deadline)
                await Task.Delay(10);

            return server.Metrics.NTPOverTLSResponsesSent;

        }

        #endregion


        #region AnOrdinaryAndAMinimizedRequest_AreAnswered(...)

        /// <summary>
        /// § 7.2.2 and Table 7.1: a response of 48 octets, of version 4 and mode 4, that echoes the
        /// request's transmit timestamp as its origin, from a synchronized server, with a receive
        /// timestamp no later than its transmit timestamp - and both near this machine's clock.
        /// </summary>
        [Test]
        public async Task AnOrdinaryAndAMinimizedRequest_AreAnswered([Values] Boolean minimized,
                                                                    [Values(SslProtocols.Tls12, SslProtocols.Tls13)] SslProtocols protocol)
        {

            var server = await Start();

            try
            {

                await using var connection = await RawNtpOverTlsConnection.ConnectAsync(server.NTPOverTLSPort!.Value.ToUInt16(), protocol);

                Assert.That(connection.Protocol, Is.EqualTo(protocol));

                var request  = minimized ? MinimizedRequest(out var transmit) : OrdinaryRequest(out transmit);
                var response = Read(await connection.ExchangeAsync(request));

                Assert.That(response.Version,             Is.EqualTo(4));
                Assert.That(response.Mode,                Is.EqualTo(RawNtpMode.Server));
                Assert.That(response.LeapIndicator,       Is.Not.EqualTo(RawNtpLeapIndicator.Unsynchronized));
                Assert.That(response.Stratum,             Is.InRange(1, 15));
                Assert.That(response.OriginTimestamp,     Is.EqualTo(transmit), "the origin is the request's transmit timestamp");
                Assert.That(response.ReceiveTimestamp,    Is.LessThanOrEqualTo(response.TransmitTimestamp));
                Assert.That(response.ExtensionFields,     Is.Empty);

                var serverTime = RawNtpTimestamp.ToDateTime(response.TransmitTimestamp, RawNtpTimestamp.EraFor(DateTime.UtcNow));

                Assert.That((serverTime - DateTime.UtcNow).Duration(), Is.LessThan(TimeSpan.FromSeconds(5)));

            }
            finally
            {
                await server.ShutdownAsync();
            }

        }

        #endregion

        #region OldTLS_IsRefused()

        /// <summary>
        /// Nothing below TLS 1.2: TR-03116-4, which chapter 6 refers to, allows 1.2 and 1.3 alone.
        /// </summary>
        [Test]
        public async Task OldTLS_IsRefused()
        {

            var server = await Start();

            try
            {

#pragma warning disable SYSLIB0039 // TLS 1.0 and 1.1 are obsolete - which is what is asked here
                Assert.That(async () => await RawNtpOverTlsConnection.ConnectAsync(server.NTPOverTLSPort!.Value.ToUInt16(), SslProtocols.Tls11),
                            Throws.InstanceOf<Exception>());
#pragma warning restore SYSLIB0039

            }
            finally
            {
                await server.ShutdownAsync();
            }

        }

        #endregion

        #region NoApplicationProtocol_IsNeeded_AndNoneIsSelected()

        /// <summary>
        /// The guideline names no ALPN identifier. A client that offers none is answered, and one
        /// that offers some is not told one was selected.
        /// </summary>
        [Test]
        public async Task NoApplicationProtocol_IsNeeded_AndNoneIsSelected()
        {

            var server = await Start();

            try
            {

                await using var connection = await RawNtpOverTlsConnection.ConnectAsync(server.NTPOverTLSPort!.Value.ToUInt16(),
                                                                                       alpn: [ new SslApplicationProtocol("ntp") ]);

                Assert.That(connection.Tls.NegotiatedApplicationProtocol.Protocol.Length, Is.Zero);
                Assert.That(Read(await connection.ExchangeAsync(OrdinaryRequest(out _))).Mode, Is.EqualTo(RawNtpMode.Server));

            }
            finally
            {
                await server.ShutdownAsync();
            }

        }

        #endregion

        #region AnRsaCertificate_IsServedOverTLS12AsWell()

        /// <summary>
        /// A server of an RSA key over TLS 1.2: an ECDHE_RSA suite, not one of ECDSA it could not
        /// sign for.
        /// </summary>
        [Test]
        public async Task AnRsaCertificate_IsServedOverTLS12AsWell()
        {

            var server = await Start(TestCertificate.Generate("ntp-tls.test", [ "ntp-tls.test", "localhost" ], keyType: TestCertificateKeyType.Rsa2048));

            try
            {

                await using var connection = await RawNtpOverTlsConnection.ConnectAsync(server.NTPOverTLSPort!.Value.ToUInt16(), SslProtocols.Tls12);

                Assert.That(Read(await connection.ExchangeAsync(OrdinaryRequest(out _))).Mode, Is.EqualTo(RawNtpMode.Server));

            }
            finally
            {
                await server.ShutdownAsync();
            }

        }

        #endregion

        #region TheConfiguredCertificate_IsShown()

        [Test]
        public async Task TheConfiguredCertificate_IsShown()
        {

            var certificate = TestCertificate.Generate("smgw.ntp-tls.test", [ "smgw.ntp-tls.test" ]);
            var server      = await Start(certificate);

            try
            {

                await using var connection = await RawNtpOverTlsConnection.ConnectAsync(server.NTPOverTLSPort!.Value.ToUInt16(), targetHost: "smgw.ntp-tls.test");

                Assert.That(connection.ServerCertificate?.Thumbprint, Is.EqualTo(certificate.ToDotNet().Thumbprint));

            }
            finally
            {
                await server.ShutdownAsync();
            }

        }

        #endregion

        #region OneConnection_CarriesSeveralRequests()

        [Test]
        public async Task OneConnection_CarriesSeveralRequests()
        {

            var server = await Start();

            try
            {

                await using var connection = await RawNtpOverTlsConnection.ConnectAsync(server.NTPOverTLSPort!.Value.ToUInt16());

                for (var i = 0; i < 3; i++)
                {
                    var response = Read(await connection.ExchangeAsync(MinimizedRequest(out var transmit)));
                    Assert.That(response.OriginTimestamp, Is.EqualTo(transmit), $"request {i + 1}");
                }

            }
            finally
            {
                await server.ShutdownAsync();
            }

        }

        #endregion

        #region WhatIsNoClientRequest_IsNotAnswered(...)

        /// <summary>
        /// Only a client request is answered (RFC 5905 § 9.2). A server's own response, a symmetric
        /// or a broadcast packet get no answer, and the connection ends.
        /// </summary>
        [Test]
        public async Task WhatIsNoClientRequest_IsNotAnswered([Values(RawNtpMode.SymmetricActive, RawNtpMode.Server, RawNtpMode.Broadcast)] Byte mode)
        {

            var server = await Start();

            try
            {

                await using var connection = await RawNtpOverTlsConnection.ConnectAsync(server.NTPOverTLSPort!.Value.ToUInt16());

                var packet   = RawNtpPacket.ClientRequest();
                packet.Mode  = mode;

                Assert.That(await connection.ExchangeAsync(RawNtpWriter.WriteHeaderOnly(packet)), Is.Empty);
                Assert.That(server.Metrics.NTPOverTLSResponsesSent, Is.Zero);

            }
            finally
            {
                await server.ShutdownAsync();
            }

        }

        #endregion

        #region NTPv5 - section 6.1 of "Secure Time Synchronization"

        private static Byte[] NtpV5Request(out RawNtpV5Packet request, String draft = RawNtpV5Draft.Identification)
        {
            request = RawNtpV5Packet.ClientRequest(DraftIdentification: draft);
            return request.Write();
        }

        private static RawNtpV5Packet ReadV5((Byte[]? Message, Boolean Framed, String? Error) answer, RawNtpV5Packet request)
        {

            Assert.That(answer.Error,   Is.Null,     answer.Error);
            Assert.That(answer.Message, Is.Not.Null, "an answer");
            Assert.That(answer.Framed,  Is.True,     "an NTPv5 response behind its length");
            Assert.That(RawNtpV5Packet.TryRead(answer.Message, out var response, out var error), Is.True, error);

            Assert.That(response!.Version,       Is.EqualTo(5));
            Assert.That(response.Mode,           Is.EqualTo(4));
            Assert.That(response.ClientCookie,   Is.EqualTo(request.ClientCookie), "§ 9.4: the client cookie of the request");
            Assert.That(response.Flags & RawNtpV5Draft.Unsynchronized, Is.Zero, "a synchronized server");
            Assert.That(response.Find(RawNtpV5Draft.DraftIdentification)?.Data, Is.EqualTo(System.Text.Encoding.ASCII.GetBytes(RawNtpV5Draft.Identification)),
                        "§ 7.1: the Draft Identification of the request, echoed");

            return response;

        }


        /// <summary>
        /// An NTPv5 request behind its length gets an NTPv5 response behind its length, as long as
        /// the request (§ 7.1 and § 10 of the draft), over TLS 1.2 and 1.3 - from a server of NTS
        /// alone as well, since TLS protects what it carries.
        /// </summary>
        [Test]
        public async Task AnNtpV5RequestBehindALength_IsAnswered([Values(SslProtocols.Tls12, SslProtocols.Tls13)] SslProtocols protocol)
        {

            var server = await Start(ntpv5: NTPv5Support.Draft, plainNtp: false);

            try
            {

                await using var connection = await RawNtpOverTlsConnection.ConnectAsync(server.NTPOverTLSPort!.Value.ToUInt16(), protocol);

                var message  = NtpV5Request(out var request);

                Assert.That(message.Length, Is.GreaterThan(48), "the Draft Identification makes the request longer than its header");

                var answer   = await connection.ExchangeFramedAsync(message);
                var response = ReadV5(answer, request);

                Assert.That(answer.Message!.Length, Is.EqualTo(message.Length), "§ 10: a response no longer than its request");
                Assert.That(response.Stratum,       Is.InRange(1, 15));
                Assert.That(response.Timescale,     Is.EqualTo(RawNtpV5Draft.UTC));
                Assert.That(response.ReceiveTimestamp,  Is.Not.Zero);
                Assert.That(response.TransmitTimestamp, Is.Not.Zero);

            }
            finally
            {
                await server.ShutdownAsync();
            }

        }


        /// <summary>
        /// A server without NTPv5 answers a framed message with nothing, and ends the connection.
        /// </summary>
        [Test]
        public async Task AnNtpV5RequestBehindALength_IsNotAnswered_WhereTheServerHasNoNtpV5()
        {

            var server = await Start();

            try
            {

                await using var connection = await RawNtpOverTlsConnection.ConnectAsync(server.NTPOverTLSPort!.Value.ToUInt16());

                var answer = await connection.ExchangeFramedAsync(NtpV5Request(out _));

                Assert.That(answer.Message, Is.Null);
                Assert.That(answer.Error,   Is.Null, "the connection ends, rather than carrying half an answer");
                Assert.That(server.Metrics.NTPOverTLSResponsesSent, Is.Zero);

            }
            finally
            {
                await server.ShutdownAsync();
            }

        }


        /// <summary>
        /// Section 6.1: NTPv5 only behind a length, and only NTPv5 behind one. A bare NTPv5 header,
        /// an NTPv4 header behind a length, a request of another draft, and a length below 48 or
        /// above 2,047 octets get no answer, and the connection ends.
        /// </summary>
        [TestCase("bare NTPv5",          TestName = "A bare NTPv5 header")]
        [TestCase("framed NTPv4",        TestName = "An NTPv4 header behind a length")]
        [TestCase("other draft",         TestName = "An NTPv5 request of another draft")]
        [TestCase("length 47",           TestName = "A length of 47")]
        [TestCase("length 16384",        TestName = "A length of 16384")]
        public async Task WhatSection61DoesNotAllow_IsNotAnswered(String what)
        {

            var server = await Start(ntpv5: NTPv5Support.Draft);

            try
            {

                await using var connection = await RawNtpOverTlsConnection.ConnectAsync(server.NTPOverTLSPort!.Value.ToUInt16());

                var octets = what switch {
                                 "bare NTPv5"    => NtpV5Request(out _),
                                 "framed NTPv4"  => RawNtpOverTls.Frame(RawNtpWriter.WriteHeaderOnly(RawNtpPacket.ClientRequest())),
                                 "other draft"   => RawNtpOverTls.Frame(NtpV5Request(out _, "draft-ietf-ntp-ntpv5-09")),
                                 "length 47"     => RawNtpOverTls.Frame(new Byte[47]),
                                 "length 16384"  => [ 0x40, 0x00, .. new Byte[48] ],
                                 _               => throw new ArgumentException(what)
                             };

                var answer = await connection.ExchangeRawAsync(octets);

                Assert.That(answer.Message, Is.Null, $"{what}: no answer");
                Assert.That(server.Metrics.NTPOverTLSResponsesSent, Is.Zero);

            }
            finally
            {
                await server.ShutdownAsync();
            }

        }


        /// <summary>
        /// draft-ietf-ntp-ntpv5 § 12 over TLS: an NTPv4 request that offers NTPv5 with the magic in
        /// its reference timestamp - minimized as Table 7.1 has it but for the magic - is echoed by a
        /// server that speaks NTPv5, and only by one. An NTPv4 request without the offer never is.
        /// </summary>
        [Test]
        public async Task TheOfferOfNtpV5_IsEchoed_WhereTheServerSpeaksIt([Values] Boolean ntpv5)
        {

            var server = await Start(ntpv5: ntpv5 ? NTPv5Support.Draft : NTPv5Support.Disabled);

            try
            {

                await using var connection = await RawNtpOverTlsConnection.ConnectAsync(server.NTPOverTLSPort!.Value.ToUInt16());

                var offer    = Read(await connection.ExchangeAsync(RawNtpWriter.WriteHeaderOnly(new RawNtpPacket {
                                                                                                      Version             = 4,
                                                                                                      Mode                = RawNtpMode.Client,
                                                                                                      Precision           = 32,
                                                                                                      ReferenceTimestamp  = RawNtpV5Draft.NegotiationMagic,
                                                                                                      TransmitTimestamp   = 0x0123456789ABCDEFUL
                                                                                                  })));

                Assert.That(offer.Version, Is.EqualTo(4));
                Assert.That(offer.ReferenceTimestamp == RawNtpV5Draft.NegotiationMagic, Is.EqualTo(ntpv5),
                            ntpv5 ? "the magic echoed: NTPv5 is spoken here" : "no echo from a server without NTPv5");

                var plain    = Read(await connection.ExchangeAsync(MinimizedRequest(out _)));

                Assert.That(plain.ReferenceTimestamp, Is.Not.EqualTo(RawNtpV5Draft.NegotiationMagic), "no echo without an offer");

            }
            finally
            {
                await server.ShutdownAsync();
            }

        }


        /// <summary>
        /// What the negotiation of section 3.2.4 does on one connection: the offer in a bare NTPv4
        /// request, NTPv5 behind a length once it is echoed, and NTPv4 again - each answered in the
        /// framing it came in.
        /// </summary>
        [Test]
        public async Task BothVersions_OnOneConnection()
        {

            var server = await Start(ntpv5: NTPv5Support.Draft);

            try
            {

                await using var connection = await RawNtpOverTlsConnection.ConnectAsync(server.NTPOverTLSPort!.Value.ToUInt16());

                var offer      = RawNtpPacket.ClientRequest();
                offer.ReferenceTimestamp = RawNtpV5Draft.NegotiationMagic;

                var first      = await connection.ExchangeRawAsync(RawNtpWriter.WriteHeaderOnly(offer));

                Assert.That(first.Framed,                         Is.False, "NTPv4 answered bare");
                Assert.That(Read(first.Message!).ReferenceTimestamp, Is.EqualTo(RawNtpV5Draft.NegotiationMagic));

                var second     = await connection.ExchangeFramedAsync(NtpV5Request(out var request));

                ReadV5(second, request);

                var third      = await connection.ExchangeRawAsync(OrdinaryRequest(out var transmit));

                Assert.That(third.Framed,                         Is.False);
                Assert.That(Read(third.Message!).OriginTimestamp, Is.EqualTo(transmit));
                Assert.That(await CountedAsync(server, 3),        Is.EqualTo(3));

            }
            finally
            {
                await server.ShutdownAsync();
            }

        }

        #endregion

        #region AClientCertificate_WhereOneIsRequired(...)

        /// <summary>
        /// A server told to judge client certificates answers a client that shows one it accepts,
        /// and no client that shows none.
        /// </summary>
        [Test]
        public async Task AClientWithoutCertificate_GetsNoTime_WhereOneIsRequired([Values(SslProtocols.Tls12, SslProtocols.Tls13)] SslProtocols protocol)
        {

            var server = await Start(clientCertificateValidator: (sender, certificate, chain, ntsServer, errors) => TLSValidationResult.Success());

            try
            {

                Byte[]? response = null;

                try
                {
                    await using var connection = await RawNtpOverTlsConnection.ConnectAsync(server.NTPOverTLSPort!.Value.ToUInt16(), protocol);
                    response = await connection.ExchangeAsync(OrdinaryRequest(out _));
                }
                catch (Exception e) when (e is AuthenticationException or IOException)
                {
                    // TLS 1.2 ends the handshake; TLS 1.3 may let the client think it is complete
                    // and send the alert after its Finished - both are a refusal.
                }

                Assert.That(response ?? [], Is.Empty, "no NTP response without a client certificate");
                Assert.That(server.Metrics.NTPOverTLSResponsesSent, Is.Zero);

            }
            finally
            {
                await server.ShutdownAsync();
            }

        }

        [Test]
        public async Task AClientWithACertificate_IsAnswered_WhereOneIsRequired([Values(SslProtocols.Tls12, SslProtocols.Tls13)] SslProtocols protocol)
        {

            var clientCertificate = TestCertificate.Generate("cls-adapter.test", [ "cls-adapter.test" ]);
            String? seen          = null;

            var server = await Start(clientCertificateValidator: (sender, certificate, chain, ntsServer, errors) => {
                                         seen = certificate?.Subject;
                                         return TLSValidationResult.Success();
                                     });

            try
            {

                await using var connection = await RawNtpOverTlsConnection.ConnectAsync(server.NTPOverTLSPort!.Value.ToUInt16(),
                                                                                       protocol,
                                                                                       clientCertificate: clientCertificate.ToDotNetWithPrivateKey());

                Assert.That(Read(await connection.ExchangeAsync(OrdinaryRequest(out _))).Mode, Is.EqualTo(RawNtpMode.Server));
                Assert.That(seen, Is.EqualTo("CN=cls-adapter.test"));

            }
            finally
            {
                await server.ShutdownAsync();
            }

        }

        #endregion

    }

}
