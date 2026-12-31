using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.Fixtures;
using NTSConformance.Core.RawRoughtime;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.Roughtime;

namespace NTSConformance.Client.Tests
{

    /// <summary>
    /// Independent adversarial client conformance tests for Norn's <see cref="RoughtimeClient"/>,
    /// <see cref="RoughtimeMalfeasanceReport"/> and <see cref="RoughtimeBootstrap"/> against the
    /// independent <see cref="ScriptedRoughtimeServer"/> — including the RFC 10049 § 6 cold-start
    /// NTS-KE X.509 bootstrap proof from a simulated 1970-01-01 system clock.
    /// </summary>
    [TestFixture]
    public class RoughtimeClientTests
    {

        #region Adversarial response faults MUST be rejected (RFC 10049 § 5.2 / § 5.4)

        [TestCase(RoughtimeFault.WrongResponseType,            "TYPE")]
        [TestCase(RoughtimeFault.WrongEchoedNonce,             "NONC")]
        [TestCase(RoughtimeFault.UnofferedVersionInSrep,       "version")]
        [TestCase(RoughtimeFault.NegotiatedVerMissingFromVers, "VERS")]
        [TestCase(RoughtimeFault.RadiusZero,                   "RADI")]
        [TestCase(RoughtimeFault.MidpointBeforeMint,           "outside delegation")]
        [TestCase(RoughtimeFault.MidpointAfterMaxt,            "outside delegation")]
        [TestCase(RoughtimeFault.CorruptDelegationSignature,   "delegation signature")]
        [TestCase(RoughtimeFault.CorruptResponseSignature,     "response signature")]
        [TestCase(RoughtimeFault.CorruptMerkleRoot,            "Merkle")]
        [TestCase(RoughtimeFault.NonZeroUnusedIndxBits,        "Merkle")]
        public async Task Client_RejectsAdversarialServerFault(RoughtimeFault Fault, String ExpectedReasonSubstring)
        {

            await using var evil = new ScriptedRoughtimeServer(
                                       VersionId: RawRoughtimeConstants.VerV1_Ed25519,
                                       Fault:     Fault
                                   );

            var endpoint = new RoughtimeServerEndpoint(
                               "scripted-evil",
                               RoughtimeSuites.Ed25519,
                               evil.PublicKey,
                               [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", IPPort.Parse(evil.UdpPort)) ]
                           );

            var client = new RoughtimeClient(Timeout: TimeSpan.FromSeconds(5));
            var result = await client.QuerySingleAsync(endpoint);

            Assert.That(result.Success, Is.False,
                        $"Client MUST reject fault {Fault}, but accepted the response.");
            Assert.That(result.ErrorMessage, Does.Contain(ExpectedReasonSubstring).IgnoreCase,
                        $"Unexpected rejection reason for {Fault}: {result.ErrorMessage}");

        }

        [TestCase("ed448",     RawRoughtimeConstants.VerEd448)]
        [TestCase("ml-dsa-65", RawRoughtimeConstants.VerMLDsa65)]
        public async Task Client_RejectsNonZeroAlignmentPaddingOnUnalignedSuites(String SuiteName, UInt32 VersionId)
        {

            Assert.That(RoughtimeSuites.TryGetByPublicKeyType(SuiteName, out var suite), Is.True);

            await using var evil = new ScriptedRoughtimeServer(
                                       VersionId: VersionId,
                                       Fault:     RoughtimeFault.NonZeroAlignmentPadByte,
                                       EnableUdp: false,
                                       EnableTcp: true
                                   );

            var endpoint = new RoughtimeServerEndpoint(
                               $"scripted-pad-{SuiteName}",
                               suite!,
                               evil.PublicKey,
                               [ new RoughtimeAddress(RoughtimeTransport.Tcp, "127.0.0.1", IPPort.Parse(evil.TcpPort)) ]
                           );

            var client = new RoughtimeClient(Timeout: TimeSpan.FromSeconds(5));
            var result = await client.QuerySingleAsync(endpoint);

            Assert.That(result.Success, Is.False,
                        $"Suite {SuiteName} MUST reject non-zero 4-byte alignment padding to prevent signature malleability.");

        }

        #endregion

        #region RFC 10049 § 7 grease tags & Appendix B capital-T context interoperability

        [Test]
        public async Task Client_AcceptsUnknownGreaseTag_PerRfc10049Section7()
        {

            await using var srv = new ScriptedRoughtimeServer(
                                      VersionId: RawRoughtimeConstants.VerV1_Ed25519,
                                      Fault:     RoughtimeFault.ExtraUnknownGreaseTag
                                  );

            var endpoint = new RoughtimeServerEndpoint(
                               "grease-server",
                               RoughtimeSuites.Ed25519,
                               srv.PublicKey,
                               [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", IPPort.Parse(srv.UdpPort)) ]
                           );

            var result = await new RoughtimeClient(Timeout: TimeSpan.FromSeconds(5)).QuerySingleAsync(endpoint);

            Assert.That(result.Success, Is.True, $"RFC 10049 § 7 requires ignoring unknown tags: {result.ErrorMessage}");

        }

        [Test]
        public async Task Client_InteroperatesWithAppendixBCapitalTContextString()
        {

            // RFC 10049 Appendix B test vectors and draft-ietf-ntp-roughtime-19 servers sign with
            // capital 'T' ("RoughTime v1 ..."). Verify Norn's client interoperates seamlessly.
            await using var srv = new ScriptedRoughtimeServer(
                                      VersionId: RawRoughtimeConstants.VerV1_Ed25519,
                                      Fault:     RoughtimeFault.AppendixBCapitalTContext
                                  );

            var endpoint = new RoughtimeServerEndpoint(
                               "appendix-b-interop",
                               RoughtimeSuites.Ed25519,
                               srv.PublicKey,
                               [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", IPPort.Parse(srv.UdpPort)) ]
                           );

            var result = await new RoughtimeClient(Timeout: TimeSpan.FromSeconds(5)).QuerySingleAsync(endpoint);

            Assert.That(result.Success, Is.True, $"Client should interoperate with Appendix B capital-T context: {result.ErrorMessage}");

        }

        #endregion

        #region Independent chained malfeasance detection (RFC 10049 § 8.2 & § 8.4.1)

        [Test]
        public async Task Chaining_AgainstIndependentScriptedServers_DetectsLiarAndProvesMalfeasance()
        {

            await using var honest1 = new ScriptedRoughtimeServer(RawRoughtimeConstants.VerV1_Ed25519);
            await using var liar2   = new ScriptedRoughtimeServer(RawRoughtimeConstants.VerEd448, ClockOffset: TimeSpan.FromHours(3));
            await using var honest3 = new ScriptedRoughtimeServer(RawRoughtimeConstants.VerMLDsa65, EnableUdp: false, EnableTcp: true);

            var endpoints = new[]
            {
                new RoughtimeServerEndpoint("h1", RoughtimeSuites.Ed25519, honest1.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", IPPort.Parse(honest1.UdpPort)) ]),
                new RoughtimeServerEndpoint("l2", RoughtimeSuites.Ed448,   liar2.PublicKey,   [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", IPPort.Parse(liar2.UdpPort)) ]),
                new RoughtimeServerEndpoint("h3", RoughtimeSuites.MLDsa65, honest3.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Tcp, "127.0.0.1", IPPort.Parse(honest3.TcpPort)) ])
            };

            var chain = await new RoughtimeClient(Timeout: TimeSpan.FromSeconds(10)).QueryChainAsync(endpoints, RepeatTwice: false, MinimumResponses: 3);

            Assert.That(chain.Success, Is.False);
            Assert.That(chain.MalfeasanceDetected, Is.True);
            Assert.That(chain.MalfeasanceReport, Is.Not.Null);

            // Independently verify the chained nonces using RawRoughtimeCrypto!
            var entries = chain.MalfeasanceReport!.Responses;
            Assert.That(entries.Count, Is.EqualTo(3));

            for (var i = 1; i < entries.Count; i++)
            {
                Assert.That(entries[i].Rand, Is.Not.Null);
                var expectedNonce = RawRoughtimeCrypto.ChainedNonce(entries[i - 1].Response, entries[i].Rand!);
                Assert.That(RawRoughtimeWire.TryUnwrapPacket(entries[i].Request, out var reqBody, out _), Is.True);
                Assert.That(RawRoughtimeWire.TryParseMessage(reqBody, out var reqTags, out _), Is.True);
                Assert.That(reqTags[RawRoughtimeConstants.TagNONC], Is.EqualTo(expectedNonce),
                            $"Independent chained nonce verification failed at step {i}.");
            }

            Assert.That(chain.MalfeasanceReport.Verify(out var summary), Is.True, summary);

        }

        #endregion

        #region RFC 10049 § 6 Cold-Start Proof: 1970-01-01 clock -> Roughtime -> Strict X.509 NTS-KE + NTPv4/NTPv5

        [Test]
        public async Task ColdStart_1970Clock_FailsStrictCertificateValidation_ThenSucceedsViaRoughtimeBootstrap()
        {

            // Issue a real 3-tier X.509 chain valid around the current UTC date (NOT in 1970).
            var (leaf, _, rootCa) = TestCertificate.GenerateChain(
                                        subjectCommonName: "localhost",
                                        ipAddresses:       [ "127.0.0.1" ],
                                        notBefore:         DateTime.UtcNow.AddDays(-1),
                                        notAfter:          DateTime.UtcNow.AddDays(30)
                                    );

            using var rootCertDotNet = X509CertificateLoader.LoadCertificate(rootCa.GetEncoded());
            var customRoots          = new X509Certificate2Collection { rootCertDotNet };

            await using var ntsServer = await NornServerFixture.StartAsync(
                                                  certificate: leaf,
                                                  ntpv5:       NTPv5Support.Draft
                                              );

            // Step 1: With a broken 1970-01-01 cold-start clock, strict X.509 verification MUST fail
            // because the certificate's NotBefore is ~56 years in the future!
            var brokenClock1970 = new RoughtimeTimeProvider(
                                      AnchorTime:         new DateTimeOffset(1970, 1, 1, 0, 0, 0, TimeSpan.Zero),
                                      InitialUncertainty: TimeSpan.FromSeconds(5)
                                  );

            await using var coldClient = new NTSClient(
                                             DomainName.Parse("127.0.0.1"),
                                             NTSKE_Port:                 ntsServer.NTSKEPort,
                                             NTP_Port:                   ntsServer.NTPPort,
                                             IPVersionPreference:        IPVersionPreference.IPv4Only,
                                             Timeout:                    TimeSpan.FromSeconds(10),
                                             RemoteCertificateValidator: RoughtimeBootstrap.CreateCertificateValidator(brokenClock1970, customRoots),
                                             TimeProvider:               brokenClock1970
                                         );

            var coldKe = await coldClient.GetNTSKERecords();
            Assert.That(coldKe.Success, Is.False,
                        "Strict X.509 certificate validation MUST fail when the local clock is stuck at 1970-01-01.");

            // Step 2: Bootstrap rough time from two independent Roughtime servers (no local wall clock required!).
            await using var rt1 = new ScriptedRoughtimeServer(RawRoughtimeConstants.VerV1_Ed25519);
            await using var rt2 = new ScriptedRoughtimeServer(RawRoughtimeConstants.VerEd448);

            var rtEndpoints = new[]
            {
                new RoughtimeServerEndpoint("rt-ed25519", RoughtimeSuites.Ed25519, rt1.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", IPPort.Parse(rt1.UdpPort)) ]),
                new RoughtimeServerEndpoint("rt-ed448",   RoughtimeSuites.Ed448,   rt2.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", IPPort.Parse(rt2.UdpPort)) ])
            };

            var bootstrap = await RoughtimeBootstrap.EstablishAsync(rtEndpoints, RepeatTwice: true, MinimumResponses: 2);
            Assert.That(bootstrap.Success, Is.True, bootstrap.ErrorMessage);
            Assert.That(bootstrap.TimeProvider, Is.Not.Null);

            // Step 3: With the Roughtime-bootstrapped TimeProvider, strict X.509 validation succeeds
            // AND NTS-KE + authenticated NTPv5 time synchronization completes end-to-end!
            await using var bootstrappedClient = new NTSClient(
                                                     DomainName.Parse("127.0.0.1"),
                                                     NTSKE_Port:                 ntsServer.NTSKEPort,
                                                     NTP_Port:                   ntsServer.NTPPort,
                                                     IPVersionPreference:        IPVersionPreference.IPv4Only,
                                                     Timeout:                    TimeSpan.FromSeconds(10),
                                                     RemoteCertificateValidator: RoughtimeBootstrap.CreateCertificateValidator(bootstrap.TimeProvider!, customRoots),
                                                     TimeProvider:               bootstrap.TimeProvider
                                                 ) {
                                                     NTPv5 = NTPv5Support.Draft
                                                 };

            var ke = await bootstrappedClient.GetNTSKERecords();
            Assert.That(ke.Success, Is.True, $"Bootstrapped NTS-KE failed: {ke.ErrorMessage}");

            var ntp = await bootstrappedClient.QueryNTPv5(NTSKEResponse: ke.Response);
            Assert.That(ntp.Success, Is.True, $"Bootstrapped authenticated NTPv5 query failed: {ntp.ErrorMessage}");
            Assert.That(bootstrap.TimeProvider!.IsWithinRoughBound(DateTimeOffset.UtcNow, TimeSpan.FromSeconds(5)), Is.True);

        }

        #endregion

    }

}
