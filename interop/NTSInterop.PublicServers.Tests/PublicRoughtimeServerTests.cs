using System.Buffers.Binary;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.RawRoughtime;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.Roughtime;

namespace NTSInterop.PublicServers.Tests
{

    /// <summary>
    /// Live interoperability tests for Norn's RFC 10049 Roughtime client and NTS-KE cold-start
    /// bootstrap against real public RFC 10049 v1 servers operated by independent teams on the
    /// public Internet.
    ///
    /// <para>
    /// Every server response is verified both by Norn's <see cref="RoughtimeClient"/> AND
    /// independently by <see cref="RawRoughtimeWire"/> / <see cref="RawRoughtimeCrypto"/>,
    /// recording in the test log whether each public operator signs with the RFC 10049 §§ 5.2.1/5.2.6
    /// lowercase context (<c>"Roughtime v1 ..."</c>) or the RFC 10049 Appendix B / draft-19
    /// capital-T context (<c>"RoughTime v1 ..."</c>).
    /// </para>
    ///
    /// Gated on <c>Online</c> because outbound UDP/5319 and UDP/2002 are required and a public
    /// server being temporarily unreachable is not a Norn defect.
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Online)]
    [Category(TestCategories.Slow)]
    public class PublicRoughtimeServerTests
    {

        public sealed record PublicRoughtimeTarget(String Name, String Host, UInt16 Port, String PublicKeyBase64)
        {
            public RoughtimeServerEndpoint ToEndpoint()
                => new (Name,
                        RoughtimeSuites.Ed25519,
                        Convert.FromBase64String(PublicKeyBase64),
                        [ new RoughtimeAddress(RoughtimeTransport.Udp, Host, IPPort.Parse(Port)) ]);

            public override String ToString()
                => $"{Name} ({Host}:{Port})";
        }

        /// <summary>
        /// Public RFC 10049 v1 (<c>VER = 1</c>) Roughtime servers operated by independent teams:
        /// STUPI AB (<c>roughtime.se:5319</c>, stratum-1 atomic clocks, official IANA port 5319),
        /// <c>time.txryan.com:2002</c>, and <c>time.corvaglianetworks.com:2002</c>.
        /// </summary>
        private static readonly PublicRoughtimeTarget[] PublicServers = [
            new ("roughtime.se",              "roughtime.se",              5319, "S3AzfZJ5CjSdkJ21ZJGbxqdYP/SoE8fXKY0+aicsehI="),
            new ("time.txryan.com",           "time.txryan.com",           2002, "iBVjxg/1j7y1+kQUTBYdTabxCppesU/07D4PMDJk2WA="),
            new ("time.corvaglianetworks.com","time.corvaglianetworks.com",2002, "bIlVqn9yKTvIwA82hs+7DZkb9nE95uEUSKAV2Iegab4=")
        ];


        [Test]
        [TestCaseSource(nameof(PublicServers))]
        public async Task SingleServer_VerifiesByNornAndIndependently_AndReportsContextCasing(PublicRoughtimeTarget Target)
        {

            TestEnvironment.RequireNetwork();

            var endpoint = Target.ToEndpoint();
            var client   = new RoughtimeClient(Timeout: TimeSpan.FromSeconds(8));
            var result   = await client.QuerySingleAsync(endpoint);

            if (!result.Success && result.ResponsePacket is null)
                Assert.Ignore($"{Target} did not answer within timeout (outbound UDP/{Target.Port} may be filtered): {result.ErrorMessage}");

            Assert.That(result.Success, Is.True,
                        $"Norn failed to validate response from {Target}: {result.ErrorMessage}");

            Assert.Multiple(() => {
                Assert.That(result.NegotiatedVersion, Is.EqualTo(RoughtimeVersions.V1_Ed25519),
                            $"{Target} should negotiate RFC 10049 v1 (0x00000001)");
                Assert.That(result.RadiusSeconds,     Is.GreaterThan(0U),
                            $"RFC 10049 § 5.2.5 forbids RADI=0 ({Target})");
                Assert.That((result.Midpoint!.Value - DateTimeOffset.UtcNow).Duration(),
                            Is.LessThan(TimeSpan.FromMinutes(2)),
                            $"{Target} reported midpoint {result.Midpoint:u}, far from local UTC {DateTimeOffset.UtcNow:u}");
            });

            // Independently cross-check the captured raw wire response with RawRoughtime and
            // record which context casing ("Roughtime v1 ..." vs "RoughTime v1 ...") the server used.
            Assert.That(RawRoughtimeWire.TryUnwrapPacket(result.ResponsePacket!, out var respBody, out var unwrapErr), Is.True, unwrapErr);
            Assert.That(RawRoughtimeWire.TryParseMessage(respBody, out var top, out var topErr), Is.True, topErr);
            Assert.That(RawRoughtimeWire.TryParseMessage(top[RawRoughtimeConstants.TagSREP], out var srep, out var srepErr), Is.True, srepErr);
            Assert.That(RawRoughtimeWire.TryParseMessage(top[RawRoughtimeConstants.TagCERT], out var cert, out var certErr), Is.True, certErr);
            Assert.That(RawRoughtimeWire.TryParseMessage(cert[RawRoughtimeConstants.TagDELE], out var dele, out var deleErr), Is.True, deleErr);

            var indx = BinaryPrimitives.ReadUInt32LittleEndian(top[RawRoughtimeConstants.TagINDX]);
            Assert.That(RawRoughtimeCrypto.VerifyMerklePath(result.RequestPacket!, indx, top[RawRoughtimeConstants.TagPATH], srep[RawRoughtimeConstants.TagROOT]),
                        Is.True, $"Independent Merkle path verification failed for {Target}.");

            var deleBytes = cert[RawRoughtimeConstants.TagDELE];
            var certSig   = cert[RawRoughtimeConstants.TagSIG];
            var srepBytes = top[RawRoughtimeConstants.TagSREP];
            var respSig   = top[RawRoughtimeConstants.TagSIG];
            var pubk      = dele[RawRoughtimeConstants.TagPUBK];

            var rfcProseOk  = RawRoughtimeCrypto.Verify(RawRoughtimeConstants.VerV1_Ed25519, endpoint.PublicKey, RawRoughtimeConstants.RfcDelegationContext,       deleBytes, certSig) &&
                              RawRoughtimeCrypto.Verify(RawRoughtimeConstants.VerV1_Ed25519, pubk,               RawRoughtimeConstants.RfcResponseContext,         srepBytes, respSig);
            var appendixBOk = RawRoughtimeCrypto.Verify(RawRoughtimeConstants.VerV1_Ed25519, endpoint.PublicKey, RawRoughtimeConstants.AppendixBDelegationContext, deleBytes, certSig) &&
                              RawRoughtimeCrypto.Verify(RawRoughtimeConstants.VerV1_Ed25519, pubk,               RawRoughtimeConstants.AppendixBResponseContext,   srepBytes, respSig);

            Assert.That(rfcProseOk || appendixBOk, Is.True,
                        $"Independent Ed25519 verification failed for {Target} under both RFC 10049 prose and Appendix B contexts.");

            var contextFlavor = rfcProseOk
                                    ? "RFC 10049 §§ 5.2.1/5.2.6 lowercase ('Roughtime v1 ...')"
                                    : "RFC 10049 Appendix B / draft-19 capital-T ('RoughTime v1 ...')";

            TestContext.Out.WriteLine(
                $"{Target}: VER=1 MIDP={result.Midpoint:u} RADI={result.RadiusSeconds}s " +
                $"RTT={result.RoundTripTime?.TotalMilliseconds:0.1}ms | context: {contextFlavor}");

        }


        [Test]
        public async Task ChainedPublicRoughtimeBootstrap_EstablishesClock_AndDrivesStrictPublicNtsKe()
        {

            TestEnvironment.RequireNetwork();

            var endpoints = PublicServers.Select(s => s.ToEndpoint()).ToArray();
            var bootstrap = await RoughtimeBootstrap.EstablishAsync(
                                      endpoints,
                                      Timeout:           TimeSpan.FromSeconds(8),
                                      RepeatTwice:       false,
                                      MinimumResponses:  2
                                  );

            if (!bootstrap.Success && bootstrap.Chain.Responses.Count(r => r.Success) < 2)
                Assert.Ignore($"Fewer than 2 public RFC 10049 servers were reachable: {bootstrap.ErrorMessage}");

            Assert.That(bootstrap.Success, Is.True, $"Public Roughtime chain failed: {bootstrap.ErrorMessage}");
            Assert.That(bootstrap.Chain.MalfeasanceDetected, Is.False, "Unexpected malfeasance among public Roughtime servers!");
            Assert.That(bootstrap.TimeProvider, Is.Not.Null);

            TestContext.Out.WriteLine(
                $"Chained public Roughtime bootstrap: {bootstrap.TimeProvider!.AnchorTime:u} " +
                $"(± {bootstrap.TimeProvider.InitialUncertainty.TotalSeconds:0} s) across " +
                $"{bootstrap.Chain.Responses.Count(r => r.Success)}/{endpoints.Length} servers.");

            // Use the Roughtime-bootstrapped clock directly as NTSClient's TimeProvider against
            // a real public NTS server with strict OS certificate validation enabled.
            TestEnvironment.RequireNtsKeReachability();

            await using var ntsClient = new NTSClient(
                                            DomainName.Parse("ptbtime1.ptb.de"),
                                            IPVersionPreference:  IPVersionPreference.IPv4Only,
                                            Timeout:              TimeSpan.FromSeconds(15),
                                            TimeProvider:         bootstrap.TimeProvider,
                                            DNSClient:            new DNSClient(SearchForIPv6DNSServers: false)
                                        );

            var ke = await ntsClient.GetNTSKERecords();
            if (!ke.Success && ke.ErrorCategory is NTSKEErrorCategory.DNS
                                                or NTSKEErrorCategory.TCPConnect
                                                or NTSKEErrorCategory.Timeout)
            {
                Assert.Ignore($"ptbtime1.ptb.de NTS-KE unreachable ({ke.ErrorCategory}): {ke.ErrorMessage}");
            }

            Assert.That(ke.Success, Is.True, $"Bootstrapped public NTS-KE failed: {ke.ErrorMessage}");

            var ntp = await ntsClient.QueryTime(NTSKEResponse: ke.Response!, Timeout: TimeSpan.FromSeconds(15));
            if (!ntp.Success && ntp.ErrorCategory is NTSQueryErrorCategory.NTPTimeout)
                Assert.Ignore("ptbtime1.ptb.de UDP/123 did not answer in time.");

            Assert.That(ntp.Success, Is.True, $"Bootstrapped public NTS query failed: {ntp.ErrorMessage}");
            Assert.That(bootstrap.TimeProvider.IsWithinRoughBound(DateTimeOffset.UtcNow, TimeSpan.FromSeconds(10)), Is.True);

        }

    }

}
