using System.Security.Cryptography;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtpV5;
using NTSConformance.Core.RawNtsKe;

using org.GraphDefined.Vanaheimr.Norn.NTS;

namespace NTSConformance.Client.Tests
{

    /// <summary>
    /// Replay rejection of a duplicate server transmit timestamp (RFC 8915 § 5.7, RFC 5905 § 8 TEST1)
    /// driven on the wire against Norn's client by a scripted server built on this suite's own codec.
    /// </summary>
    /// <remarks>
    /// <para>
    /// RFC 8915 § 5.7 protects a single exchange against verbatim replay through the Unique Identifier
    /// and origin timestamp. A server whose clock is frozen, or a compromised responder that mints a
    /// fresh authenticator for the same transmit timestamp twice, still passes those checks — and
    /// RFC 5905 § 8 TEST1 (duplicate packet) requires the client to reject any response repeating a
    /// transmit timestamp it has already accepted from the same association.
    /// </para>
    /// <para>
    /// Norn's own suite checks <c>TryRememberAcceptedResponse</c> via reflection; these tests drive
    /// the real client query loop on loopback over UDP, with authenticated NTS responses, plain NTP
    /// responses, and two-datagram signed responses, verifying both rejection and cookie-pool safety.
    /// </para>
    /// </remarks>
    [TestFixture]
    [Category(TestCategories.Loopback)]
    public class ReplayRejectionTests
    {

        #region Helpers

        private static Byte[] PlainResponse(ReceivedNtpV5Request  Request,
                                            DateTime              ServerTime)
        {

            var request   = NTPv4ClientHarness.Read(Request);
            var time      = RawNtpTimestamp.FromDateTime(ServerTime);

            var response  = new RawNtpPacket {
                                LeapIndicator        = RawNtpLeapIndicator.NoWarning,
                                Version              = 4,
                                Mode                 = RawNtpMode.Server,
                                Stratum              = 2,
                                Poll                 = request.Poll,
                                Precision            = -20,
                                RootDelay            = RawNtpTimestamp.SecondsToShort(0.001),
                                RootDispersion       = RawNtpTimestamp.SecondsToShort(0.001),
                                ReferenceIdentifier  = [ 127, 0, 0, 1 ],
                                ReferenceTimestamp   = RawNtpTimestamp.FromDateTime(ServerTime - TimeSpan.FromSeconds(16)),
                                OriginTimestamp      = request.TransmitTimestamp,
                                ReceiveTimestamp     = time,
                                TransmitTimestamp    = time
                            };

            return RawNtpWriter.Write(response);

        }

        #endregion

        #region DuplicateTransmitTimestamp_OnAuthenticatedNtsQuery_IsRejectedAndDoesNotBankCookie()

        /// <summary>
        /// RFC 8915 § 5.7 / RFC 5905 § 8 TEST1: two authenticated NTS responses from the same server
        /// carrying the exact same transmit timestamp. Even though the second response echoes the
        /// second request's origin timestamp and Unique Identifier and carries a valid AEAD
        /// authenticator, Norn's client must reject it as a duplicate/replay and must not bank the
        /// replacement cookie it carried.
        /// </summary>
        [Test]
        public async Task DuplicateTransmitTimestamp_OnAuthenticatedNtsQuery_IsRejectedAndDoesNotBankCookie()
        {

            await using var harness = new NTPv4ClientHarness();

            var offset = TimeSpan.FromSeconds(10);

            // Both queries receive the exact same server transmit timestamp (harness.Clock stands still).
            harness.Script = request => NTPv4ClientHarness.Send(harness.Sealed(request, offset));

            var first = await harness.Query();

            Assert.That(first.Success, Is.True, $"first genuine NTS query should succeed: {first.ErrorMessage}");

            var cookiesAfterFirst = harness.Client.AvailableCookieCount;

            var second = await harness.Query();

            Assert.Multiple(() => {
                Assert.That(second.Success, Is.False,
                            "a second NTS response with the exact same server transmit timestamp must be rejected as a replay");
                Assert.That(second.ErrorCategory, Is.EqualTo(NTSQueryErrorCategory.Protocol),
                            "replay detection should report a protocol error");
                Assert.That(second.ErrorMessage, Does.Contain("duplicate/replay").IgnoreCase,
                            $"expected replay error message, got: {second.ErrorMessage}");
                Assert.That(harness.Client.AvailableCookieCount, Is.EqualTo(cookiesAfterFirst - 1),
                            "the spent cookie is consumed, and the replacement cookie from the rejected replay must not be banked");
            });

        }

        #endregion

        #region AdvancingTransmitTimestamp_AfterRejectedReplay_Succeeds()

        /// <summary>
        /// Rejecting a replayed transmit timestamp must not poison the association: the next query
        /// answered with a fresh, advancing transmit timestamp must succeed normally.
        /// </summary>
        [Test]
        public async Task AdvancingTransmitTimestamp_AfterRejectedReplay_Succeeds()
        {

            await using var harness = new NTPv4ClientHarness();

            var call = 0;

            harness.Script = request => {
                call++;
                var offset = call <= 2
                                 ? TimeSpan.FromSeconds(10)
                                 : TimeSpan.FromSeconds(11);
                return NTPv4ClientHarness.Send(harness.Sealed(request, offset));
            };

            var first  = await harness.Query();
            var replay = await harness.Query();
            var fresh  = await harness.Query();

            Assert.Multiple(() => {
                Assert.That(first.Success,  Is.True,  $"first query should succeed: {first.ErrorMessage}");
                Assert.That(replay.Success, Is.False, "duplicate transmit timestamp must be rejected");
                Assert.That(fresh.Success,  Is.True,  $"query with a new transmit timestamp after a rejected replay must succeed: {fresh.ErrorMessage}");
                Assert.That(fresh.Response?.ClockOffset,
                            Is.EqualTo(TimeSpan.FromSeconds(11)).Within(TimeSpan.FromMilliseconds(1)));
            });

        }

        #endregion

        #region DuplicateTransmitTimestamp_OnPlainNtpQuery_IsRejected()

        /// <summary>
        /// RFC 5905 § 8 TEST1: duplicate transmit timestamps are also rejected without NTS.
        /// </summary>
        [Test]
        public async Task DuplicateTransmitTimestamp_OnPlainNtpQuery_IsRejected()
        {

            await using var harness = new NTPv4ClientHarness();

            var frozenServerTime = harness.Now + TimeSpan.FromSeconds(5);

            harness.Script = request => NTPv4ClientHarness.Send(PlainResponse(request, frozenServerTime));

            var first  = await harness.Client.QueryTime(Timeout: TimeSpan.FromSeconds(2), NTSKEResponse: null);
            var second = await harness.Client.QueryTime(Timeout: TimeSpan.FromSeconds(2), NTSKEResponse: null);

            Assert.Multiple(() => {
                Assert.That(first.Success,  Is.True,  $"first plain NTP query should succeed: {first.ErrorMessage}");
                Assert.That(second.Success, Is.False, "second plain NTP response with identical transmit timestamp must be rejected");
                Assert.That(second.ErrorMessage, Does.Contain("duplicate/replay").IgnoreCase);
            });

        }

        #endregion

        #region DuplicateTransmitTimestamp_OnSignedSecondResponse_IsRejected()

        /// <summary>
        /// Replay rejection also holds on the two-datagram signed-response path (Secure Time Sync § 2.3):
        /// a second query whose announced and signed response repeats the already-accepted transmit
        /// timestamp of the first query must still be rejected.
        /// </summary>
        [Test]
        public async Task DuplicateTransmitTimestamp_OnSignedSecondResponse_IsRejected()
        {

            var (publicKey, privateKey) = RawNtsPublicKey.Generate(1,
                                                                   "secp256r1",
                                                                   NTPv4ClientHarness.DefaultNow - TimeSpan.FromDays(1),
                                                                   NTPv4ClientHarness.DefaultNow + TimeSpan.FromDays(1));
            var hash                    = RawNtsPublicKey.HashOf(publicKey.SignatureAlgorithm)!.Value;

            using (privateKey)
            {

                await using var harness = new NTPv4ClientHarness([ publicKey ]);

                harness.Script = request => {
                    var first  = harness.Sealed(request,
                                                TimeSpan.FromMilliseconds(250),
                                                Authenticated: [ RawNtpSignedResponse.AnnouncementField(true) ]);
                    var second = RawNtpSignedResponse.Build(first, publicKey.Id, privateKey, hash);
                    return NTPv4ClientHarness.Send(first, second);
                };

                var firstQuery  = await harness.Query(SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: publicKey.Id);
                var secondQuery = await harness.Query(SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: publicKey.Id);

                Assert.Multiple(() => {
                    Assert.That(firstQuery.Success,  Is.True,  $"first signed query should succeed: {firstQuery.ErrorMessage}");
                    Assert.That(secondQuery.Success, Is.False, "signed response repeating an already-accepted transmit timestamp must be rejected");
                    Assert.That(secondQuery.ErrorMessage, Does.Contain("duplicate/replay").IgnoreCase);
                });

            }

        }

        #endregion

        #region VerbatimReplayOfPreviousAuthenticatedDatagram_IsIgnoredAndGenuineAnswerAccepted()

        /// <summary>
        /// RFC 8915 § 5.7: an on-path attacker captures the exact authenticated response from the
        /// first query and replays it verbatim when the client sends a second query. Because its
        /// origin timestamp and Unique Identifier belong to the first request, Norn's client must
        /// ignore the replayed datagram and accept the genuine response that arrives after it.
        /// </summary>
        [Test]
        public async Task VerbatimReplayOfPreviousAuthenticatedDatagram_IsIgnoredAndGenuineAnswerAccepted()
        {

            await using var harness = new NTPv4ClientHarness();

            Byte[]? capturedFirstDatagram = null;

            harness.Script = request => {
                if (capturedFirstDatagram is null)
                {
                    capturedFirstDatagram = harness.Sealed(request, TimeSpan.FromSeconds(10));
                    return NTPv4ClientHarness.Send(capturedFirstDatagram);
                }

                var genuineSecond = harness.Sealed(request, TimeSpan.FromSeconds(25));
                return NTPv4ClientHarness.Send(capturedFirstDatagram, genuineSecond);
            };

            var first  = await harness.Query();
            var second = await harness.Query();

            Assert.Multiple(() => {
                Assert.That(first.Success,  Is.True, $"first query should succeed: {first.ErrorMessage}");
                Assert.That(second.Success, Is.True, $"client must ignore verbatim replay and accept the genuine answer: {second.ErrorMessage}");
                Assert.That(second.Response?.ClockOffset,
                            Is.EqualTo(TimeSpan.FromSeconds(25)).Within(TimeSpan.FromMilliseconds(1)),
                            "the offset must come from the genuine second response, not the replayed first datagram");
            });

        }

        #endregion

    }

}
