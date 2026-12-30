using System.Security.Cryptography;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.Fuzzing;
using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtpV5;

using org.GraphDefined.Vanaheimr.Norn.NTPv5;
using org.GraphDefined.Vanaheimr.Norn.NTS;

namespace NTSConformance.Fuzzing.Tests
{

    /// <summary>
    /// The parsers of draft-ietf-ntp-ntpv5-10 and the responder behind them.
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Fuzz)]
    public class NtpV5FuzzTests
    {

        #region AMessage_IsReadAsTheReferenceReadsIt_OrRefused()

        [Test]
        public void AMessage_IsReadAsTheReferenceReadsIt_OrRefused()
        {

            var statistics = FuzzRun.Check([ .. FuzzCorpus.V5Requests, .. FuzzCorpus.V5Responses ], 60_000, input => {

                var wellFormed = RawNtpV5Packet.TryRead(input, out var reference, out _) && reference!.Version == 5;

                var accepted   = NTPv5Packet.TryParse(input, out var packet, out var errorResponse);

                Must.Equal(accepted, wellFormed, $"whether the message is one ({errorResponse})");

                if (!accepted)
                {
                    Must.Hold(packet is null && !String.IsNullOrEmpty(errorResponse), "A refused message comes with a reason, and without the message.");
                    return FuzzVerdict.Refused;
                }

                Must.Equal(packet!.Mode,                reference!.Mode,                "the mode");
                Must.Equal(packet.Stratum,              reference.Stratum,              "the stratum");
                Must.Equal(packet.Poll,                 reference.Poll,                 "the poll exponent");
                Must.Equal(packet.Precision,            reference.Precision,            "the precision");
                Must.Equal(packet.RootDelay,            reference.RootDelay,            "the root delay");
                Must.Equal(packet.RootDispersion,       reference.RootDispersion,       "the root dispersion");
                Must.Equal((Byte)   packet.Timescale,   reference.Timescale,            "the timescale");
                Must.Equal(packet.Era,                  reference.Era,                  "the era");
                Must.Equal((UInt16) packet.Flags,       reference.Flags,                "the flags");
                Must.Equal(packet.ServerCookie,         reference.ServerCookie,         "the server cookie");
                Must.Equal(packet.ClientCookie,         reference.ClientCookie,         "the client cookie");
                Must.Equal(packet.ReceiveTimestamp,     reference.ReceiveTimestamp,     "the receive timestamp");
                Must.Equal(packet.TransmitTimestamp,    reference.TransmitTimestamp,    "the transmit timestamp");
                Must.Equal(packet.ExtensionFields.Count, reference.ExtensionFields.Count, "the number of extension fields");

                for (var i = 0; i < packet.ExtensionFields.Count; i++)
                {
                    Must.Equal      ((UInt16) packet.ExtensionFields[i].Type,  reference.ExtensionFields[i].Type, $"the type of extension field {i}");
                    Must.BeTheOctets(packet.ExtensionFields[i].Value,          reference.ExtensionFields[i].Data, $"the value of extension field {i}");
                }

                // What the values mean is asked of every field, whatever its type and length.
                foreach (var field in packet.ExtensionFields)
                {
                    NTPv5ReferenceIds.   TryRead(field.Value, out _);
                    NTPv5TimeSources.    TryRead(field.Value, out _);
                    NTPv5SignedResponse. TryReadRequest(field, out _);
                }

                _ = packet.DraftIdentification;
                _ = packet.ToString();

                // Written again it is a message that reads the same; the padding of a field is zero then.
                Must.Hold(NTPv5Packet.TryParse(packet.ToByteArray(), out var again, out _) &&
                          again.ExtensionFields.Count == packet.ExtensionFields.Count,
                          "A message that was read cannot be written and read again.");

                return FuzzVerdict.Accepted;

            }, FuzzCorpus.NtpV5);

            TestContext.Out.WriteLine(statistics);

            Assert.That(statistics.Accepted, Is.InRange(statistics.Inputs / 20, statistics.Inputs * 19 / 20));

        }

        #endregion

        #region AnAnswer_IsNeverLongerThanItsRequest()

        /// <summary>
        /// A server that answers with more than it was asked with amplifies whatever a forged source
        /// address points at it. With every optional field enabled, no request gets more back than it
        /// sent; and none is answered as NTS that this suite's own AEAD does not verify.
        /// </summary>
        [Test]
        public void AnAnswer_IsNeverLongerThanItsRequest()
        {

            var clock        = new NTPv5ServerClock(2, TimeSpan.FromMilliseconds(1), TimeSpan.FromMilliseconds(1), true, -20, 0) {
                                   SupportedFlags      = NTPv5Responder.SupportedFlags,
                                   ReferenceIds        = NTPv5ReferenceIds.Of(0x0011_2233_4455_6677),
                                   TimeSources         = [ NTPv5TimeSource.Of(System.Net.IPAddress.Parse("192.0.2.1"),   0.5),
                                                           NTPv5TimeSource.Of(System.Net.IPAddress.Parse("2001:db8::1"), 0.5, true) ],
                                   ReferenceTimestamp  = 0xEC00_0000_0000_0000,
                                   MonotonicEpochId    = 1
                               };

            var nts          = new NTPv5NTSService(FuzzCorpus.MasterKeys, () => FuzzCorpus.MasterKey);
            var signingKey   = KeyPair.GenerateECKeys(1);
            var now          = new DateTime(2026, 12, 28, 12, 0, 0, DateTimeKind.Utc);
            var withNTS      = 0;
            var signed       = 0;

            var statistics   = FuzzRun.Check(FuzzCorpus.V5Requests, 40_000, input => {

                var sessionVerified  = false;

                var outcome          = NTPv5Responder.TryRespond(input,
                                                                 now,
                                                                 clock,
                                                                 nts,
                                                                 (request, authenticated) => {
                                                                     sessionVerified = authenticated;
                                                                     return new NTPv5Exchange(0xEC00_0001_0000_0000, 0xEC00_0001_1000_0000, 7, true, 42);
                                                                 },
                                                                 keyId => signingKey,
                                                                 out var response,
                                                                 out var secondResponse,
                                                                 out _);

                if (response is null)
                {
                    Must.Hold(outcome is not (NTPv5RequestOutcome.Answered or NTPv5RequestOutcome.AuthenticationNAK), $"{outcome}, without an answer.");
                    return FuzzVerdict.Refused;
                }

                Must.Hold(outcome is NTPv5RequestOutcome.Answered or NTPv5RequestOutcome.AuthenticationNAK, $"{outcome}, with an answer.");
                Must.Hold(response.Length <= input.Length, $"{input.Length} octets are answered with {response.Length}.");

                Must.Hold(RawNtpV5Packet.TryRead(input, out var request, out _), "A malformed request is answered.");
                Must.Hold(RawNtpV5Packet.TryRead(response, out var answer, out var error), $"The answer is malformed: {error}");
                Must.Equal(answer!.Version,       (Byte) 5,               "the version of the answer");
                Must.Equal(answer. Mode,          (Byte) 4,               "the mode of the answer");
                Must.Equal(answer. ClientCookie,  request!.ClientCookie,  "the client cookie of the answer");

                if (sessionVerified)
                {

                    withNTS++;

                    var index     = request.ExtensionFields.FindIndex(field => field.Type == RawNtpV5Nts.NtsAuthenticator);
                    var uniqueId  = request.ExtensionFields.Take(index).Single(field => field.Type == RawNtpV5Nts.UniqueIdentifier).Data;

                    Must.Hold(RawNtsExtensionFields.TryParseAuthenticatorValue(request.ExtensionFields[index].Data, out var nonce, out var ciphertext, out error) &&
                              RawNtpV5Nts.TryOpen(15, FuzzCorpus.C2SKey, input[..RawNtpV5Nts.OffsetOf(request, index)], nonce!, ciphertext!, out _, out error),
                              $"A request is taken for authenticated that is not: {error}");

                    Must.Hold(RawNtpV5Nts.TryVerifyResponse(response, 15, FuzzCorpus.S2CKey, uniqueId, out _, out error),
                              $"The answer does not verify: {error}");

                }

                if (secondResponse?.Invoke() is Byte[] second)
                {
                    signed++;
                    Must.Hold(second.Length <= input.Length, $"{input.Length} octets are answered with a second response of {second.Length}.");
                }

                return FuzzVerdict.Accepted;

            }, FuzzCorpus.NtpV5);

            TestContext.Out.WriteLine($"{statistics}, {withNTS} of them with NTS, {signed} signed");

            Assert.Multiple(() => {
                Assert.That(statistics.Accepted, Is.InRange(statistics.Inputs / 50, statistics.Inputs * 19 / 20), "answered");
                Assert.That(withNTS,             Is.GreaterThan(statistics.Inputs / 1000),                        "answered with NTS");
                Assert.That(signed,              Is.GreaterThan(0),                                               "with a second response");
            });

        }

        #endregion

        #region AResponse_IsAuthenticOnlyWhereTheReferenceSaysSo()

        [Test]
        public void AResponse_IsAuthenticOnlyWhereTheReferenceSaysSo()
        {

            var statistics = FuzzRun.Check(FuzzCorpus.V5Responses, 40_000, input => {

                var authentic = RawNtpV5Nts.TryVerifyResponse(input, 15, FuzzCorpus.S2CKey, FuzzCorpus.UniqueId, out var reference, out var error);

                if (!NTPv5NTS.TryVerifyResponse(input, FuzzCorpus.UniqueId, FuzzCorpus.S2CKey, AEADAlgorithms.AES_SIV_CMAC_256, out _, out var cookies, out var errorResponse))
                {
                    Must.Hold(!String.IsNullOrEmpty(errorResponse),                    "A response is refused without a reason.");
                    Must.Hold(!authentic || reference!.Packet.Version != 5,            $"An authentic response is refused: {errorResponse}");
                    return FuzzVerdict.Refused;
                }

                Must.Hold (authentic, $"A response is taken for authentic that is not: {error}");
                Must.Equal(cookies.Count, reference!.Cookies.Count, "the number of cookies");

                for (var i = 0; i < cookies.Count; i++)
                    Must.BeTheOctets(cookies[i], reference.Cookies[i], $"cookie {i}");

                return FuzzVerdict.Accepted;

            }, FuzzCorpus.NtpV5);

            TestContext.Out.WriteLine(statistics);

            // What verifies is what was changed behind the authenticator, or not at all.
            Assert.That(statistics.Accepted, Is.InRange(statistics.Inputs / 1000, statistics.Inputs * 19 / 20));

        }

        #endregion

        #region AdditionalPadding_IsZero_OrTheResponseIsRefused(Octet, IsAuthentic)

        /// <summary>
        /// RFC 8915 § 5.6: "additional zero-padding". It comes after what the AEAD covers, so an
        /// octet written there on the way is noticed only by whoever looks. The nightly fuzzing of
        /// 28 December 2026 found that Norn does and this suite's own reader did not.
        /// </summary>
        [TestCase((Byte) 0x00, true)]
        [TestCase((Byte) 0x01, false)]
        public void AdditionalPadding_IsZero_OrTheResponseIsRefused(Byte Octet, Boolean IsAuthentic)
        {

            var response   = (Byte[]) FuzzCorpus.V5Responses[^1].Clone();
            response[^1]   = Octet;

            var reference  = RawNtpV5Nts.TryVerifyResponse(response, 15, FuzzCorpus.S2CKey, FuzzCorpus.UniqueId, out _, out var error);
            var norn       = NTPv5NTS.TryVerifyResponse(response, FuzzCorpus.UniqueId, FuzzCorpus.S2CKey, AEADAlgorithms.AES_SIV_CMAC_256, out _, out _, out var errorResponse);

            Assert.Multiple(() => {
                Assert.That(reference,  Is.EqualTo(IsAuthentic), $"the reference: {error}");
                Assert.That(norn,       Is.EqualTo(IsAuthentic), $"Norn: {errorResponse}");
            });

        }

        #endregion

        #region ASignedResponse_IsReadOrRefused()

        [Test]
        public void ASignedResponse_IsReadOrRefused()
        {

            var first       = FuzzCorpus.V5Responses[0];

            var statistics  = FuzzRun.Check([ Bytes.Concat(first, [ 0xFF, 0x02, 0x00, 0x48, 0x00, 0x01, 0x00, 0x40 ], FuzzCorpus.Octets(0x10, 64)), first ], 20_000, input => {

                if (!NTPv5SignedResponse.TryReadSecondResponse(input, first, first.Length, out var keyId, out var signature, out var errorResponse))
                {
                    Must.Hold(signature is null && !String.IsNullOrEmpty(errorResponse), "A refused response comes with a reason, and without a signature.");
                    return FuzzVerdict.Refused;
                }

                // The first response again, and behind it the field with the signature.
                Must.Hold(input.AsSpan().StartsWith(first), "A second response is accepted that does not repeat the first.");
                Must.Hold(Bytes.Contains(input.AsSpan(first.Length), Bytes.Concat([ (Byte) (keyId >> 8), (Byte) keyId ], [ (Byte) (signature.Length >> 8), (Byte) signature.Length ], signature)),
                          "A signature is read that is not there.");

                return FuzzVerdict.Accepted;

            }, FuzzCorpus.NtpV5);

            TestContext.Out.WriteLine(statistics);

            Assert.That(statistics.Accepted, Is.InRange(statistics.Inputs / 1000, statistics.Inputs * 19 / 20));

        }

        #endregion

    }

}
