using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.Fuzzing;
using NTSConformance.Core.RawNtp;

using org.GraphDefined.Vanaheimr.Norn.NTP;
using org.GraphDefined.Vanaheimr.Norn.NTS;

namespace NTSConformance.Fuzzing.Tests
{

    /// <summary>
    /// The parsers of NTPv4, given what anybody can send to UDP port 123.
    ///
    /// Three things have to hold for every input: the parser returns, and does not throw; it accepts
    /// what this suite's own reader accepts, read the same, and refuses the rest; and it takes nothing
    /// for authenticated that this suite's own AES-SIV does not find authentic.
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Fuzz)]
    public class NtpV4FuzzTests
    {

        #region Helpers

        private static void SameHeader(NTPPacket parsed, RawNtpPacket reference)
        {
            Must.Equal(parsed.LI,                                      reference.LeapIndicator,       "the leap indicator");
            Must.Equal(parsed.VN,                                      reference.Version,             "the version");
            Must.Equal(parsed.Mode,                                    reference.Mode,                "the mode");
            Must.Equal(parsed.Stratum,                                 reference.Stratum,             "the stratum");
            Must.Equal(parsed.Poll,                                    reference.Poll,                "the poll exponent");
            Must.Equal(parsed.Precision,                               reference.Precision,           "the precision");
            Must.Equal(parsed.RootDelay,                               reference.RootDelay,           "the root delay");
            Must.Equal(parsed.RootDispersion,                          reference.RootDispersion,      "the root dispersion");
            Must.Equal(parsed.ReferenceTimestamp,                      reference.ReferenceTimestamp,  "the reference timestamp");
            Must.Equal(parsed.OriginateTimestamp,                      reference.OriginTimestamp,     "the origin timestamp");
            Must.Equal(parsed.ReceiveTimestamp,                        reference.ReceiveTimestamp,    "the receive timestamp");
            Must.Equal(parsed.TransmitTimestamp.GetValueOrDefault(),   reference.TransmitTimestamp,   "the transmit timestamp");
        }

        /// <summary>
        /// The fields on the wire are the fields parsed: as many, in their order, of their types, and
        /// with their values where Norn keeps the octets rather than what they say.
        /// </summary>
        private static void SameFields(NTPPacket parsed, RawNtpPacket reference)
        {

            var fields = parsed.Extensions.Where(extension => !extension.Encrypted).ToArray();

            Must.Equal(fields.Length, reference.ExtensionFields.Count, "the number of extension fields");

            for (var i = 0; i < fields.Length; i++)
            {

                Must.Equal((UInt16) fields[i].Type, reference.ExtensionFields[i].FieldType, $"the type of extension field {i}");

                if (fields[i].Type is ExtensionTypes.UniqueIdentifier or ExtensionTypes.NTSCookie || fields[i].GetType() == typeof(NTPExtension))
                    Must.BeTheOctets(fields[i].Value, reference.ExtensionFields[i].Value, $"the value of extension field {i}");

            }

        }

        private static Int32 Count(RawNtpPacket packet, UInt16 fieldType)
            => packet.ExtensionFields.Count(field => field.FieldType == fieldType);

        /// <summary>
        /// What Norn has a reason to refuse although its framing is right: RFC 8915 § 5.7 allows one
        /// Unique Identifier and one authenticator.
        /// </summary>
        private static Boolean MayBeRefused(RawNtpPacket packet)
            => Count(packet, RawExtensionFieldTypes.UniqueIdentifier)             > 1 ||
               Count(packet, RawExtensionFieldTypes.NTSAuthenticatorAndEncrypted) > 1 ||
               packet.ExtensionFields.Any(field => field.FieldType    == RawExtensionFieldTypes.UniqueIdentifier &&
                                                   field.Value.Length <  16);

        private static void Refused(Object? parsed, String? errorResponse)
        {
            Must.Hold(parsed is null,                          "A refused packet is handed out all the same.");
            Must.Hold(!String.IsNullOrEmpty(errorResponse),    "A packet is refused without a reason.");
        }

        #endregion


        #region ARequest_IsReadAsTheReferenceReadsIt_OrRefused()

        [Test]
        public void ARequest_IsReadAsTheReferenceReadsIt_OrRefused()
        {

            var statistics = FuzzRun.Check(FuzzCorpus.V4Requests, 60_000, input => {

                var wellFormed = RawNtpReader.TryRead(input, out var reference, out var referenceError);

                if (!NTPRequest.TryParse(input, out var request, out var errorResponse, MasterKeys: FuzzCorpus.MasterKeys))
                {

                    Refused(request, errorResponse);

                    // An authenticator without a cookie before it has no key to be checked with.
                    Must.Hold(!wellFormed ||
                              MayBeRefused(reference!) ||
                              reference!.ExtensionFields.TakeWhile(field => field.FieldType != RawExtensionFieldTypes.NTSAuthenticatorAndEncrypted).
                                                         All      (field => field.FieldType != RawExtensionFieldTypes.NTSCookie) &&
                              Count(reference!, RawExtensionFieldTypes.NTSAuthenticatorAndEncrypted) == 1,
                              $"A well-formed request is refused: {errorResponse}");

                    return FuzzVerdict.Refused;

                }

                Must.Hold(wellFormed, $"A malformed request is accepted: {referenceError}");

                SameHeader(request, reference!);
                SameFields(request, reference!);

                if (request.Extensions.Any(extension => extension is AuthenticatorAndEncryptedExtension))
                {

                    Must.Hold(RawNtsExtensionFields.TryVerifyAuthenticator(reference!, FuzzCorpus.C2SKey, out _, out var verifyError),
                              $"A request is taken for authenticated that is not: {verifyError}");

                    Must.Hold(request.Extensions.OfType<NTSCookieExtension>().Any(cookie => cookie.Cookie?.NextProtocol == 0),
                              "A request is taken for authenticated without a cookie of NTPv4.");

                }

                else
                    Must.Hold(!request.Extensions.Any(extension => extension.Authenticated || extension.Encrypted),
                              "Without a verified authenticator an extension field is marked as authenticated.");

                return FuzzVerdict.Accepted;

            }, FuzzCorpus.NtpV4);

            TestContext.Out.WriteLine(statistics);

            Assert.That(statistics.Accepted, Is.InRange(statistics.Inputs / 20, statistics.Inputs * 19 / 20),
                        "a run that accepts, or refuses, nearly everything tests little");

        }

        #endregion

        #region AResponse_IsReadAsTheReferenceReadsIt_OrRefused()

        [Test]
        public void AResponse_IsReadAsTheReferenceReadsIt_OrRefused()
        {

            var authentic  = 0;

            var statistics = FuzzRun.Check(FuzzCorpus.V4Responses, 60_000, input => {

                var wellFormed = RawNtpReader.TryRead(input, out var reference, out var referenceError);

                if (!NTPResponse.TryParse(input, out var response, out var errorResponse, NTSKey: FuzzCorpus.S2CKey))
                {

                    Refused(response, errorResponse);

                    // A client refuses what does not verify; and a signature that does not fit its field.
                    Must.Hold(!wellFormed ||
                              MayBeRefused(reference!) ||
                              Count(reference!, RawExtensionFieldTypes.NornSignedResponse) > 0 ||
                              Count(reference!, RawExtensionFieldTypes.NTSAuthenticatorAndEncrypted) == 1,
                              $"A well-formed response is refused: {errorResponse}");

                    return FuzzVerdict.Refused;

                }

                Must.Hold(wellFormed, $"A malformed response is accepted: {referenceError}");

                SameHeader(response, reference!);
                SameFields(response, reference!);

                var validation = NTSResponseValidator.Validate(response,
                                                               ExpectedUniqueId:  FuzzCorpus.UniqueId,
                                                               NTSKey:            FuzzCorpus.S2CKey);

                if (validation.IsValid ||
                    response.Extensions.Any(extension => extension.Authenticated || extension.Encrypted))
                {

                    authentic++;

                    Must.Hold(RawNtsExtensionFields.TryVerifyAuthenticator(reference!, FuzzCorpus.S2CKey, out _, out var verifyError),
                              $"A response is taken for authentic that is not: {verifyError}");

                }

                if (validation.IsValid)
                    Must.Hold(reference!.ExtensionFields.Any(field => field.FieldType == RawExtensionFieldTypes.UniqueIdentifier &&
                                                                      field.Value.AsSpan().SequenceEqual(FuzzCorpus.UniqueId)),
                              "A response is valid that does not echo the Unique Identifier.");

                return FuzzVerdict.Accepted;

            }, FuzzCorpus.NtpV4);

            TestContext.Out.WriteLine($"{statistics}, {authentic} of them authentic");

            Assert.Multiple(() => {
                Assert.That(statistics.Accepted, Is.InRange(statistics.Inputs / 20, statistics.Inputs * 19 / 20), "accepted");
                Assert.That(authentic,           Is.GreaterThan(statistics.Inputs / 1000),                        "authentic, and so read to the end");
            });

        }

        #endregion

        #region WhatAServerSeals_IsReadOrRefused()

        /// <summary>
        /// An authentic response is still the server's word: the fields in its encrypted part are
        /// fuzzed here, and then sealed as they should be.
        /// </summary>
        [Test]
        public void WhatAServerSeals_IsReadOrRefused()
        {

            var layout     = FuzzCorpus.NtpV4 with { Start = 0 };

            var corpus     = new[] {
                                 RawNtsExtensionFields.EncodeField(RawNtsExtensionFields.NtsCookie(FuzzCorpus.Cookie())),
                                 Bytes.Concat(RawNtsExtensionFields.EncodeField(RawNtsExtensionFields.NtsCookie(FuzzCorpus.Cookie())),
                                              RawNtsExtensionFields.EncodeField(RawExtensionField.Create(RawExtensionFieldTypes.Debug, FuzzCorpus.Octets(0x41, 24))))
                             };

            var header     = new Byte[48];
            header[0]      = 0x24;
            header[1]      = 2;

            var uniqueId   = RawNtsExtensionFields.EncodeField(RawNtsExtensionFields.UniqueIdentifier(FuzzCorpus.UniqueId));
            var before     = Bytes.Concat(header, uniqueId);
            var nonce      = FuzzCorpus.Octets(0x01, 16);
            var aead       = new RawAesSiv(FuzzCorpus.S2CKey);

            var statistics = FuzzRun.Check(corpus, 15_000, plaintext => {

                var response = Bytes.Concat(
                                   before,
                                   RawNtsExtensionFields.EncodeField(
                                       RawExtensionField.Create(
                                           RawExtensionFieldTypes.NTSAuthenticatorAndEncrypted,
                                           RawNtsExtensionFields.BuildAuthenticatorValue(nonce, aead.Encrypt([ before ], nonce, plaintext))
                                       )
                                   )
                               );

                if (!NTPResponse.TryParse(response, out var parsed, out var errorResponse, NTSKey: FuzzCorpus.S2CKey))
                {
                    Refused(parsed, errorResponse);
                    return FuzzVerdict.Refused;
                }

                // Each cookie the client keeps is one that is there.
                foreach (var cookie in parsed.Extensions.Where(extension => extension.Encrypted && extension.Type == ExtensionTypes.NTSCookie))
                    Must.Hold(cookie.Value.Length == 0 || Bytes.Contains(plaintext, cookie.Value), "A cookie is read that the server did not send.");

                return FuzzVerdict.Accepted;

            }, layout, MaxLength: 60_000);

            TestContext.Out.WriteLine(statistics);

            Assert.That(statistics.Accepted, Is.InRange(statistics.Inputs / 20, statistics.Inputs * 19 / 20));

        }

        #endregion

    }

}
