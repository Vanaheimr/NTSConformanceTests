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
    /// Signed responses in NTPv4 on Norn's client, as the white paper "Secure Time
    /// Synchronization" § 2.3 specifies them: the request, which response is the measurement, and
    /// what the client concludes from the second response - against a scripted server that signs
    /// with keys of this suite's own, made and used with .NET's ECDSA, and a key exchange that names
    /// their public keys in records this suite writes.
    /// </summary>
    /// <remarks>
    /// The table of § 2.3 "What the Client Concludes" is what is checked: Verified, Invalid, Key not
    /// valid, Wrong key, Unknown key and Not signed, each with whether the query succeeds. The
    /// fields are laid out as Norn lays them out in NTPv4 (see <see cref="RawNtpSignedResponse"/>).
    /// </remarks>
    [TestFixture]
    [Category(TestCategories.Loopback)]
    public class NTPv4ClientSignedResponseTests
    {

        #region Data

        private static readonly TimeSpan Genuine  = TimeSpan.FromMilliseconds(250);

        private static readonly TimeSpan Short    = TimeSpan.FromMilliseconds(800);

        #endregion

        #region Helpers

        /// <summary>
        /// A signing key of this suite's: its public key, as the key exchange names it, and the
        /// ECDSA object that signs.
        /// </summary>
        private sealed record SigningKey(RawNtsPublicKey PublicKey, ECDsa PrivateKey)
        {

            public UInt16             Id    => PublicKey.Id;

            public HashAlgorithmName  Hash  => RawNtsPublicKey.HashOf(PublicKey.SignatureAlgorithm)!.Value;

            public static SigningKey Generate(UInt16 Id, String EllipticCurve = "secp256r1", DateTimeOffset? NotBefore = null, DateTimeOffset? NotAfter = null)
            {
                var (publicKey, privateKey) = RawNtsPublicKey.Generate(Id, EllipticCurve, NotBefore, NotAfter);
                return new SigningKey(publicKey, privateKey);
            }

        }


        /// <summary>
        /// The first response to an NTS request: sealed, with the announcement under its
        /// authenticator - or after it, or none.
        /// </summary>
        private static Byte[] FirstResponse(NTPv4ClientHarness    Harness,
                                            ReceivedNtpV5Request  Request,
                                            Boolean?              Announced                    = true,
                                            TimeSpan?             Offset                       = null,
                                            Boolean               AnnouncedAfterAuthenticator  = false)

            => Harness.Sealed(Request,
                              Offset ?? Genuine,
                              Authenticated:       Announced is Boolean scheduled && !AnnouncedAfterAuthenticator
                                                       ? [ RawNtpSignedResponse.AnnouncementField(scheduled) ]
                                                       : null,
                              AfterAuthenticator:  AnnouncedAfterAuthenticator
                                                       ? [ RawNtpSignedResponse.AnnouncementField(true, Last: true) ]
                                                       : null);


        /// <summary>
        /// The second response to the given first one: the first, then the signature of the given
        /// key under the given id.
        /// </summary>
        private static Byte[] SecondResponse(Byte[]                 First,
                                             SigningKey             Key,
                                             UInt16?                KeyId            = null,
                                             Func<Byte[], Byte[]>?  ChangeSignature  = null)

            => RawNtpSignedResponse.Build(First, KeyId ?? Key.Id, Key.PrivateKey, Key.Hash, ChangeSignature);


        /// <summary>
        /// Answer every request with a first response that announces a second, and that second
        /// response, signed with the given key.
        /// </summary>
        private static void SignWith(NTPv4ClientHarness Harness, SigningKey Key, UInt16? KeyId = null, TimeSpan? Offset = null)

            => Harness.Script = request => {
                   var first = FirstResponse(Harness, request, Offset: Offset);
                   return NTPv4ClientHarness.Send(first, SecondResponse(first, Key, KeyId));
               };


        /// <summary>
        /// The fields of the request before its NTS authenticator, and those after it.
        /// </summary>
        private static (IReadOnlyList<RawExtensionField> Authenticated, IReadOnlyList<RawExtensionField> After) Fields(RawNtpPacket Request)
        {

            var fields = Request.ExtensionFields;
            var index  = fields.FindIndex(field => field.FieldType == RawExtensionFieldTypes.NTSAuthenticatorAndEncrypted);

            Assert.That(index, Is.Not.Negative, "an NTS request without an authenticator");

            return (fields.Take(index).ToArray(), fields.Skip(index + 1).ToArray());

        }

        #endregion


        #region The request (§ 2.3 "Request and Second Response")

        /// <summary>
        /// "In its NTS-protected NTP request the client asks for a signed response, and names the
        /// key it wants it signed with by its id" - in the request field, under the authenticator,
        /// which is what makes it the client's request: the id of the key, the rest zero.
        /// </summary>
        [TestCase((UInt16) 0x0105, TestName = "TheRequest_NamesTheKey_UnderTheAuthenticator")]
        [TestCase((UInt16) 0,      TestName = "TheRequest_NamesAnyKey_AsZero_UnderTheAuthenticator")]
        public async Task TheRequest_NamesTheKey_UnderTheAuthenticator(UInt16 KeyId)
        {

            var key = SigningKey.Generate(0x0105);

            await using var harness = new NTPv4ClientHarness(PublicKeys: [ key.PublicKey ]);

            await harness.Query(Timeout: Short, SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: KeyId);

            var (authenticated, after) = Fields(harness.FirstRequest);
            var requestFields          = authenticated.Where(field => field.FieldType == RawNtpSignedResponse.Request).ToArray();

            Assert.Multiple(() => {
                Assert.That(requestFields,                                  Has.Length.EqualTo(1),             "one request field before the authenticator");
                Assert.That(requestFields.Select(RawNtpSignedResponse.KeyIdOf), Is.All.EqualTo(KeyId),         "the id of the key");
                Assert.That(requestFields.SelectMany(field => field.Value.Skip(2)), Is.All.EqualTo((Byte) 0),  "after the id: zeros");
                Assert.That(after.Select(field => field.FieldType),         Has.No.Member(RawNtpSignedResponse.Request), "a request field after the authenticator");
            });

        }


        /// <summary>
        /// A query that asks for no signed response has no request field.
        /// </summary>
        [Test]
        public async Task WithoutAsking_TheRequestHasNoRequestField()
        {

            await using var harness = new NTPv4ClientHarness(PublicKeys: [ SigningKey.Generate(1).PublicKey ]);

            harness.Script = request => NTPv4ClientHarness.Send(harness.Sealed(request, Genuine));

            var result = await harness.Query(Timeout: Short);

            Assert.Multiple(() => {
                Assert.That(result.Success, Is.True, result.ErrorMessage);
                Assert.That(harness.FirstRequest.ExtensionFields.Select(field => field.FieldType), Has.No.Member(RawNtpSignedResponse.Request));
                Assert.That(result.SignatureVerification, Is.EqualTo(NTSSignatureVerification.NotRequested));
            });

        }

        #endregion

        #region The measurement (§ 2.3 "Request and Second Response")

        /// <summary>
        /// "This first response is the time measurement. The second response repeats the first and
        /// carries the signature over it." The time a signature takes is kept out of the measurement
        /// by sending it afterwards, and so the time the second response arrives at is no T4: here
        /// the client's clock moves on by half a second between the two, and the client measures
        /// the offset and the round-trip delay of the first response - the offset of the server,
        /// and no delay - not a delay of half a second and an offset short by half of it.
        /// </summary>
        [Test]
        public async Task TheMeasurement_IsThatOfTheFirstResponse()
        {

            var key = SigningKey.Generate(1);

            await using var harness = new NTPv4ClientHarness(PublicKeys: [ key.PublicKey ]);

            harness.Script = request => {
                var first = FirstResponse(harness, request);
                return [ new ScriptedDatagram(first),
                         new ScriptedDatagram(SecondResponse(first, key),
                                              Delay:          TimeSpan.FromMilliseconds(300),
                                              BeforeSending:  () => harness.Clock.Advance(TimeSpan.FromMilliseconds(500))) ];
            };

            var result = await harness.Query(SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: 1);

            Assert.That(result.Success, Is.True, result.ErrorMessage);

            Assert.Multiple(() => {
                Assert.That(result.SignatureVerification,  Is.EqualTo(NTSSignatureVerification.Verified), result.ErrorMessage);
                Assert.That(result.Response!.ClockOffset,    Is.EqualTo(Genuine).Within(TimeSpan.FromMilliseconds(1)), "the offset");
                Assert.That(result.Response!.RoundTripDelay, Is.EqualTo(TimeSpan.Zero).Within(TimeSpan.FromMilliseconds(1)), "the round-trip delay");
            });

        }

        #endregion

        #region What the client concludes (§ 2.3 "What the Client Concludes")

        /// <summary>
        /// Verified: "The signature is that of a key the key exchange named, over this response, and
        /// the key was valid at the time the response gives" - the query succeeds, with the key's
        /// id. For a key on each curve, asked for by its id and asked for as any key.
        /// </summary>
        [TestCase("secp256r1", false)]
        [TestCase("secp384r1", false)]
        [TestCase("secp521r1", false)]
        [TestCase("secp256r1", true)]
        [TestCase("secp521r1", true)]
        public async Task ASignatureOfTheNamedKey_IsVerified(String EllipticCurve, Boolean AnyKey)
        {

            var key = SigningKey.Generate(3, EllipticCurve);

            await using var harness = new NTPv4ClientHarness(PublicKeys: [ key.PublicKey ]);

            SignWith(harness, key);

            var result = await harness.Query(SignedResponseMode:   SignedResponseMode.Scheduled,
                                             SignedResponseKeyId:  AnyKey ? RawNtpSignedResponse.AnyKey : key.Id);

            Assert.Multiple(() => {
                Assert.That(result.Success,                Is.True,                                     result.ErrorMessage);
                Assert.That(result.SignatureVerification,  Is.EqualTo(NTSSignatureVerification.Verified), result.ErrorMessage);
                Assert.That(result.SignatureKeyId,         Is.EqualTo(key.Id));
            });

        }


        /// <summary>
        /// Invalid: "The signature is not that of the key it names" - signed with another key under
        /// the id of the named one. The query fails as one whose NTS authenticator did not verify.
        /// </summary>
        [Test]
        public async Task ASignatureThatIsNotTheNamedKeys_FailsTheQuery()
        {

            var named    = SigningKey.Generate(1);
            var another  = SigningKey.Generate(1);

            await using var harness = new NTPv4ClientHarness(PublicKeys: [ named.PublicKey ]);

            SignWith(harness, another);

            var result = await harness.Query(SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: 1);

            Assert.Multiple(() => {
                Assert.That(result.Success,                Is.False,                                     "the query succeeded");
                Assert.That(result.SignatureVerification,  Is.EqualTo(NTSSignatureVerification.Invalid),  result.ErrorMessage);
                Assert.That(result.ErrorCategory,          Is.EqualTo(NTSQueryErrorCategory.NTSAuthentication), result.ErrorMessage);
            });

        }


        /// <summary>
        /// The same with the signature of the named key, one octet of its last integer changed.
        /// </summary>
        [Test]
        public async Task ASignatureChangedByAnOctet_FailsTheQuery()
        {

            var key = SigningKey.Generate(1);

            await using var harness = new NTPv4ClientHarness(PublicKeys: [ key.PublicKey ]);

            harness.Script = request => {
                var first = FirstResponse(harness, request);
                return NTPv4ClientHarness.Send(first, SecondResponse(first, key, ChangeSignature: signature => { signature[^1] ^= 0x01; return signature; }));
            };

            var result = await harness.Query(SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: 1);

            Assert.Multiple(() => {
                Assert.That(result.Success,                Is.False,                                     "the query succeeded");
                Assert.That(result.SignatureVerification,  Is.EqualTo(NTSSignatureVerification.Invalid),  result.ErrorMessage);
            });

        }


        /// <summary>
        /// Key not valid: "Whether a key was valid is judged at the transmit timestamp of the
        /// response, not at the time of the client's own clock". The response's time is two hours
        /// after the client's: a key valid until one hour after the client's time is not valid at
        /// it, and the query fails; a key valid from one hour after the client's time is, and the
        /// signature is verified.
        /// </summary>
        [TestCase(false, TestName = "AKeyPastItsLastDayAtTheResponsesTime_FailsTheQuery")]
        [TestCase(true,  TestName = "AKeyValidAtTheResponsesTime_ButNotAtTheClients_IsVerified")]
        public async Task AKeysValidity_IsJudgedAtTheResponsesTime(Boolean ValidFromThen)
        {

            var now  = NTPv4ClientHarness.DefaultNow;
            var key  = ValidFromThen
                           ? SigningKey.Generate(1, NotBefore: now.AddHours(1))
                           : SigningKey.Generate(1, NotAfter:  now.AddHours(1));

            await using var harness = new NTPv4ClientHarness(PublicKeys: [ key.PublicKey ]);

            SignWith(harness, key, Offset: TimeSpan.FromHours(2));

            var result = await harness.Query(SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: 1);

            Assert.That(result.SignatureVerification,
                        Is.EqualTo(ValidFromThen ? NTSSignatureVerification.Verified : NTSSignatureVerification.KeyNotValid),
                        result.ErrorMessage);

            Assert.That(result.Success, Is.EqualTo(ValidFromThen), result.ErrorMessage);

        }


        /// <summary>
        /// Wrong key: "A key was asked for by its id, and the response is signed with another" -
        /// one the key exchange named, and validly. The query fails.
        /// </summary>
        [Test]
        public async Task ASignatureOfAnotherNamedKey_ThanTheOneAskedFor_FailsTheQuery()
        {

            var asked  = SigningKey.Generate(1);
            var other  = SigningKey.Generate(2);

            await using var harness = new NTPv4ClientHarness(PublicKeys: [ asked.PublicKey, other.PublicKey ]);

            SignWith(harness, other);

            var result = await harness.Query(SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: 1);

            Assert.Multiple(() => {
                Assert.That(result.Success,                Is.False,                                      "the query succeeded");
                Assert.That(result.SignatureVerification,  Is.EqualTo(NTSSignatureVerification.WrongKey),  result.ErrorMessage);
                Assert.That(result.SignatureKeyId,         Is.EqualTo((UInt16) 2));
            });

        }


        /// <summary>
        /// Unknown key: "The response is signed with a key the key exchange did not name" - which
        /// "fails where a key was asked for by its id, and otherwise succeeds".
        /// </summary>
        [TestCase(false, TestName = "AnUnnamedKey_AskedForAsAnyKey_SucceedsAsUnknown")]
        [TestCase(true,  TestName = "AnUnnamedKey_AskedForByItsId_FailsTheQuery")]
        public async Task AnUnnamedKey(Boolean ById)
        {

            var named    = SigningKey.Generate(1);
            var unnamed  = SigningKey.Generate(9);

            await using var harness = new NTPv4ClientHarness(PublicKeys: [ named.PublicKey ]);

            SignWith(harness, unnamed);

            var result = await harness.Query(SignedResponseMode:   SignedResponseMode.Scheduled,
                                             SignedResponseKeyId:  ById ? (UInt16) 9 : RawNtpSignedResponse.AnyKey);

            Assert.Multiple(() => {
                Assert.That(result.SignatureVerification,  Is.EqualTo(NTSSignatureVerification.UnknownKey), result.ErrorMessage);
                Assert.That(result.Success,                Is.EqualTo(!ById),                             result.ErrorMessage);
            });

        }


        /// <summary>
        /// Not signed: "A signed response was asked for and none came: the server does not sign" -
        /// no announcement at all, as Norn's server answers then, or the announcement that none
        /// follows, as in NTPv5. The query succeeds with a time the NTS authenticator vouches for.
        /// </summary>
        [TestCase(null,  TestName = "NoAnnouncement_SucceedsAsNotSigned")]
        [TestCase(false, TestName = "AnAnnouncementThatNoneFollows_SucceedsAsNotSigned")]
        public async Task NoSecondResponseAnnounced_SucceedsAsNotSigned(Boolean? Announced)
        {

            var key = SigningKey.Generate(1);

            await using var harness = new NTPv4ClientHarness(PublicKeys: [ key.PublicKey ]);

            harness.Script = request => NTPv4ClientHarness.Send(FirstResponse(harness, request, Announced: Announced));

            var result = await harness.Query(Timeout: Short, SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: 1);

            Assert.Multiple(() => {
                Assert.That(result.Success,                Is.True,                                       result.ErrorMessage);
                Assert.That(result.SignatureVerification,  Is.EqualTo(NTSSignatureVerification.NotSigned), result.ErrorMessage);
            });

        }


        /// <summary>
        /// Only an announcement under the authenticator counts: one after it could have been put
        /// there by anyone on the way. The client does not wait for the second response it promises,
        /// and does not take it when it comes: not signed.
        /// </summary>
        [Test]
        public async Task AnAnnouncementAfterTheAuthenticator_IsNotTaken()
        {

            var key = SigningKey.Generate(1);

            await using var harness = new NTPv4ClientHarness(PublicKeys: [ key.PublicKey ]);

            harness.Script = request => {
                var first = FirstResponse(harness, request, Announced: null, AnnouncedAfterAuthenticator: true);
                return NTPv4ClientHarness.Send(first, SecondResponse(first, key));
            };

            var result = await harness.Query(SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: 1);

            Assert.Multiple(() => {
                Assert.That(result.Success,                Is.True,                                       result.ErrorMessage);
                Assert.That(result.SignatureVerification,  Is.EqualTo(NTSSignatureVerification.NotSigned), result.ErrorMessage);
            });

        }


        /// <summary>
        /// "The second response repeats the first": a datagram that does not begin with the first
        /// response is not the second response, signed or not - here one signed validly over a first
        /// response with another transmit timestamp, then the second response itself, which is
        /// verified and is the one the client keeps.
        /// </summary>
        [Test]
        public async Task ASignedDatagramThatDoesNotRepeatTheFirst_IsPassedOver()
        {

            var key = SigningKey.Generate(1);

            await using var harness = new NTPv4ClientHarness(PublicKeys: [ key.PublicKey ]);

            var second = (Byte[]?) null;

            harness.Script = request => {

                var first     = FirstResponse(harness, request);
                var another   = first.ToArray();

                another[RawNtpPacket.HeaderLength - 1] ^= 0x01;

                second = SecondResponse(first, key);

                return NTPv4ClientHarness.Send(first,
                                               SecondResponse(another, key),
                                               second);

            };

            var result = await harness.Query(SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: 1);

            Assert.Multiple(() => {
                Assert.That(result.Success,                   Is.True,                                      result.ErrorMessage);
                Assert.That(result.SignatureVerification,     Is.EqualTo(NTSSignatureVerification.Verified), result.ErrorMessage);
                Assert.That(result.Response?.ResponseBytes,   Is.EqualTo(second),                          "the second response that repeats the first");
            });

        }


        /// <summary>
        /// A second response that is announced and does not come within the time of the query, or
        /// comes only as one that does not repeat the first: Norn fails the query. The white paper's
        /// "Not signed" is the server that "does not sign"; one that announced a signature and sent
        /// none is not that server. Norn's choice, checked as Norn's, as in NTPv5.
        /// </summary>
        [TestCase(false, TestName = "AnAnnouncedSecondResponseThatDoesNotCome_FailsTheQuery")]
        [TestCase(true,  TestName = "AnAnnouncedSecondResponseThatDoesNotRepeatTheFirst_FailsTheQuery")]
        public async Task AnAnnouncedSecondResponseThatIsNone_FailsTheQuery(Boolean SendAnother)
        {

            var key = SigningKey.Generate(1);

            await using var harness = new NTPv4ClientHarness(PublicKeys: [ key.PublicKey ]);

            harness.Script = request => {

                var first   = FirstResponse(harness, request);
                var another = first.ToArray();

                another[RawNtpPacket.HeaderLength - 1] ^= 0x01;

                return SendAnother
                           ? NTPv4ClientHarness.Send(first, SecondResponse(another, key))
                           : NTPv4ClientHarness.Send(first);

            };

            var result = await harness.Query(Timeout: Short, SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: 1);

            Assert.That(result.Success, Is.False, "the query succeeded without the second response it was promised");

        }

        #endregion

    }

}
