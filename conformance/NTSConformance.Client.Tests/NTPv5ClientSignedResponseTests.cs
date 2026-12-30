using System.Security.Cryptography;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.RawNtpV5;
using NTSConformance.Core.RawNtsKe;

using org.GraphDefined.Vanaheimr.Norn.NTS;

namespace NTSConformance.Client.Tests
{

    /// <summary>
    /// Signed responses in NTPv5 on Norn's client, as the white paper "Secure Time
    /// Synchronization" § 2.3 specifies them: the request and the room it reserves, and what the
    /// client concludes from the second response - against a <see cref="ScriptedNtpV5Server"/>
    /// that signs with keys of this suite's own, made and used with .NET's ECDSA, and a key exchange
    /// that names their public keys in records this suite writes.
    /// </summary>
    /// <remarks>
    /// The table of § 2.3 "What the Client Concludes" is what is checked: Verified, Invalid, Key not
    /// valid, Wrong key, Unknown key and Not signed, each with whether the query succeeds.
    /// </remarks>
    [TestFixture]
    [Category(TestCategories.Loopback)]
    public class NTPv5ClientSignedResponseTests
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
        /// The first response to an NTS request: sealed, the announcement under its authenticator,
        /// and after it Padding up to the length of the request - the room of the signature - and
        /// whatever else is to go there.
        /// </summary>
        private static Byte[] FirstResponse(NTPv5ClientHarness                    Harness,
                                            ReceivedNtpV5Request                  Request,
                                            Boolean?                              Announced                = true,
                                            TimeSpan?                             Offset                   = null,
                                            Boolean                               AnnouncedAfterAuthenticator = false)
        {

            void Announce(RawNtpV5Packet Response)
            {
                if (Announced is Boolean scheduled && !AnnouncedAfterAuthenticator)
                    Response.ExtensionFields.Add(RawNtpV5SignedResponse.AnnouncementField(scheduled));
            }

            IEnumerable<RawNtpV5ExtensionField> After(Int32 PaddingLength)
                => [ .. (PaddingLength >= 4 ? new[] { RawNtpV5ExtensionField.Padding(PaddingLength - 4) } : []),
                     .. (AnnouncedAfterAuthenticator ? new[] { RawNtpV5SignedResponse.AnnouncementField(true) } : []) ];

            var offset    = Offset ?? Genuine;
            var unpadded  = Harness.Sealed(Request, offset, Announce, AfterAuthenticator: After(0));

            return Harness.Sealed(Request, offset, Announce, AfterAuthenticator: After(Request.Octets.Length - unpadded.Length));

        }


        /// <summary>
        /// The second response to the given first one: the first up to the end of its
        /// authenticator, the signature of the given key under the given id, Padding up to the
        /// length of the request.
        /// </summary>
        private static Byte[] SecondResponse(ReceivedNtpV5Request   Request,
                                             Byte[]                 First,
                                             SigningKey             Key,
                                             UInt16?                KeyId            = null,
                                             Func<Byte[], Byte[]>?  ChangeSignature  = null)
        {

            Assert.That(RawNtpV5Packet.TryRead(First, out var packet, out var error), Is.True, error);

            var authenticatorIndex = packet!.ExtensionFields.FindIndex(field => field.Type == RawNtpV5Nts.NtsAuthenticator);

            return RawNtpV5SignedResponse.Build(First,
                                                RawNtpV5SignedResponse.PrefixLength(packet, authenticatorIndex),
                                                KeyId ?? Key.Id,
                                                Key.PrivateKey,
                                                Key.Hash,
                                                Request.Octets.Length,
                                                ChangeSignature);

        }


        /// <summary>
        /// Answer every request with a first response that announces a second, and that second
        /// response, signed with the given key.
        /// </summary>
        private static void SignWith(NTPv5ClientHarness Harness, SigningKey Key, UInt16? KeyId = null, TimeSpan? Offset = null)

            => Harness.Script = request => {
                   var first = FirstResponse(Harness, request, Offset: Offset);
                   return NTPv5ClientHarness.Send(first, SecondResponse(request, first, Key, KeyId));
               };


        /// <summary>
        /// The fields of the request before its NTS authenticator.
        /// </summary>
        private static IReadOnlyList<RawNtpV5ExtensionField> Authenticated(ReceivedNtpV5Request Request)
        {

            Assert.That(Request.Packet, Is.Not.Null, Request.Error);

            var fields = Request.Packet!.ExtensionFields;
            var index  = fields.FindIndex(field => field.Type == RawNtpV5Nts.NtsAuthenticator);

            Assert.That(index, Is.Not.Negative, "an NTS request without an authenticator");

            return fields.Take(index).ToArray();

        }

        #endregion


        #region The request (§ 2.3 "In NTPv5")

        /// <summary>
        /// "After the request field and before the NTS authenticator it adds a Padding field as long
        /// as the signature field can become for the key it asks for": the request field with the
        /// key's id and two octets of zero, then the room of the white paper for the key's curve.
        /// </summary>
        [TestCase("secp256r1",  80, TestName = "TheRequest_NamesTheKey_AndReservesItsRoom_P256")]
        [TestCase("secp384r1", 112, TestName = "TheRequest_NamesTheKey_AndReservesItsRoom_P384")]
        [TestCase("secp521r1", 152, TestName = "TheRequest_NamesTheKey_AndReservesItsRoom_P521")]
        public async Task TheRequest_NamesTheKey_AndReservesItsRoom(String EllipticCurve, Int32 Room)
        {

            var key = SigningKey.Generate(0x0105, EllipticCurve);

            await using var harness = new NTPv5ClientHarness(PublicKeys: [ key.PublicKey ]);

            await harness.Query(NTS: true, Timeout: Short, SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: key.Id);

            var fields  = Authenticated(harness.FirstRequest);
            var index   = fields.ToList().FindIndex(field => field.Type == RawNtpV5SignedResponse.Request);

            Assert.That(index, Is.Not.Negative, "no request field before the authenticator");

            var room    = fields.Skip(index + 1).FirstOrDefault(field => field.Type == RawNtpV5Draft.Padding);

            Assert.Multiple(() => {
                Assert.That(fields[index].Data,  Is.EqualTo(new Byte[] { 0x01, 0x05, 0, 0 }), "the id of the key, then two octets of zero");
                Assert.That(room,                Is.Not.Null,                                  "no Padding after the request field and before the authenticator");
                Assert.That(room?.Length,        Is.EqualTo(Room),                             "the room of the key");
            });

        }


        /// <summary>
        /// "... or for the longest of the keys the key exchange named when it asks for none in
        /// particular": id 0, and the room of P-521 beside a key of P-256.
        /// </summary>
        [Test]
        public async Task AnyKey_ReservesTheRoomOfTheLongestKeyNamed()
        {

            await using var harness = new NTPv5ClientHarness(PublicKeys: [ SigningKey.Generate(1, "secp256r1").PublicKey,
                                                                           SigningKey.Generate(2, "secp521r1").PublicKey ]);

            await harness.Query(NTS: true, Timeout: Short, SignedResponseMode: SignedResponseMode.Scheduled);

            var fields = Authenticated(harness.FirstRequest);

            Assert.Multiple(() => {
                Assert.That(fields.FirstOrDefault(field => field.Type == RawNtpV5SignedResponse.Request)?.Data,
                            Is.EqualTo(new Byte[] { 0, 0, 0, 0 }),
                            "the id 0: no key in particular");
                Assert.That(fields.Where(field => field.Type == RawNtpV5Draft.Padding).Select(field => field.Length),
                            Has.Member(152),
                            "the room of P-521");
            });

        }


        /// <summary>
        /// A query that asks for no signed response has neither the request field nor its room.
        /// </summary>
        [Test]
        public async Task WithoutAsking_TheRequestHasNoRequestField()
        {

            await using var harness = new NTPv5ClientHarness(PublicKeys: [ SigningKey.Generate(1).PublicKey ]);

            harness.Script = request => NTPv5ClientHarness.Send(harness.Sealed(request, Genuine));

            var result = await harness.Query(NTS: true, Timeout: Short);

            Assert.Multiple(() => {
                Assert.That(result.Success, Is.True, result.ErrorMessage);
                Assert.That(harness.FirstRequest.Packet!.ExtensionFields.Select(field => field.Type), Has.No.Member(RawNtpV5SignedResponse.Request));
                Assert.That(result.SignatureVerification, Is.EqualTo(NTSSignatureVerification.NotRequested));
            });

        }

        #endregion

        #region What the client concludes (§ 2.3 "What the Client Concludes")

        /// <summary>
        /// Verified: "The signature is that of a key the key exchange named, over this response, and
        /// the key was valid at the time the response gives" - the query succeeds, with the key's id
        /// and the second response beside its time. For a key on each curve, asked for by its id and
        /// asked for as any key.
        /// </summary>
        [TestCase("secp256r1", false)]
        [TestCase("secp384r1", false)]
        [TestCase("secp521r1", false)]
        [TestCase("secp256r1", true)]
        [TestCase("secp521r1", true)]
        public async Task ASignatureOfTheNamedKey_IsVerified(String EllipticCurve, Boolean AnyKey)
        {

            var key = SigningKey.Generate(3, EllipticCurve);

            await using var harness = new NTPv5ClientHarness(PublicKeys: [ key.PublicKey ]);

            var second = (Byte[]?) null;

            harness.Script = request => {
                var first = FirstResponse(harness, request);
                second    = SecondResponse(request, first, key);
                return NTPv5ClientHarness.Send(first, second);
            };

            var result = await harness.Query(NTS:                  true,
                                             SignedResponseMode:   SignedResponseMode.Scheduled,
                                             SignedResponseKeyId:  AnyKey ? RawNtpV5SignedResponse.AnyKey : key.Id);

            Assert.Multiple(() => {
                Assert.That(result.Success,                Is.True,                                     result.ErrorMessage);
                Assert.That(result.SignatureVerification,  Is.EqualTo(NTSSignatureVerification.Verified), result.ErrorMessage);
                Assert.That(result.SignatureKeyId,         Is.EqualTo(key.Id));
                Assert.That(result.SignedResponse,         Is.EqualTo(second),                          "the second response, as it came");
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

            await using var harness = new NTPv5ClientHarness(PublicKeys: [ named.PublicKey ]);

            SignWith(harness, another);

            var result = await harness.Query(NTS: true, SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: 1);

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

            await using var harness = new NTPv5ClientHarness(PublicKeys: [ key.PublicKey ]);

            harness.Script = request => {
                var first = FirstResponse(harness, request);
                return NTPv5ClientHarness.Send(first, SecondResponse(request, first, key, ChangeSignature: signature => { signature[^1] ^= 0x01; return signature; }));
            };

            var result = await harness.Query(NTS: true, SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: 1);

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

            var now  = NTPv5ClientHarness.DefaultNow;
            var key  = ValidFromThen
                           ? SigningKey.Generate(1, NotBefore: now.AddHours(1))
                           : SigningKey.Generate(1, NotAfter:  now.AddHours(1));

            await using var harness = new NTPv5ClientHarness(PublicKeys: [ key.PublicKey ]);

            SignWith(harness, key, Offset: TimeSpan.FromHours(2));

            var result = await harness.Query(NTS:                   true,
                                             SignedResponseMode:    SignedResponseMode.Scheduled,
                                             SignedResponseKeyId:   1);

            Assert.That(result.SignatureVerification,
                        Is.EqualTo(ValidFromThen ? NTSSignatureVerification.Verified : NTSSignatureVerification.KeyNotValid),
                        result.ErrorMessage);

            if (!ValidFromThen)
                Assert.That(result.Success, Is.False, "the query succeeded");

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

            await using var harness = new NTPv5ClientHarness(PublicKeys: [ asked.PublicKey, other.PublicKey ]);

            SignWith(harness, other);

            var result = await harness.Query(NTS: true, SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: 1);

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

            await using var harness = new NTPv5ClientHarness(PublicKeys: [ named.PublicKey ]);

            SignWith(harness, unnamed);

            var result = await harness.Query(NTS:                  true,
                                             SignedResponseMode:   SignedResponseMode.Scheduled,
                                             SignedResponseKeyId:  ById ? (UInt16) 9 : RawNtpV5SignedResponse.AnyKey);

            Assert.Multiple(() => {
                Assert.That(result.SignatureVerification,  Is.EqualTo(NTSSignatureVerification.UnknownKey), result.ErrorMessage);
                Assert.That(result.Success,                Is.EqualTo(!ById),                             result.ErrorMessage);
            });

        }


        /// <summary>
        /// Not signed: "A signed response was asked for and none came: the server does not sign" -
        /// the announcement that none follows, or no announcement at all. The query succeeds with a
        /// time the NTS authenticator vouches for.
        /// </summary>
        [TestCase(false, TestName = "AnAnnouncementThatNoneFollows_SucceedsAsNotSigned")]
        [TestCase(null,  TestName = "NoAnnouncement_SucceedsAsNotSigned")]
        public async Task NoSecondResponseAnnounced_SucceedsAsNotSigned(Boolean? Announced)
        {

            var key = SigningKey.Generate(1);

            await using var harness = new NTPv5ClientHarness(PublicKeys: [ key.PublicKey ]);

            harness.Script = request => NTPv5ClientHarness.Send(FirstResponse(harness, request, Announced: Announced));

            var result = await harness.Query(NTS: true, Timeout: Short, SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: 1);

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

            await using var harness = new NTPv5ClientHarness(PublicKeys: [ key.PublicKey ]);

            harness.Script = request => {
                var first = FirstResponse(harness, request, AnnouncedAfterAuthenticator: true);
                return NTPv5ClientHarness.Send(first, SecondResponse(request, first, key));
            };

            var result = await harness.Query(NTS: true, SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: 1);

            Assert.Multiple(() => {
                Assert.That(result.Success,                Is.True,                                       result.ErrorMessage);
                Assert.That(result.SignatureVerification,  Is.EqualTo(NTSSignatureVerification.NotSigned), result.ErrorMessage);
            });

        }


        /// <summary>
        /// "The second response repeats the first": a datagram that does not begin with the first
        /// response up to the end of its authenticator is not the second response, signed or not -
        /// here one signed validly over a first response with another transmit timestamp, then the
        /// second response itself, which is verified.
        /// </summary>
        [Test]
        public async Task ASignedDatagramThatDoesNotRepeatTheFirst_IsPassedOver()
        {

            var key = SigningKey.Generate(1);

            await using var harness = new NTPv5ClientHarness(PublicKeys: [ key.PublicKey ]);

            var second = (Byte[]?) null;

            harness.Script = request => {

                var first     = FirstResponse(harness, request);
                var another   = first.ToArray();

                another[RawNtpV5Draft.HeaderLength - 1] ^= 0x01;

                second = SecondResponse(request, first, key);

                return NTPv5ClientHarness.Send(first,
                                               SecondResponse(request, another, key),
                                               second);

            };

            var result = await harness.Query(NTS: true, SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: 1);

            Assert.Multiple(() => {
                Assert.That(result.Success,                Is.True,                                      result.ErrorMessage);
                Assert.That(result.SignatureVerification,  Is.EqualTo(NTSSignatureVerification.Verified), result.ErrorMessage);
                Assert.That(result.SignedResponse,         Is.EqualTo(second),                          "the second response that repeats the first");
            });

        }


        /// <summary>
        /// A second response that is announced and does not come within the time of the query, or
        /// comes only as one that does not repeat the first: Norn fails the query, as it does in
        /// NTPv4. The white paper's "Not signed" is the server that "does not sign"; one that
        /// announced a signature and sent none is not that server, and its first response may have
        /// come from someone else's copy of the exchange. Norn's choice, checked as Norn's.
        /// </summary>
        [TestCase(false, TestName = "AnAnnouncedSecondResponseThatDoesNotCome_FailsTheQuery")]
        [TestCase(true,  TestName = "AnAnnouncedSecondResponseThatDoesNotRepeatTheFirst_FailsTheQuery")]
        public async Task AnAnnouncedSecondResponseThatIsNone_FailsTheQuery(Boolean SendAnother)
        {

            var key = SigningKey.Generate(1);

            await using var harness = new NTPv5ClientHarness(PublicKeys: [ key.PublicKey ]);

            harness.Script = request => {

                var first   = FirstResponse(harness, request);
                var another = first.ToArray();

                another[RawNtpV5Draft.HeaderLength - 1] ^= 0x01;

                return SendAnother
                           ? NTPv5ClientHarness.Send(first, SecondResponse(request, another, key))
                           : NTPv5ClientHarness.Send(first);

            };

            var result = await harness.Query(NTS: true, Timeout: Short, SignedResponseMode: SignedResponseMode.Scheduled, SignedResponseKeyId: 1);

            Assert.That(result.Success, Is.False, "the query succeeded without the second response it was promised");

        }

        #endregion

    }

}
