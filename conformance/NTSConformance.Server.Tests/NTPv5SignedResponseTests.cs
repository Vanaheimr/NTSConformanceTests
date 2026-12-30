using System.Security.Cryptography;
using System.Text;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.Fixtures;
using NTSConformance.Core.RawNtpV5;
using NTSConformance.Core.RawNtsKe;

using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;
using org.GraphDefined.Vanaheimr.Norn.NTS;

namespace NTSConformance.Server.Tests
{

    /// <summary>
    /// Signed responses in NTPv5 on Norn's server, as the white paper "Secure Time
    /// Synchronization" § 2.3 specifies them: the public keys in the key exchange, the request and
    /// the room it reserves, the announcement, and the second response that repeats the first up to
    /// the end of its NTS authenticator and carries the signature over that.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Nothing on the side of the client goes through Norn: the key exchange runs over SSH with the
    /// Transported Secret, so that the keys are derived here (as in <see cref="NTPv5NtsTests"/>),
    /// the requests are written and the responses read by this suite's codec, and every signature is
    /// checked with .NET's ECDSA against the public key the key exchange named - not with
    /// BouncyCastle, which Norn signs with.
    /// </para>
    /// <para>
    /// The signing keys are Norn's own, given to the server as it is configured; which key it signs
    /// with, and when it signs at all, is what is under test.
    /// </para>
    /// </remarks>
    [TestFixture]
    [Category(TestCategories.Loopback)]
    public class NTPv5SignedResponseTests
    {

        #region Data

        private static readonly ISshHostKey ClientKey = SshHostKey.GenerateEd25519();

        /// <summary>
        /// How long to wait for a second response that is not to come.
        /// </summary>
        private static readonly TimeSpan    Silence   = TimeSpan.FromMilliseconds(1500);

        private const UInt16 Aead = 15;

        #endregion

        #region Helpers

        /// <summary>
        /// A signing key of Norn's on the given curve, valid from and until the given times.
        /// </summary>
        private static KeyPair Key(UInt16           Id,
                                   String           EllipticCurve  = "secp256r1",
                                   DateTimeOffset?  NotBefore      = null,
                                   DateTimeOffset?  NotAfter       = null)
        {

            var key = KeyPair.GenerateECKeys(Id, EllipticCurve);

            return new KeyPair(key.Id,
                               key.PrivateKey,
                               key.PublicKey,
                               null,
                               key.EllipticCurve,
                               key.SignatureAlgorithm,
                               NotBefore,
                               NotAfter);

        }


        private static Task<NornServerFixture> Server(params KeyPair[] Keys)

            => NornServerFixture.StartAsync(ntpv5:         NTPv5Support.Draft,
                                            sshClientKey:  ClientKey,
                                            keyPairs:      Keys);


        /// <summary>
        /// The keys, cookies and public keys of one key exchange.
        /// </summary>
        private sealed record Session(Byte[]                          C2SKey,
                                      Byte[]                          S2CKey,
                                      IReadOnlyList<Byte[]>           Cookies,
                                      IReadOnlyList<RawNtsPublicKey>  PublicKeys)
        {
            public RawNtsPublicKey PublicKey(UInt16 Id)
                => PublicKeys.Single(key => key.Id == Id);
        }


        /// <summary>
        /// A key exchange over SSH that agrees to NTPv5, with the Transported Secret, the keys
        /// derived here, and - where <paramref name="AskForPublicKeys"/> - the server's public keys.
        /// </summary>
        private static async Task<Session> KeyExchange(NornServerFixture  Server,
                                                       Boolean            AskForPublicKeys = true)
        {

            await using var ssh = await Server.ConnectSshAsync(ClientKey);

            var exchange = await RawNtsKeOverSsh.ExchangeAsync(
                                     ssh,
                                     RawNtsKeCodec.Encode([
                                         RawNtsKeRecord.NextProtocolNegotiation(RawNtsKeNextProtocols.Ntpv5Draft),
                                         RawNtsKeRecord.AeadAlgorithmNegotiation(Aead),
                                         new RawNtsKeRecord(false, RawNtsKeRecordTypes.Ntpv5DraftIdentification, Encoding.ASCII.GetBytes(RawNtpV5Draft.Identification)),
                                         .. (AskForPublicKeys ? new[] { new RawNtsKeRecord(false, RawNtsKeRecordTypes.NornRequestPublicKey, []) } : []),
                                         RawNtsKeRecord.SshKeyBinding(RawSshKeyBinding.RequestBody(RawSshKeyBinding.MethodTransportedSecret)),
                                         RawNtsKeRecord.EndOfMessage()
                                     ]));

            var keyBinding  = exchange.FirstRecordOfType(RawNtsKeRecordTypes.SshKeyBinding);
            var cookies     = exchange.RecordsOfType(RawNtsKeRecordTypes.NewCookieForNtpv4).Select(record => record.Body).ToArray();

            Assert.Multiple(() => {
                Assert.That(exchange.ErrorCode,       Is.Null,             $"an Error record\n{exchange}");
                Assert.That(keyBinding?.Body.Length,  Is.EqualTo(2 + 32),  $"the method and its 32 octets of data\n{exchange}");
                Assert.That(cookies,                  Is.Not.Empty,        $"no cookie\n{exchange}");
            });

            var publicKeys = new List<RawNtsPublicKey>();

            foreach (var record in exchange.RecordsOfType(RawNtsKeRecordTypes.NornPublicKey))
            {
                Assert.That(RawNtsPublicKey.TryParse(record.Body, out var publicKey, out var error), Is.True, $"a public key record that does not read: {error}");
                publicKeys.Add(publicKey!);
            }

            var data       = keyBinding!.Body[2..];
            var keyLength  = RawNtpV5Nts.KeyLength(Aead);
            var context    = RawSshKeyBinding.ContextProtocolOf(RawNtsKeNextProtocols.Ntpv5Draft);

            return new Session(RawSshKeyBinding.TransportedSecretKey(data, Aead, RawSshKeyBinding.C2S, keyLength, context),
                               RawSshKeyBinding.TransportedSecretKey(data, Aead, RawSshKeyBinding.S2C, keyLength, context),
                               cookies,
                               publicKeys);

        }


        /// <summary>
        /// One exchange of a request and the one or two responses to it.
        /// </summary>
        private sealed record Exchange(Byte[]                          UniqueIdentifier,
                                       Byte[]                          Request,
                                       Byte[]?                         First,
                                       Byte[]?                         Second,
                                       RawNtpV5Nts.VerifiedResponse?   Verified,
                                       String?                         Error);


        /// <summary>
        /// An NTS request of the session that asks for a response signed with the given key and
        /// reserves the given room after the request field - none for 0 - then the first response,
        /// verified as a client must, and whatever comes after it within <paramref name="Wait"/>.
        /// </summary>
        private static Exchange Ask(NornServerFixture                     Server,
                                    Session                               Session,
                                    UInt16                                KeyId,
                                    Int32                                 Room,
                                    Int32                                 Placeholders        = 0,
                                    IEnumerable<RawNtpV5ExtensionField>?  AfterAuthenticator  = null,
                                    RawNtpV5Packet?                       Request             = null,
                                    TimeSpan?                             Wait                = null)
        {

            var uniqueIdentifier  = RandomNumberGenerator.GetBytes(RawNtpV5Nts.MinimumUniqueIdentifierLength);
            var request           = RawNtpV5Nts.Request(Request ?? RawNtpV5SignedResponse.ClientRequest(KeyId, Room),
                                                        Aead,
                                                        Session.C2SKey,
                                                        Session.Cookies[0],
                                                        uniqueIdentifier,
                                                        Placeholders,
                                                        AfterAuthenticator: AfterAuthenticator);

            using var udp = new RawUdpSession("127.0.0.1", Server.NTPPort);

            var first   = udp.TryExchange(request);
            var second  = first is null ? null : udp.TryReceive(Wait ?? TimeSpan.FromSeconds(5));

            RawNtpV5Nts.VerifiedResponse? verified = null;
            String?                       error    = "the server did not answer";

            if (first is not null)
                RawNtpV5Nts.TryVerifyResponse(first, Aead, Session.S2CKey, uniqueIdentifier, out verified, out error);

            return new Exchange(uniqueIdentifier, request, first, second, verified, error);

        }


        /// <summary>
        /// The first response, verified, and as long as the request (draft § 10 step 5).
        /// </summary>
        private static RawNtpV5Nts.VerifiedResponse First(Exchange Exchange, String What)
        {

            Assert.That(Exchange.Verified, Is.Not.Null, $"{What}: {Exchange.Error}");
            Assert.That(Exchange.First!.Length, Is.EqualTo(Exchange.Request.Length), $"{What}: the first response is as long as the request");

            return Exchange.Verified!;

        }


        /// <summary>
        /// The announcement under the authenticator of the given response, and whether it says that
        /// a second response follows; null where there is none.
        /// </summary>
        private static (RawNtpV5ExtensionField Field, Boolean Scheduled)? AnnouncementOf(RawNtpV5Nts.VerifiedResponse Response)
        {

            var announcements = Response.Packet.ExtensionFields.
                                                Take(Response.AuthenticatorIndex).
                                                Where(field => field.Type == RawNtpV5SignedResponse.Announcement).
                                                ToArray();

            Assert.That(announcements, Has.Length.LessThanOrEqualTo(1), "more than one announcement");

            return announcements.Length == 1
                       ? (announcements[0], announcements[0].Data.Length >= 1 && announcements[0].Data[0] == 0x80)
                       : null;

        }


        /// <summary>
        /// The second response of the exchange, read against the first as the white paper lays it
        /// out, and its signature checked against the key it names.
        /// </summary>
        private static RawNtpV5SignedResponse.SecondResponse Second(Session Session, Exchange Exchange, RawNtpV5Nts.VerifiedResponse First, String What)
        {

            Assert.That(Exchange.Second, Is.Not.Null, $"{What}: no second response");

            var prefixLength = RawNtpV5SignedResponse.PrefixLength(First.Packet, First.AuthenticatorIndex);

            Assert.That(RawNtpV5SignedResponse.TryReadSecondResponse(Exchange.Second!, Exchange.First!, prefixLength, out var second, out var error),
                        Is.True,
                        $"{What}: {error}\n{Bytes.Dump(Exchange.Second!)}");

            var publicKey = Session.PublicKeys.FirstOrDefault(key => key.Id == second!.KeyId);

            Assert.Multiple(() => {
                Assert.That(Exchange.Second!.Length, Is.EqualTo(Exchange.Request.Length), $"{What}: the second response is as long as the request");
                Assert.That(publicKey,               Is.Not.Null,                         $"{What}: signed with key {second!.KeyId}, which the key exchange did not name");
            });

            Assert.That(publicKey!.Verify(second!.Prefix, second.Signature, out var verifyError), Is.True,
                        $"{What}: the signature of key {second.KeyId} over the octets before it: {verifyError}");

            return second;

        }

        #endregion


        #region The room (§ 2.3 "In NTPv5")

        /// <summary>
        /// The room of the white paper, against this suite's arithmetic: "8 octets plus two
        /// integers of the length of the curve's order, each with one octet more for the sign,
        /// rounded up to a multiple of 4: 80 octets for P-256, 112 for P-384 and 152 for P-521."
        /// </summary>
        [TestCase("secp256r1",  80)]
        [TestCase("secp384r1", 112)]
        [TestCase("secp521r1", 152)]
        public void TheRoom_IsThatOfTheWhitePaper(String EllipticCurve, Int32 Room)

            => Assert.That(RawNtpV5SignedResponse.Room(EllipticCurve), Is.EqualTo(Room));

        #endregion

        #region The public keys (§ 2.3 "Public Keys")

        /// <summary>
        /// "In its NTS-KE request the client asks for the public keys of the server. The NTS-KE
        /// response then carries one record per key", with its id, the key, its curve and its
        /// signature algorithm. A key exchange that agreed to NTPv5 names them as one of NTPv4 does,
        /// and one that did not ask names none.
        /// </summary>
        [Test]
        public async Task AKeyExchangeForNTPv5_NamesThePublicKeys_WhereAskedFor()
        {

            await using var server = await Server(Key(1, "secp256r1"), Key(2, "secp384r1"));

            var asked     = await KeyExchange(server);
            var notAsked  = await KeyExchange(server, AskForPublicKeys: false);

            Assert.Multiple(() => {

                Assert.That(asked.PublicKeys.Select(key => key.Id), Is.EquivalentTo(new UInt16[] { 1, 2 }), "the ids of the keys");

                Assert.That(asked.PublicKey(1).EllipticCurve,       Is.EqualTo("secp256r1"));
                Assert.That(asked.PublicKey(1).SignatureAlgorithm,  Is.EqualTo("SHA-256withECDSA"));
                Assert.That(asked.PublicKey(1).Point.Length,        Is.EqualTo(1 + 2 * 32), "an uncompressed point of P-256");

                Assert.That(asked.PublicKey(2).EllipticCurve,       Is.EqualTo("secp384r1"));
                Assert.That(asked.PublicKey(2).SignatureAlgorithm,  Is.EqualTo("SHA-384withECDSA"));
                Assert.That(asked.PublicKey(2).Point.Length,        Is.EqualTo(1 + 2 * 48), "an uncompressed point of P-384");

                Assert.That(notAsked.PublicKeys,                    Is.Empty, "public keys nobody asked for");

            });

        }

        #endregion

        #region The second response (§ 2.3 "In NTPv5")

        /// <summary>
        /// The whole of it, for a key on each of the three curves and the room the white paper gives
        /// for it. The first response is the measurement: authenticated, as long as the request, the
        /// announcement that a second follows in place of the request field and under the
        /// authenticator, as long as the request field was, no signature, and the room after the
        /// authenticator as Padding. The second response is the first up to the end of its
        /// authenticator, then the signature field, then Padding up to the length of the request,
        /// and the signature is the named key's over the octets before the signature field.
        /// </summary>
        [TestCase("secp256r1",  80, TestName = "ASignedResponse_FollowsTheFirst_AndVerifies_P256")]
        [TestCase("secp384r1", 112, TestName = "ASignedResponse_FollowsTheFirst_AndVerifies_P384")]
        [TestCase("secp521r1", 152, TestName = "ASignedResponse_FollowsTheFirst_AndVerifies_P521")]
        public async Task ASignedResponse_FollowsTheFirst_AndVerifies(String EllipticCurve, Int32 Room)
        {

            await using var server = await Server(Key(7, EllipticCurve));

            var session       = await KeyExchange(server);
            var exchange      = Ask(server, session, 7, Room);
            var first         = First(exchange, EllipticCurve);
            var announcement  = AnnouncementOf(first);
            var fields        = first.Packet.ExtensionFields;
            var afterwards    = fields.Skip(first.AuthenticatorIndex + 1).ToArray();
            var second        = Second(session, exchange, first, EllipticCurve);

            Assert.Multiple(() => {

                Assert.That(announcement,                    Is.Not.Null,                       "no announcement under the authenticator");
                Assert.That(announcement?.Scheduled,         Is.True,                           "the announcement does not say that a second response follows");
                Assert.That(announcement?.Field.Data,        Is.EqualTo(new Byte[] { 0x80, 0, 0, 0 }), "the announcement: 0x80, then three octets of zero");
                Assert.That(announcement?.Field.Length,      Is.EqualTo(RawNtpV5SignedResponse.RequestField(7).Length), "as long as the request field was");

                Assert.That(fields.Select(field => field.Type), Has.No.Member(RawNtpV5SignedResponse.Signature), "the first response is signed");
                Assert.That(fields.Select(field => field.Type), Has.No.Member(RawNtpV5SignedResponse.Request),   "the request field is echoed");

                Assert.That(afterwards.Select(field => field.Type), Is.EqualTo(new[] { RawNtpV5Draft.Padding }), "after the authenticator: the room as Padding, nothing else");
                Assert.That(afterwards.FirstOrDefault()?.Length,    Is.EqualTo(Room),                             "the room the request reserved");

                Assert.That(second.KeyId,                    Is.EqualTo((UInt16) 7),            "the key that was asked for");
                Assert.That(second.SignatureFieldLength,     Is.LessThanOrEqualTo(Room),        "the signature field fits the room");

            });

        }


        /// <summary>
        /// The signature is over what the authenticator of the first response covers and the
        /// authenticator itself, and nothing else: the same octets, with a byte of the transmit
        /// timestamp changed, do not verify. The control for the test above, which would pass as
        /// well for a server that signed anything at all.
        /// </summary>
        [Test]
        public async Task TheSignature_IsOverTheFirstResponse_AndNothingElse()
        {

            await using var server = await Server(Key(1));

            var session   = await KeyExchange(server);
            var exchange  = Ask(server, session, 1, 80);
            var first     = First(exchange, "the request");
            var second    = Second(session, exchange, first, "the request");
            var changed   = second.Prefix.ToArray();

            changed[RawNtpV5Draft.HeaderLength - 1] ^= 0x01;

            Assert.That(session.PublicKey(1).Verify(changed, second.Signature, out _), Is.False,
                        "the signature verifies over a response with another transmit timestamp");

        }


        /// <summary>
        /// "A Correction (section 7.7 of the draft), which devices on the way change, is in the
        /// first response only. The second response is no measurement." The first ends with the
        /// Correction after the room; the second ends with Padding.
        /// </summary>
        [Test]
        public async Task ACorrection_IsInTheFirstResponseOnly()
        {

            await using var server = await Server(Key(1));

            var session   = await KeyExchange(server);
            var exchange  = Ask(server, session, 1, 80, AfterAuthenticator: [ RawNtpV5Fields.Correction(DelayCorrection: 4242, DelayPathId: 7) ]);
            var first     = First(exchange, "a request with a Correction");
            var second    = Second(session, exchange, first, "a request with a Correction");

            Assert.Multiple(() => {

                Assert.That(first.Packet.ExtensionFields.Skip(first.AuthenticatorIndex + 1).Select(field => field.Type),
                            Is.EqualTo(new[] { RawNtpV5Draft.Padding, RawNtpV5Draft.Correction }),
                            "after the authenticator of the first: the room, then the Correction");

                Assert.That(RawNtpV5Packet.TryRead(exchange.Second!, out var packet, out var error), Is.True, error);
                Assert.That(packet!.ExtensionFields.Select(field => field.Type), Has.No.Member(RawNtpV5Draft.Correction),
                            "a Correction in the second response");
                Assert.That(second.PaddingLength, Is.Positive, "the second ends with Padding where the first has its room and Correction");

            });

        }

        #endregion

        #region Which key (§ 2.3 "Request and Second Response", "Several Keys and Their Rotation")

        /// <summary>
        /// "A server signs with the key that was asked for, as long as it has that key and the key
        /// is valid": of two valid keys either, by its id - also the one that is not the newest.
        /// </summary>
        [TestCase((UInt16) 1)]
        [TestCase((UInt16) 2)]
        public async Task AKeyAskedForByItsId_IsTheKeyItIsSignedWith(UInt16 KeyId)
        {

            var now = DateTimeOffset.UtcNow;

            await using var server = await Server(Key(1, NotBefore: now.AddDays(-2)),
                                                  Key(2, NotBefore: now.AddDays(-1)));

            var session   = await KeyExchange(server);
            var exchange  = Ask(server, session, KeyId, 80);

            Assert.That(Second(session, exchange, First(exchange, $"key {KeyId}"), $"key {KeyId}").KeyId, Is.EqualTo(KeyId));

        }


        /// <summary>
        /// "Asked for no key in particular, it signs with the valid key whose notBefore is the
        /// latest", and the key exchange names "all keys that are valid, and those that become valid
        /// within a lead time. A key that is past its notAfter is no longer named." Keys 1 and 2 are
        /// valid, 2 the later; 3 becomes valid within the lead time; 4 is past its last day.
        /// </summary>
        [Test]
        public async Task AnyKey_IsTheValidKeyWhoseNotBeforeIsTheLatest()
        {

            var now = DateTimeOffset.UtcNow;

            await using var server = await Server(Key(1, NotBefore: now.AddDays(-2)),
                                                  Key(2, NotBefore: now.AddDays(-1)),
                                                  Key(3, NotBefore: now.AddHours(1)),
                                                  Key(4, NotBefore: now.AddDays(-3), NotAfter: now.AddHours(-1)));

            var session   = await KeyExchange(server);
            var exchange  = Ask(server, session, RawNtpV5SignedResponse.AnyKey, 80);
            var second    = Second(session, exchange, First(exchange, "any key"), "any key");

            Assert.Multiple(() => {
                Assert.That(session.PublicKeys.Select(key => key.Id), Is.EquivalentTo(new UInt16[] { 1, 2, 3 }), "the keys named");
                Assert.That(second.KeyId,                              Is.EqualTo((UInt16) 2),                   "the key signed with");
            });

        }


        /// <summary>
        /// "... and otherwise does not sign at all. It does not sign with another key in its
        /// place." A key that is not valid yet, one past its last day, and one the server does not
        /// have: the announcement says that no second response follows, and none does.
        /// </summary>
        [TestCase((UInt16) 3, TestName = "AKeyNotValidYet_IsNotSignedWith")]
        [TestCase((UInt16) 4, TestName = "AKeyPastItsLastDay_IsNotSignedWith")]
        [TestCase((UInt16) 9, TestName = "AKeyTheServerDoesNotHave_IsNotSignedWith")]
        public async Task AKeyThatIsNotValid_IsNotSignedWith(UInt16 KeyId)
        {

            var now = DateTimeOffset.UtcNow;

            await using var server = await Server(Key(1),
                                                  Key(3, NotBefore: now.AddHours(1)),
                                                  Key(4, NotBefore: now.AddDays(-3), NotAfter: now.AddHours(-1)));

            var session   = await KeyExchange(server);
            var exchange  = Ask(server, session, KeyId, 80, Wait: Silence);

            Assert.Multiple(() => {
                Assert.That(AnnouncementOf(First(exchange, $"key {KeyId}"))?.Scheduled, Is.False, "an announcement that no second response follows");
                Assert.That(exchange.Second,                                            Is.Null,  "a second response");
            });

        }

        #endregion

        #region When the server does not sign (§ 2.3 "In NTPv5")

        /// <summary>
        /// "A server that has no valid key to sign with ... answers with the announcement that no
        /// second response follows, as long as the request field was."
        /// </summary>
        [Test]
        public async Task AServerWithoutAKey_AnnouncesThatNoneFollows()
        {

            await using var server = await Server();

            var session      = await KeyExchange(server);
            var exchange     = Ask(server, session, RawNtpV5SignedResponse.AnyKey, 152, Wait: Silence);
            var announcement = AnnouncementOf(First(exchange, "a server without a key"));

            Assert.Multiple(() => {
                Assert.That(session.PublicKeys,             Is.Empty,                                  "public keys of a server that has none");
                Assert.That(announcement?.Field.Data,       Is.EqualTo(new Byte[] { 0, 0, 0, 0 }),      "the announcement that none follows");
                Assert.That(exchange.Second,                Is.Null,                                   "a second response");
            });

        }


        /// <summary>
        /// "... or finds less room in the request than the signature needs": no room at all, four
        /// octets too little, and the room for P-256 asked of a key on P-521. The response is the
        /// measurement all the same, and no second response follows.
        /// </summary>
        [TestCase("secp256r1",   0, TestName = "NoRoom_IsNoSignature")]
        [TestCase("secp256r1",  76, TestName = "FourOctetsTooLittle_IsNoSignature_P256")]
        [TestCase("secp521r1", 148, TestName = "FourOctetsTooLittle_IsNoSignature_P521")]
        [TestCase("secp521r1",  80, TestName = "TheRoomOfP256_IsTooLittleForAKeyOfP521")]
        public async Task TooLittleRoom_IsNoSignature(String EllipticCurve, Int32 Room)
        {

            await using var server = await Server(Key(1, EllipticCurve));

            var session   = await KeyExchange(server);
            var exchange  = Ask(server, session, 1, Room, Wait: Silence);
            var first     = First(exchange, $"{Room} octets for {EllipticCurve}");

            Assert.Multiple(() => {
                Assert.That(AnnouncementOf(first)?.Scheduled, Is.False, "an announcement that no second response follows");
                Assert.That(exchange.Second,                  Is.Null,  "a second response");
                Assert.That(first.Packet.ExtensionFields.Skip(first.AuthenticatorIndex + 1), Is.Empty,
                            "a field after the authenticator of a response no signature follows");
            });

        }


        /// <summary>
        /// "It keeps the room for its cookies rather than for a signature": a request with a
        /// placeholder and no room gets the cookie for the one spent and one for the placeholder, and
        /// no signature; the same with the room gets both cookies and the signature.
        /// </summary>
        [TestCase(  0, false, TestName = "APlaceholderWithoutRoom_GetsItsCookie_AndNoSignature")]
        [TestCase( 80, true,  TestName = "APlaceholderWithRoom_GetsItsCookie_AndTheSignature")]
        public async Task TheCookies_ComeBeforeTheSignature(Int32 Room, Boolean Signed)
        {

            await using var server = await Server(Key(1));

            var session   = await KeyExchange(server);
            var exchange  = Ask(server, session, 1, Room, Placeholders: 1, Wait: Signed ? null : Silence);
            var first     = First(exchange, $"a placeholder and {Room} octets of room");

            Assert.Multiple(() => {
                Assert.That(first.Cookies,                     Has.Count.EqualTo(2),   "a cookie for the one spent and one for the placeholder");
                Assert.That(AnnouncementOf(first)?.Scheduled,  Is.EqualTo(Signed),     "the announcement");
                Assert.That(exchange.Second is not null,       Is.EqualTo(Signed),     "a second response");
            });

            if (Signed)
                Second(session, exchange, first, "a placeholder and the room");

        }


        /// <summary>
        /// "In its NTS-protected NTP request the client asks": a request field after the
        /// authenticator could have been added by anyone on the way, and is not answered - no
        /// announcement, no second response - although the room is there.
        /// </summary>
        [Test]
        public async Task ARequestFieldAfterTheAuthenticator_IsNotAnswered()
        {

            await using var server = await Server(Key(1));

            var session   = await KeyExchange(server);
            var request   = RawNtpV5Packet.ClientRequest();

            request.ExtensionFields.Add(RawNtpV5SignedResponse.RoomField(80));

            var exchange  = Ask(server, session, 1, 80,
                                Request:             request,
                                AfterAuthenticator:  [ RawNtpV5SignedResponse.RequestField(1) ],
                                Wait:                Silence);

            var first     = First(exchange, "a request field after the authenticator");

            Assert.Multiple(() => {
                Assert.That(first.Packet.ExtensionFields.Select(field => field.Type), Has.No.Member(RawNtpV5SignedResponse.Announcement), "an announcement");
                Assert.That(exchange.Second,                                          Is.Null,                                            "a second response");
            });

        }


        /// <summary>
        /// And a request without NTS: it has no key exchange whose public keys a signature could be
        /// checked against. Norn answers it as any plain request, without an announcement that a
        /// second response follows, and sends none.
        /// </summary>
        [Test]
        public async Task APlainRequest_GetsNoSignedResponse()
        {

            await using var server = await Server(Key(1));

            var request = RawNtpV5SignedResponse.ClientRequest(1, 80).Write();

            using var udp = new RawUdpSession("127.0.0.1", server.NTPPort);

            var first   = udp.TryExchange(request);
            var second  = first is null ? null : udp.TryReceive(Silence);

            Assert.That(first, Is.Not.Null, "the plain request was not answered");
            Assert.That(RawNtpV5Packet.TryRead(first!, out var response, out var error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(response!.ExtensionFields.Any(field => field.Type == RawNtpV5SignedResponse.Announcement && field.Data.FirstOrDefault() == 0x80),
                            Is.False,
                            "an announcement that a second response follows");
                Assert.That(second, Is.Null, "a second response");
            });

        }

        #endregion

    }

}
