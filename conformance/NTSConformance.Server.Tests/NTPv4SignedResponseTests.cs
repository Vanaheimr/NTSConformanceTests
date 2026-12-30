using System.Security.Cryptography;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.Fixtures;
using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtpV5;
using NTSConformance.Core.RawNtsKe;

using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Norn.NTS;

namespace NTSConformance.Server.Tests
{

    /// <summary>
    /// Signed responses in NTPv4 on Norn's server, as the white paper "Secure Time
    /// Synchronization" § 2.3 specifies them: the public keys in the key exchange, the request, the
    /// announcement, and the second response that repeats the first and carries the signature over
    /// it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Nothing on the side of the client goes through Norn: the key exchange runs over SSH with the
    /// Transported Secret, so that the keys are derived here, the requests are written and the
    /// responses read by this suite's codec, and every signature is checked with .NET's ECDSA
    /// against the public key the key exchange named - not with BouncyCastle, which Norn signs with.
    /// </para>
    /// <para>
    /// The white paper gives the framing of the three fields in NTPv5 alone; in NTPv4 they are laid
    /// out as Norn lays them out (see <see cref="RawNtpSignedResponse"/>), and these tests hold the
    /// server to what § 2.3 says of them, not to their lengths.
    /// </para>
    /// </remarks>
    [TestFixture]
    [Category(TestCategories.Loopback)]
    public class NTPv4SignedResponseTests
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

            => NornServerFixture.StartAsync(sshClientKey:  ClientKey,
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
        /// A key exchange over SSH that agrees to NTPv4, with the Transported Secret, the keys
        /// derived here, and - where <paramref name="AskForPublicKeys"/> - the server's public keys.
        /// </summary>
        private static async Task<Session> KeyExchange(NornServerFixture  Server,
                                                       Boolean            AskForPublicKeys = true)
        {

            await using var ssh = await Server.ConnectSshAsync(ClientKey);

            var exchange = await RawNtsKeOverSsh.ExchangeAsync(
                                     ssh,
                                     RawNtsKeCodec.Encode([
                                         RawNtsKeRecord.NextProtocolNegotiation(RawNtsKeNextProtocols.Ntpv4),
                                         RawNtsKeRecord.AeadAlgorithmNegotiation(Aead),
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

            var data     = keyBinding!.Body[2..];
            var context  = RawSshKeyBinding.ContextProtocolOf(RawNtsKeNextProtocols.Ntpv4);

            return new Session(RawSshKeyBinding.TransportedSecretKey(data, Aead, RawSshKeyBinding.C2S, 32, context),
                               RawSshKeyBinding.TransportedSecretKey(data, Aead, RawSshKeyBinding.S2C, 32, context),
                               cookies,
                               publicKeys);

        }


        /// <summary>
        /// The first response, read and verified as a client must: its Unique Identifier echoed, its
        /// authenticator verified under the S2C key, and the fields the authenticator covers, the
        /// cookies it carries encrypted, and what comes after it.
        /// </summary>
        private sealed record FirstResponse(RawNtpPacket                       Packet,
                                            IReadOnlyList<RawExtensionField>   Authenticated,
                                            IReadOnlyList<RawExtensionField>   Encrypted,
                                            IReadOnlyList<RawExtensionField>   AfterAuthenticator)
        {

            /// <summary>
            /// The announcement the authenticator covers, and whether it says that a second
            /// response follows; null where there is none.
            /// </summary>
            public (RawExtensionField Field, Boolean Scheduled)? Announcement
            {
                get
                {

                    var announcements = Authenticated.Where(candidate => candidate.FieldType == RawNtpSignedResponse.Announcement).ToArray();

                    Assert.That(announcements, Has.Length.LessThanOrEqualTo(1), "more than one announcement");

                    return announcements.Length == 1
                               ? (announcements[0], RawNtpSignedResponse.IsScheduled(announcements[0]))
                               : null;

                }
            }

            public Int32 Cookies
                => Encrypted.Count(candidate => candidate.FieldType == RawExtensionFieldTypes.NTSCookie);

        }


        /// <summary>
        /// One exchange of a request and the one or two responses to it.
        /// </summary>
        private sealed record Exchange(Byte[]   UniqueIdentifier,
                                       Byte[]?  First,
                                       Byte[]?  Second);


        /// <summary>
        /// An NTS request of the session that asks for a response signed with the given key - or
        /// for none, for null - with the request field under the authenticator, or after it where
        /// <paramref name="AfterAuthenticator"/>; then the first response and whatever comes after
        /// it within <paramref name="Wait"/>.
        /// </summary>
        private static Exchange Ask(NornServerFixture  Server,
                                    Session            Session,
                                    UInt16?            KeyId,
                                    Int32              Placeholders        = 0,
                                    Boolean            AfterAuthenticator  = false,
                                    Byte[]?            C2SKey              = null,
                                    TimeSpan?          Wait                = null)
        {

            var uniqueIdentifier  = RandomNumberGenerator.GetBytes(RawNtsExtensionFields.DefaultUniqueIdentifierLength);
            var request           = RawNtpPacket.ClientRequest();

            request.ExtensionFields.Add(RawNtsExtensionFields.UniqueIdentifier(uniqueIdentifier));
            request.ExtensionFields.Add(RawNtsExtensionFields.NtsCookie(Session.Cookies[0]));

            for (var i = 0; i < Placeholders; i++)
                request.ExtensionFields.Add(RawNtsExtensionFields.NtsCookiePlaceholder(Session.Cookies[0].Length));

            if (KeyId is UInt16 keyId && !AfterAuthenticator)
                request.ExtensionFields.Add(RawNtpSignedResponse.RequestField(keyId));

            RawNtsExtensionFields.AppendAuthenticator(request, C2SKey ?? Session.C2SKey);

            if (KeyId is UInt16 keyIdAfter && AfterAuthenticator)
                request.ExtensionFields.Add(RawNtpSignedResponse.RequestField(keyIdAfter, Last: true));

            using var udp = new RawUdpSession("127.0.0.1", Server.NTPPort);

            var first   = udp.TryExchange(RawNtpWriter.Write(request));
            var second  = first is null ? null : udp.TryReceive(Wait ?? TimeSpan.FromSeconds(5));

            return new Exchange(uniqueIdentifier, first, second);

        }


        /// <summary>
        /// The first response of the exchange, verified as a client must.
        /// </summary>
        private static FirstResponse First(Session Session, Exchange Exchange, String What)
        {

            Assert.That(Exchange.First, Is.Not.Null, $"{What}: the server did not answer");

            Assert.That(RawNtpReader.TryRead(Exchange.First!, out var packet, out var readError, RawNtpReadOptions.Strict), Is.True,
                        $"{What}: the first response does not read: {readError}\n{Bytes.Dump(Exchange.First!)}");

            Assert.That(packet!.UniqueIdentifier, Is.EqualTo(Exchange.UniqueIdentifier), $"{What}: the Unique Identifier of the request");

            Assert.That(RawNtsExtensionFields.TryVerifyAuthenticator(packet, Session.S2CKey, out var encrypted, out var error), Is.True,
                        $"{What}: the authenticator of the first response: {error}");

            var fields         = packet.ExtensionFields;
            var authenticator  = fields.FindIndex(field => field.FieldType == RawExtensionFieldTypes.NTSAuthenticatorAndEncrypted);

            return new FirstResponse(packet,
                                     fields.Take(authenticator).ToArray(),
                                     encrypted!,
                                     fields.Skip(authenticator + 1).ToArray());

        }


        /// <summary>
        /// The second response of the exchange, read against the first, and its signature checked
        /// with .NET against the key it names.
        /// </summary>
        private static RawNtpSignedResponse.SecondResponse Second(Session Session, Exchange Exchange, String What)
        {

            Assert.That(Exchange.Second, Is.Not.Null, $"{What}: no second response");

            Assert.That(RawNtpSignedResponse.TryReadSecondResponse(Exchange.Second!, Exchange.First!, out var second, out var error),
                        Is.True,
                        $"{What}: {error}\n{Bytes.Dump(Exchange.Second!)}");

            var publicKey = Session.PublicKeys.FirstOrDefault(key => key.Id == second!.KeyId);

            Assert.That(publicKey, Is.Not.Null, $"{What}: signed with key {second!.KeyId}, which the key exchange did not name");

            Assert.That(publicKey!.Verify(Exchange.First, second.Signature, out var verifyError), Is.True,
                        $"{What}: the signature of key {second.KeyId} over the first response: {verifyError}");

            return second;

        }


        /// <summary>
        /// That the server signed nothing for this exchange: no announcement that a second
        /// response follows, and no second response.
        /// </summary>
        private static void NotSigned(FirstResponse First, Exchange Exchange)

            => Assert.Multiple(() => {
                   Assert.That(First.Announcement?.Scheduled ?? false, Is.False, "an announcement that a second response follows");
                   Assert.That(First.Packet.ExtensionFields.Select(field => field.FieldType), Has.No.Member(RawNtpSignedResponse.Signature), "a signature in the first response");
                   Assert.That(Exchange.Second, Is.Null, "a second response");
               });

        #endregion


        #region The public keys (§ 2.3 "Public Keys")

        /// <summary>
        /// "In its NTS-KE request the client asks for the public keys of the server. The NTS-KE
        /// response then carries one record per key", with its id, the key, its curve and its
        /// signature algorithm - and one that did not ask is named none.
        /// </summary>
        [Test]
        public async Task AKeyExchangeForNTPv4_NamesThePublicKeys_WhereAskedFor()
        {

            await using var server = await Server(Key(1, "secp256r1"), Key(2, "secp521r1"));

            var asked     = await KeyExchange(server);
            var notAsked  = await KeyExchange(server, AskForPublicKeys: false);

            Assert.Multiple(() => {

                Assert.That(asked.PublicKeys.Select(key => key.Id), Is.EquivalentTo(new UInt16[] { 1, 2 }), "the ids of the keys");

                Assert.That(asked.PublicKey(1).EllipticCurve,       Is.EqualTo("secp256r1"));
                Assert.That(asked.PublicKey(1).Point.Length,        Is.EqualTo(1 + 2 * 32), "an uncompressed point of P-256");

                Assert.That(asked.PublicKey(2).EllipticCurve,       Is.EqualTo("secp521r1"));
                Assert.That(asked.PublicKey(2).Point.Length,        Is.EqualTo(1 + 2 * 66), "an uncompressed point of P-521");

                Assert.That(notAsked.PublicKeys,                    Is.Empty, "public keys nobody asked for");

            });

        }

        #endregion

        #region The second response (§ 2.3 "Request and Second Response")

        /// <summary>
        /// The whole of it, for a key on each of the three curves. "The server answers as it would
        /// have answered anyway, and adds the authenticated announcement that a second response
        /// follows. This first response is the time measurement" - and is not signed: "A server
        /// never signs the first response". "The second response repeats the first and carries the
        /// signature over it": the first, octet for octet, then the signature field of the key that
        /// was asked for, and the signature that key's over the whole first response.
        /// </summary>
        [TestCase("secp256r1", TestName = "ASignedResponse_FollowsTheFirst_AndVerifies_P256")]
        [TestCase("secp384r1", TestName = "ASignedResponse_FollowsTheFirst_AndVerifies_P384")]
        [TestCase("secp521r1", TestName = "ASignedResponse_FollowsTheFirst_AndVerifies_P521")]
        public async Task ASignedResponse_FollowsTheFirst_AndVerifies(String EllipticCurve)
        {

            await using var server = await Server(Key(7, EllipticCurve));

            var session   = await KeyExchange(server);
            var exchange  = Ask(server, session, 7);
            var first     = First(session, exchange, EllipticCurve);
            var second    = Second(session, exchange, EllipticCurve);
            var types     = first.Packet.ExtensionFields.Select(field => field.FieldType).ToArray();

            Assert.Multiple(() => {

                Assert.That(first.Announcement,             Is.Not.Null,  "no announcement under the authenticator");
                Assert.That(first.Announcement?.Scheduled,  Is.True,      "the announcement does not say that a second response follows");
                Assert.That(first.Announcement?.Field.Value.Skip(1), Is.All.EqualTo((Byte) 0), "the announcement: 0x80, then zeros");

                Assert.That(types, Has.No.Member(RawNtpSignedResponse.Signature), "the first response is signed");
                Assert.That(types, Has.No.Member(RawNtpSignedResponse.Request),   "the request field is echoed");
                Assert.That(first.AfterAuthenticator, Is.Empty,                   "a field after the authenticator of the first response");

                Assert.That(second.KeyId, Is.EqualTo((UInt16) 7), "the key that was asked for");

            });

        }


        /// <summary>
        /// The signature is over the first response and nothing else: the same octets, with a byte
        /// of the transmit timestamp changed, do not verify. The control for the test above, which
        /// would pass as well for a server that signed anything at all.
        /// </summary>
        [Test]
        public async Task TheSignature_IsOverTheFirstResponse_AndNothingElse()
        {

            await using var server = await Server(Key(1));

            var session   = await KeyExchange(server);
            var exchange  = Ask(server, session, 1);
            var second    = Second(session, exchange, "the request");
            var changed   = exchange.First!.ToArray();

            changed[RawNtpPacket.HeaderLength - 1] ^= 0x01;

            Assert.That(session.PublicKey(1).Verify(changed, second.Signature, out _), Is.False,
                        "the signature verifies over a response with another transmit timestamp");

        }


        /// <summary>
        /// The first response answers the placeholders "as it would have answered anyway": a cookie
        /// for the one spent and one for each placeholder. The second repeats them, and so carries
        /// no other cookies than the first.
        /// </summary>
        [Test]
        public async Task ThePlaceholders_AreAnswered_AsWithoutASignature()
        {

            await using var server = await Server(Key(1));

            var session   = await KeyExchange(server);
            var exchange  = Ask(server, session, 1, Placeholders: 2);
            var first     = First(session, exchange, "two placeholders");

            Assert.That(first.Cookies, Is.EqualTo(3), "a cookie for the one spent and one for each placeholder");

            Second(session, exchange, "two placeholders");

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
            var exchange  = Ask(server, session, KeyId);

            First(session, exchange, $"key {KeyId}");

            Assert.That(Second(session, exchange, $"key {KeyId}").KeyId, Is.EqualTo(KeyId));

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
            var exchange  = Ask(server, session, RawNtpSignedResponse.AnyKey);

            First(session, exchange, "any key");

            var second    = Second(session, exchange, "any key");

            Assert.Multiple(() => {
                Assert.That(session.PublicKeys.Select(key => key.Id), Is.EquivalentTo(new UInt16[] { 1, 2, 3 }), "the keys named");
                Assert.That(second.KeyId,                              Is.EqualTo((UInt16) 2),                   "the key signed with");
            });

        }


        /// <summary>
        /// "... and otherwise does not sign at all. It does not sign with another key in its
        /// place." A key that is not valid yet, one past its last day, and one the server does not
        /// have: the response is the measurement all the same, no announcement says that a second
        /// response follows, and none does.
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
            var exchange  = Ask(server, session, KeyId, Wait: Silence);

            NotSigned(First(session, exchange, $"key {KeyId}"), exchange);

        }

        #endregion

        #region When the server does not sign

        /// <summary>
        /// "A server signs ... as long as it has that key": a server without any key answers the
        /// request as any other, and names no key in the key exchange.
        /// </summary>
        [Test]
        public async Task AServerWithoutAKey_SendsNoSecondResponse()
        {

            await using var server = await Server();

            var session   = await KeyExchange(server);
            var exchange  = Ask(server, session, RawNtpSignedResponse.AnyKey, Wait: Silence);

            Assert.That(session.PublicKeys, Is.Empty, "public keys of a server that has none");

            NotSigned(First(session, exchange, "a server without a key"), exchange);

        }


        /// <summary>
        /// "In its NTS-protected NTP request the client asks": a request field after the
        /// authenticator could have been added by anyone on the way, and is not answered. Were it,
        /// anyone on the path could have a server send twice to a client of their choosing.
        /// </summary>
        [Test]
        public async Task ARequestFieldAfterTheAuthenticator_IsNotAnswered()
        {

            await using var server = await Server(Key(1));

            var session   = await KeyExchange(server);
            var exchange  = Ask(server, session, 1, AfterAuthenticator: true, Wait: Silence);
            var first     = First(session, exchange, "a request field after the authenticator");

            Assert.Multiple(() => {
                Assert.That(first.Announcement, Is.Null,  "an announcement");
                Assert.That(exchange.Second,    Is.Null,  "a second response");
            });

        }


        /// <summary>
        /// A request whose authenticator does not verify - under a C2S key that is not the
        /// session's - is no request of the client's, and its request field is no more than one
        /// after the authenticator: whatever the server answers, it signs nothing and sends no
        /// second response. Signing, it would sign for anyone with a stolen cookie and none of the
        /// keys.
        /// </summary>
        [Test]
        public async Task ARequestThatDoesNotAuthenticate_GetsNoSignedResponse()
        {

            await using var server = await Server(Key(1));

            var session   = await KeyExchange(server);
            var exchange  = Ask(server, session, 1, C2SKey: RandomNumberGenerator.GetBytes(32), Wait: Silence);

            Assert.Multiple(() => {

                Assert.That(exchange.Second, Is.Null, "a second response");

                if (exchange.First is not null)
                {

                    Assert.That(RawNtpReader.TryRead(exchange.First, out var packet, out var error, RawNtpReadOptions.Lenient), Is.True, error);

                    Assert.That(packet!.ExtensionFields.Select(field => field.FieldType), Has.No.Member(RawNtpSignedResponse.Signature),
                                "a signature in the answer to a request that does not authenticate");
                    Assert.That(packet!.ExtensionFields.Any(field => field.FieldType == RawNtpSignedResponse.Announcement && RawNtpSignedResponse.IsScheduled(field)),
                                Is.False,
                                "an announcement in the answer to a request that does not authenticate");

                }

            });

        }


        /// <summary>
        /// And a request without NTS: it has no key exchange whose public keys a signature could be
        /// checked against. It is answered as any plain request, without an announcement, and no
        /// second response follows.
        /// </summary>
        [Test]
        public async Task APlainRequest_GetsNoSignedResponse()
        {

            await using var server = await Server(Key(1));

            var request = RawNtpPacket.ClientRequest().WithExtensionField(RawNtpSignedResponse.RequestField(1, Last: true));

            using var udp = new RawUdpSession("127.0.0.1", server.NTPPort);

            var first   = udp.TryExchange(RawNtpWriter.Write(request));
            var second  = first is null ? null : udp.TryReceive(Silence);

            Assert.That(first, Is.Not.Null, "the plain request was not answered");
            Assert.That(RawNtpReader.TryRead(first!, out var response, out var error, RawNtpReadOptions.Lenient), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(response!.ExtensionFields.Any(field => field.FieldType == RawNtpSignedResponse.Announcement && RawNtpSignedResponse.IsScheduled(field)),
                            Is.False,
                            "an announcement that a second response follows");
                Assert.That(second, Is.Null, "a second response");
            });

        }

        #endregion

    }

}
