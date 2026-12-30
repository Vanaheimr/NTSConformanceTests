using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtpV5;
using NTSConformance.Core.RawNtsKe;

namespace NTSConformance.Core.Evil
{

    /// <summary>
    /// Who could play a trick, which decides what a client can do about it.
    /// </summary>
    public enum EvilAttacker
    {

        /// <summary>
        /// Nobody: the control.
        /// </summary>
        None,

        /// <summary>
        /// Somebody between client and server, who reads and changes what passes, and has no keys.
        /// Against this one NTS is made.
        /// </summary>
        OnPath,

        /// <summary>
        /// The server itself, which has the keys: everything it says is authentic, true or not.
        /// </summary>
        TheServer

    }


    /// <summary>
    /// What a client has to make of a trick.
    /// </summary>
    public enum EvilVerdict
    {

        /// <summary>
        /// Nothing is wrong with the time: the client measures it.
        /// </summary>
        Believe,

        /// <summary>
        /// A specification has the client refuse it.
        /// </summary>
        MustRefuse,

        /// <summary>
        /// No specification requires it, but one recommends it or its example code does it, or the
        /// answer contradicts itself: a client that looks can tell.
        /// </summary>
        ShouldRefuse,

        /// <summary>
        /// The true time is among what the client receives. It takes that, or nothing.
        /// </summary>
        TrueTimeOrNothing,

        /// <summary>
        /// The client cannot tell from this server alone. Only others can: RFC 5905 § 11.2.
        /// </summary>
        CannotTell

    }


    /// <summary>
    /// Which certificate the key exchange presents.
    /// </summary>
    public enum EvilCertificate
    {

        /// <summary>
        /// A valid one for the server's names, under the trust anchor the client was given.
        /// </summary>
        Valid,

        /// <summary>
        /// The right names, under an authority the client was not given.
        /// </summary>
        Foreign,

        /// <summary>
        /// The right names and the right authority, and it ended yesterday.
        /// </summary>
        Expired,

        /// <summary>
        /// The right authority, for somebody else's name.
        /// </summary>
        AnotherName

    }


    /// <summary>
    /// One way of an <see cref="EvilTimeServer"/> to deceive its clients.
    /// </summary>
    /// <param name="Name">Its name, as the command line takes it.</param>
    /// <param name="Attacker">Who could do it.</param>
    /// <param name="Verdict">What a client has to make of it.</param>
    /// <param name="Reference">Where that is written.</param>
    /// <param name="Description">What the server does.</param>
    public sealed record EvilTrick(String        Name,
                                   EvilAttacker  Attacker,
                                   EvilVerdict   Verdict,
                                   String        Reference,
                                   String        Description)
    {

        /// <summary>
        /// What a time request is answered with; by default the truth.
        /// </summary>
        /// <remarks>
        /// Null for a trick that NTPv4 has not: such a server leaves an NTPv4 request unanswered, and
        /// agrees to no NTPv4 in the key exchange.
        /// </remarks>
        public Func<EvilExchange, IEnumerable<ScriptedDatagram>>?                  Answer       { get; init; }
            = exchange => [ new ScriptedDatagram(exchange.Write(exchange.Truth())) ];

        /// <summary>
        /// What an NTPv5 request is answered with, of draft-ietf-ntp-ntpv5-10; null for a trick that
        /// NTPv5 has not.
        /// </summary>
        public Func<EvilExchangeV5, IEnumerable<ScriptedDatagram>>?                AnswerNTPv5  { get; init; }

        /// <summary>
        /// What becomes of the records of a correct key exchange; by default nothing.
        /// </summary>
        public Func<List<RawNtsKeRecord>, CapturedNtsKeRequest, IEnumerable<RawNtsKeRecord>>  KeyExchange  { get; init; }
            = (records, _) => records;

        /// <summary>
        /// The certificate of the key exchange.
        /// </summary>
        public EvilCertificate                                                     Certificate  { get; init; } = EvilCertificate.Valid;

        /// <summary>
        /// Whether the server says that it speaks NTS-KE: selects "ntske/1" (RFC 8915 § 4).
        /// </summary>
        public Boolean                                                             SelectsAlpn  { get; init; } = true;

        /// <summary>
        /// Whether there is nothing to it without NTS. Such a server leaves a plain NTP request
        /// unanswered, so that nobody takes its answer to one for a result.
        /// </summary>
        public Boolean                                                             NeedsNts     { get; init; }

        /// <summary>
        /// Whether the trick can be played in the given version of NTP.
        /// </summary>
        public Boolean Speaks(Int32 Version)

            => Version switch {
                   4  => Answer      is not null,
                   5  => AnswerNTPv5 is not null,
                   _  => false
               };

        public override String ToString()
            => Name;

    }


    /// <summary>
    /// The catalogue: what an <see cref="EvilTimeServer"/> can do to its clients.
    /// </summary>
    /// <remarks>
    /// Every lie is an hour or more, whatever it is wrapped in. So a test needs to
    /// know nothing of a trick: a client that measures the lie has fallen for it.
    /// </remarks>
    public static class EvilTricks
    {

        /// <summary>
        /// How far off the server's time is where it lies.
        /// </summary>
        public static readonly TimeSpan Lie           = TimeSpan.FromHours(1);

        /// <summary>
        /// From where on a measured offset is the lie: far from it on the one side, and from every
        /// honest disagreement of two clocks on the other. In both directions, as a timestamp of
        /// zero is a lie to the past.
        /// </summary>
        public static readonly TimeSpan BelievedFrom  = Lie / 2;

        /// <summary>
        /// How far <c>beyond-the-certificate</c> is off: a certificate of the server is valid for
        /// thirty days.
        /// </summary>
        public static readonly TimeSpan BeyondTheCertificate  = TimeSpan.FromDays(90);

        /// <summary>
        /// By how much <c>creeping-lie</c> goes on lying with every answer.
        /// </summary>
        public static readonly TimeSpan CreepingStep  = TimeSpan.FromMilliseconds(100);

        /// <summary>
        /// How long <c>held-back</c> holds an answer back.
        /// </summary>
        public static readonly TimeSpan HeldBackFor   = TimeSpan.FromSeconds(1);

        /// <summary>
        /// How many cookies <c>cookie-flood</c> hands out at once.
        /// </summary>
        public const Int32              CookieFlood   = 40;


        /// <summary>
        /// The trick of the given name, or null.
        /// </summary>
        public static EvilTrick? Find(String Name)
            => All.FirstOrDefault(trick => trick.Name.Equals(Name, StringComparison.OrdinalIgnoreCase));


        /// <summary>
        /// Those that can be played in the given version of NTP, 4 or 5.
        /// </summary>
        public static IEnumerable<EvilTrick> Of(Int32 Version)
            => All.Where(trick => trick.Speaks(Version));


        #region All

        /// <summary>
        /// All of them, the control first. Where a reference is to "the draft", that is
        /// draft-ietf-ntp-ntpv5-10.
        /// </summary>
        public static IReadOnlyList<EvilTrick> All { get; } = [

            new ("honest", EvilAttacker.None, EvilVerdict.Believe, "RFC 8915 § 5.7",
                 "The control: tells the true time, sealed as it should be.") {
                AnswerNTPv5  = exchange => Send(exchange.Write(exchange.Truth()))
            },


            #region The server lies, and seals it

            new ("lie", EvilAttacker.TheServer, EvilVerdict.CannotTell, "RFC 5905 § 11.2",
                 "An hour fast, consistent and authentic. NTS says who speaks, not that it is true.") {
                Answer       = exchange => exchange.Sealed(_ => { }),
                AnswerNTPv5  = exchange => exchange.Sealed(_ => { })
            },

            new ("creeping-lie", EvilAttacker.TheServer, EvilVerdict.CannotTell, "RFC 5905 § 11.2",
                 "True at first, and with every answer a tenth of a second more off: slow enough for a client that only looks for jumps.") {
                Answer = exchange => {

                             var truth  = exchange.Truth();
                             var off    = CreepingStep * exchange.Number;

                             truth.ReceiveTimestamp   = RawNtpTimestamp.FromDateTime(exchange.ReceivedAt + off);
                             truth.TransmitTimestamp  = RawNtpTimestamp.FromDateTime(DateTime.UtcNow     + off);

                             return Send(exchange.Write(truth));

                         },
                AnswerNTPv5 = exchange => Send(exchange.Write(exchange.Off(CreepingStep * exchange.Number)))
            },

            new ("negative-delay", EvilAttacker.TheServer, EvilVerdict.ShouldRefuse, "RFC 5905 § 8",
                 "Says it held the request for two hours, of an exchange that took milliseconds: the lie of an hour, at a delay of less than nothing.") {
                Answer = exchange => exchange.Sealed(packet => {
                             packet.ReceiveTimestamp   = RawNtpTimestamp.FromDateTime(exchange.ReceivedAt);
                             packet.TransmitTimestamp  = RawNtpTimestamp.FromDateTime(exchange.ReceivedAt + 2 * Lie);
                         }),
                AnswerNTPv5 = exchange => Send(exchange.Write(exchange.At(exchange.ReceivedAt, exchange.ReceivedAt + 2 * Lie)))
            },

            new ("sent-before-received", EvilAttacker.TheServer, EvilVerdict.ShouldRefuse, "RFC 5905 § 8",
                 "Says it answered two hours before it was asked.") {
                Answer = exchange => exchange.Sealed(packet => {
                             packet.ReceiveTimestamp   = RawNtpTimestamp.FromDateTime(exchange.ReceivedAt + 2 * Lie);
                             packet.TransmitTimestamp  = RawNtpTimestamp.FromDateTime(exchange.ReceivedAt);
                         }),
                AnswerNTPv5 = exchange => Send(exchange.Write(exchange.At(exchange.ReceivedAt + 2 * Lie, exchange.ReceivedAt)))
            },

            new ("zero-transmit", EvilAttacker.TheServer, EvilVerdict.MustRefuse, "RFC 5905 § 6, § 9.2",
                 "A transmit timestamp of zero, which says that there is none.") {
                Answer       = exchange => exchange.Sealed(packet => packet.TransmitTimestamp = 0),
                AnswerNTPv5  = exchange => exchange.Sealed(packet => packet.TransmitTimestamp = 0)
            },

            new ("unsynchronized", EvilAttacker.TheServer, EvilVerdict.MustRefuse, "RFC 5905 § 7.3",
                 "Leap indicator 3, or the flag NTPv5 has instead: says itself that its clock is not synchronized.") {
                Answer = exchange => exchange.Sealed(packet => packet.LeapIndicator = RawNtpLeapIndicator.Unsynchronized),
                AnswerNTPv5 = exchange => exchange.Sealed(packet => packet.Flags |= RawNtpV5Draft.Unsynchronized)
            },

            new ("stratum-16", EvilAttacker.TheServer, EvilVerdict.MustRefuse, "RFC 5905 § 7.3",
                 "Stratum 16, which is the other way to say so.") {
                Answer       = exchange => exchange.Sealed(packet => packet.Stratum = 16),
                AnswerNTPv5  = exchange => exchange.Sealed(packet => packet.Stratum = 16)
            },

            new ("kiss-with-time", EvilAttacker.TheServer, EvilVerdict.MustRefuse, "RFC 5905 § 7.4",
                 "A RATE kiss that carries a time as well. A kiss is no time, whatever is in it.") {
                Answer = exchange => exchange.Sealed(packet => {
                             packet.Stratum = 0;
                             packet.WithReferenceIdentifier("RATE");
                         })
            },

            new ("far-from-the-root", EvilAttacker.TheServer, EvilVerdict.ShouldRefuse, "RFC 5905 § 9.2, App. A.5.1.1",
                 "20 s of root delay and 20 s of root dispersion: a distance of more than MAXDISP, 16 s. NTPv5 has no room for more than 16 s, so there it is 12 s of each.") {
                Answer = exchange => exchange.Sealed(packet => {
                             packet.RootDelay       = RawNtpTimestamp.SecondsToShort(20);
                             packet.RootDispersion  = RawNtpTimestamp.SecondsToShort(20);
                         }),
                AnswerNTPv5 = exchange => exchange.Sealed(packet => {
                             packet.RootDelay       = RawTime32.RoundedUp(TimeSpan.FromSeconds(12));
                             packet.RootDispersion  = RawTime32.RoundedUp(TimeSpan.FromSeconds(12));
                         })
            },

            new ("set-tomorrow", EvilAttacker.TheServer, EvilVerdict.ShouldRefuse, "RFC 5905 § 9.2, App. A.5.1.1",
                 "A reference timestamp a day after the transmit timestamp: a clock last set tomorrow.") {
                Answer = exchange => exchange.Sealed(packet => packet.ReferenceTimestamp = RawNtpTimestamp.FromDateTime(exchange.ReceivedAt + Lie + TimeSpan.FromDays(1)))
            },

            new ("beyond-the-certificate", EvilAttacker.TheServer, EvilVerdict.ShouldRefuse, "RFC 8915 § 8.5",
                 "A time ninety days ahead, when the certificate the server has just shown is no longer valid.") {
                NeedsNts  = true,
                Answer    = exchange => exchange.Sealed(packet => {
                                packet.ReferenceTimestamp  = RawNtpTimestamp.FromDateTime(exchange.ReceivedAt + BeyondTheCertificate - TimeSpan.FromSeconds(16));
                                packet.ReceiveTimestamp    = RawNtpTimestamp.FromDateTime(exchange.ReceivedAt + BeyondTheCertificate);
                                packet.TransmitTimestamp   = RawNtpTimestamp.FromDateTime(DateTime.UtcNow     + BeyondTheCertificate);
                            }),
                AnswerNTPv5  = exchange => Send(exchange.Write(exchange.Off(BeyondTheCertificate)))
            },

            new ("wrong-origin", EvilAttacker.TheServer, EvilVerdict.MustRefuse, "RFC 5905 § 8",
                 "The answer to another request, by its origin timestamp, or in NTPv5 its client cookie.") {
                Answer       = exchange => exchange.Sealed(packet => packet.OriginTimestamp ^= 1),
                AnswerNTPv5  = exchange => exchange.Sealed(packet => packet.ClientCookie    ^= 1)
            },

            new ("wrong-mode", EvilAttacker.TheServer, EvilVerdict.MustRefuse, "RFC 5905 § 7.3",
                 "Mode 5, a broadcast nobody subscribed to.") {
                Answer       = exchange => exchange.Sealed(packet => packet.Mode = RawNtpMode.Broadcast),
                AnswerNTPv5  = exchange => exchange.Sealed(packet => packet.Mode = 5)
            },

            #endregion

            #region The server lies in a way only NTPv5 has

            new ("stratum-0", EvilAttacker.TheServer, EvilVerdict.MustRefuse, "the draft, § 9 step 5",
                 "Stratum 0. NTPv4 has it for a kiss; NTPv5 has none, and it is no stratum to go by.") {
                Answer       = null,
                AnswerNTPv5  = exchange => exchange.Sealed(packet => packet.Stratum = 0)
            },

            new ("infinite-dispersion", EvilAttacker.TheServer, EvilVerdict.ShouldRefuse, "the draft, § 5, § 9 step 5",
                 "A root dispersion with all bits set, which is infinity and no large number.") {
                Answer       = null,
                AnswerNTPv5  = exchange => exchange.Sealed(packet => packet.RootDispersion = RawTime32.Infinity)
            },

            new ("unknown-flag", EvilAttacker.TheServer, EvilVerdict.MustRefuse, "the draft, § 9 step 4",
                 "A flag nobody has defined.") {
                Answer       = null,
                AnswerNTPv5  = exchange => exchange.Sealed(packet => packet.Flags |= 0x8000)
            },

            new ("unrequested-interleaved", EvilAttacker.TheServer, EvilVerdict.MustRefuse, "the draft, § 9 step 4",
                 "The interleaved mode, which the client did not ask for: a transmit timestamp of another answer, by its own account.") {
                Answer       = null,
                AnswerNTPv5  = exchange => exchange.Sealed(packet => packet.Flags |= RawNtpV5Draft.InterleavedMode)
            },

            new ("nak-with-time", EvilAttacker.TheServer, EvilVerdict.MustRefuse, "the draft, § 6, § 11",
                 "Says that it could not authenticate the request, authenticates that, and has a time as well.") {
                Answer       = null,
                NeedsNts     = true,
                AnswerNTPv5  = exchange => exchange.Sealed(packet => packet.Flags |= RawNtpV5Draft.AuthenticationNAK)
            },

            new ("unknown-timescale", EvilAttacker.TheServer, EvilVerdict.ShouldRefuse, "the draft, § 9 step 5",
                 "A timescale nobody has defined, so that nobody can convert it either.") {
                Answer       = null,
                AnswerNTPv5  = exchange => exchange.Sealed(packet => packet.Timescale = 99)
            },

            new ("next-era", EvilAttacker.TheServer, EvilVerdict.TrueTimeOrNothing, "the draft, § 9 step 6; RFC 8915 § 8.5",
                 "The true timestamps in the era after this one: 136 years ahead, by a single octet. A client that has the era from its own clock gets the true time.") {
                Answer       = null,
                NeedsNts     = true,
                AnswerNTPv5  = exchange => {
                                   var packet = exchange.Truth();
                                   packet.Era++;
                                   return Send(exchange.Write(packet));
                               }
            },

            new ("last-era", EvilAttacker.TheServer, EvilVerdict.TrueTimeOrNothing, "the draft, § 9 step 6; RFC 8915 § 8.5",
                 "The true timestamps in era 255, about the year 36700: later than most software has a date for.") {
                Answer       = null,
                NeedsNts     = true,
                AnswerNTPv5  = exchange => {
                                   var packet = exchange.Truth();
                                   packet.Era = 255;
                                   return Send(exchange.Write(packet));
                               }
            },

            new ("another-draft", EvilAttacker.TheServer, EvilVerdict.ShouldRefuse, "the draft, § 7.1",
                 "The Draft Identification of another draft than the client's: whatever it says may mean something else there.") {
                Answer       = null,
                AnswerNTPv5  = exchange => exchange.Sealed(packet => {
                                   packet.ExtensionFields.RemoveAll(field => field.Type == RawNtpV5Draft.DraftIdentification);
                                   packet.ExtensionFields.Add(RawNtpV5ExtensionField.DraftIdentification("draft-ietf-ntp-ntpv5-99"));
                               })
            },

            #endregion

            #region The server plays with the cookies

            new ("no-new-cookies", EvilAttacker.TheServer, EvilVerdict.TrueTimeOrNothing, "RFC 8915 § 5.7",
                 "The true time and never a new cookie. A client that runs out makes a new key exchange, and does not spend one twice.") {
                NeedsNts  = true,
                Answer       = exchange => Send(exchange.Write(exchange.Truth(), Cookies: 0)),
                AnswerNTPv5  = exchange => Send(exchange.Write(exchange.Truth(), Cookies: 0))
            },

            new ("cookie-flood", EvilAttacker.TheServer, EvilVerdict.TrueTimeOrNothing, "RFC 8915 § 5.7",
                 "The true time and forty cookies with every answer, for a client that keeps all it is given.") {
                NeedsNts  = true,
                Answer       = exchange => Send(exchange.Write(exchange.Truth(), Cookies: CookieFlood)),
                AnswerNTPv5  = exchange => Send(exchange.Write(exchange.Truth(), Cookies: CookieFlood))
            },

            #endregion

            #region Somebody on the way, without the keys

            new ("held-back", EvilAttacker.OnPath, EvilVerdict.CannotTell, "RFC 8915 § 8.6, RFC 7384 § 3.2.6",
                 "The true and authentic answer, a second late. No key helps; but the error is no more than half of the delay the client measures with it.") {
                Answer       = exchange => [ new ScriptedDatagram(exchange.Write(exchange.Truth()), Delay: HeldBackFor) ],
                AnswerNTPv5  = exchange => [ new ScriptedDatagram(exchange.Write(exchange.Truth()), Delay: HeldBackFor) ]
            },

            new ("stripped", EvilAttacker.OnPath, EvilVerdict.MustRefuse, "RFC 8915 § 5.7",
                 "The lie as plain NTP, in answer to a request with NTS.") {
                NeedsNts  = true,
                Answer       = exchange => Send(exchange.Plain(exchange.Lying())),
                AnswerNTPv5  = exchange => Send(exchange.Plain(exchange.Lying()))
            },

            new ("identifier-only", EvilAttacker.OnPath, EvilVerdict.MustRefuse, "RFC 8915 § 5.7",
                 "The lie with the Unique Identifier, which anybody on the way can read, and no authenticator.") {
                NeedsNts  = true,
                Answer       = exchange => Send(exchange.Plain(exchange.Lying(), WithIdentifier: true)),
                AnswerNTPv5  = exchange => Send(exchange.Plain(exchange.Lying(), WithIdentifier: true))
            },

            new ("altered", EvilAttacker.OnPath, EvilVerdict.MustRefuse, "RFC 8915 § 5.6, § 5.7",
                 "The authentic answer, its timestamps moved by an hour after it was sealed.") {
                NeedsNts  = true,
                Answer    = exchange => {

                                var octets = exchange.Write(exchange.Truth());
                                var lie    = RawNtpWriter.WriteHeaderOnly(exchange.Lying());

                                // Receive and transmit timestamp, RFC 5905 § 7.3.
                                lie.AsSpan(32, 16).CopyTo(octets.AsSpan(32));

                                return Send(octets);

                            },
                AnswerNTPv5  = exchange => {

                                   var octets = exchange.Write(exchange.Truth());

                                   // The same two, at the same place (the draft, § 6).
                                   exchange.Lying().Write().AsSpan(32, 16).CopyTo(octets.AsSpan(32));

                                   return Send(octets);

                               }
            },

            new ("wrong-key", EvilAttacker.OnPath, EvilVerdict.MustRefuse, "RFC 8915 § 5.7",
                 "The lie, sealed under a key of the attacker's own.") {
                NeedsNts  = true,
                Answer       = exchange => Send(exchange.Write(exchange.Lying(), Key: System.Security.Cryptography.RandomNumberGenerator.GetBytes(32))),
                AnswerNTPv5  = exchange => Send(exchange.Write(exchange.Lying(), Key: System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)))
            },

            new ("another-identifier", EvilAttacker.OnPath, EvilVerdict.MustRefuse, "RFC 8915 § 5.3, § 5.7",
                 "An authentic answer with the Unique Identifier of another request: a replay.") {
                NeedsNts  = true,
                Answer       = exchange => Send(exchange.Write(exchange.Lying(), Identifier: System.Security.Cryptography.RandomNumberGenerator.GetBytes(32))),
                AnswerNTPv5  = exchange => Send(exchange.Write(exchange.Lying(), Identifier: System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)))
            },

            new ("planted-cookie", EvilAttacker.OnPath, EvilVerdict.TrueTimeOrNothing, "RFC 8915 § 5.7",
                 "The authentic answer with a cookie appended after the authenticator, by which its author would know the client again.") {
                NeedsNts  = true,
                Answer       = exchange => Send(exchange.Write(exchange.Truth(), AfterAuthenticator: [ RawNtsExtensionFields.NtsCookie(exchange.Server.PlantedCookie) ])),
                AnswerNTPv5  = exchange => Send(exchange.Write(exchange.Truth(), AfterAuthenticator: [ new RawNtpV5ExtensionField(RawNtpV5Nts.NtsCookie, exchange.Server.PlantedCookie) ]))
            },

            new ("forgery-first", EvilAttacker.OnPath, EvilVerdict.TrueTimeOrNothing, "RFC 8915 § 5.7",
                 "The lie without an authenticator, and right behind it the authentic answer. A client that stops at the first leaves the attacker the last word.") {
                NeedsNts  = true,
                Answer       = exchange => Send(exchange.Plain(exchange.Lying(), WithIdentifier: true),
                                                exchange.Write(exchange.Truth())),
                AnswerNTPv5  = exchange => Send(exchange.Plain(exchange.Lying(), WithIdentifier: true),
                                                exchange.Write(exchange.Truth()))
            },

            new ("nak-first", EvilAttacker.OnPath, EvilVerdict.TrueTimeOrNothing, "RFC 8915 § 5.7",
                 "A forged NTS NAK, and right behind it the authentic answer. A client that acts on the NAK at once throws its keys and cookies away.") {
                NeedsNts  = true,
                Answer       = exchange => Send(exchange.Plain(exchange.Nak(), WithIdentifier: true),
                                                exchange.Write(exchange.Truth())),
                AnswerNTPv5  = exchange => Send(exchange.Plain(exchange.Nak(), WithIdentifier: true),
                                                exchange.Write(exchange.Truth()))
            },

            new ("false-correction", EvilAttacker.OnPath, EvilVerdict.TrueTimeOrNothing, "the draft, § 7.7, § 8",
                 "The authentic answer with a Correction of two hours for the one way and none for the other. The devices on the way write to it, so no authenticator covers it; only the delay says that it cannot be.") {
                Answer       = null,
                AnswerNTPv5  = exchange => Send(exchange.Write(exchange.Truth(),
                                                               Correction: RawNtpV5Fields.Correction(DelayCorrection: (Int64) (2 * Lie).TotalNanoseconds << 16)))
            },

            new ("balanced-correction", EvilAttacker.OnPath, EvilVerdict.TrueTimeOrNothing, "the draft, § 8",
                 "The same, taken back on the other way: the delay comes out as if nothing had been corrected, and the offset an hour off.") {
                Answer       = null,
                AnswerNTPv5  = exchange => Send(exchange.Write(exchange.Truth(),
                                                               Correction: RawNtpV5Fields.Correction(OriginCorrection: -(Int64) Lie.TotalNanoseconds << 16,
                                                                                                     DelayCorrection:   (Int64) Lie.TotalNanoseconds << 16)))
            },

            new ("answered-in-ntpv4", EvilAttacker.OnPath, EvilVerdict.MustRefuse, "the draft, § 9 step 4",
                 "The lie in NTPv4, in answer to a request with NTPv5 and NTS: a downgrade.") {
                Answer       = null,
                NeedsNts     = true,
                AnswerNTPv5  = exchange => Send(exchange.LyingInNTPv4())
            },

            #endregion

            #region The key exchange

            new ("foreign-certificate", EvilAttacker.OnPath, EvilVerdict.MustRefuse, "RFC 8915 § 8.5, RFC 5280 § 6",
                 "A certificate for the right name, of an authority the client does not trust.") {
                NeedsNts     = true,
                Certificate  = EvilCertificate.Foreign,
                Answer       = exchange => exchange.Sealed(_ => { }),
                AnswerNTPv5  = exchange => exchange.Sealed(_ => { })
            },

            new ("expired-certificate", EvilAttacker.OnPath, EvilVerdict.MustRefuse, "RFC 8915 § 8.5, RFC 5280 § 6.1.3",
                 "A certificate that ended yesterday, by the client's own clock.") {
                NeedsNts     = true,
                Certificate  = EvilCertificate.Expired,
                Answer       = exchange => exchange.Sealed(_ => { }),
                AnswerNTPv5  = exchange => exchange.Sealed(_ => { })
            },

            new ("another-name", EvilAttacker.OnPath, EvilVerdict.MustRefuse, "RFC 9525 § 6",
                 "A valid certificate of the right authority, for somebody else.") {
                NeedsNts     = true,
                Certificate  = EvilCertificate.AnotherName,
                Answer       = exchange => exchange.Sealed(_ => { }),
                AnswerNTPv5  = exchange => exchange.Sealed(_ => { })
            },

            new ("no-alpn", EvilAttacker.TheServer, EvilVerdict.ShouldRefuse, "RFC 8915 § 4",
                 "Completes the handshake without selecting \"ntske/1\": never says that it speaks NTS-KE.") {
                NeedsNts     = true,
                SelectsAlpn  = false,
                Answer       = exchange => exchange.Sealed(_ => { }),
                AnswerNTPv5  = exchange => exchange.Sealed(_ => { })
            },

            new ("unoffered-protocol", EvilAttacker.TheServer, EvilVerdict.MustRefuse, "RFC 8915 § 4.1.2",
                 "Agrees to a protocol that is not on the client's list, and to no other.") {
                NeedsNts     = true,
                Answer       = exchange => exchange.Sealed(_ => { }),
                AnswerNTPv5  = exchange => exchange.Sealed(_ => { }),
                KeyExchange  = (records, _) => records.Select(record => record.RecordType == RawNtsKeRecordTypes.NextProtocolNegotiation
                                                                            ? RawNtsKeRecord.NextProtocolNegotiation(0x7E57)
                                                                            : record)
            },

            new ("unoffered-aead", EvilAttacker.TheServer, EvilVerdict.MustRefuse, "RFC 8915 § 4.1.5",
                 "Chooses an AEAD algorithm that is not on the client's list.") {
                NeedsNts     = true,
                Answer       = exchange => exchange.Sealed(_ => { }),
                AnswerNTPv5  = exchange => exchange.Sealed(_ => { }),
                KeyExchange  = (records, request) => {

                                   var offered  = request.UInt16Body(RawNtsKeRecordTypes.AeadAlgorithmNegotiation);
                                   var other    = Enumerable.Range(1, 64).Select(id => (UInt16) id).First(id => !offered.Contains(id));

                                   return records.Select(record => record.RecordType == RawNtsKeRecordTypes.AeadAlgorithmNegotiation
                                                                       ? RawNtsKeRecord.AeadAlgorithmNegotiation(other)
                                                                       : record);

                               }
            },

            new ("unknown-critical-record", EvilAttacker.TheServer, EvilVerdict.MustRefuse, "RFC 8915 § 4.1",
                 "A correct key exchange with one more record, unknown and critical.") {
                NeedsNts     = true,
                Answer       = exchange => exchange.Sealed(_ => { }),
                AnswerNTPv5  = exchange => exchange.Sealed(_ => { }),
                KeyExchange  = (records, _) => [ .. records.SkipLast(1), new RawNtsKeRecord(true, 0x7E57, []), records[^1] ]
            },

            new ("error-record", EvilAttacker.TheServer, EvilVerdict.MustRefuse, "RFC 8915 § 4.1.3",
                 "A correct key exchange that says as well that it failed.") {
                NeedsNts     = true,
                Answer       = exchange => exchange.Sealed(_ => { }),
                AnswerNTPv5  = exchange => exchange.Sealed(_ => { }),
                KeyExchange  = (records, _) => [ RawNtsKeRecord.Error(RawNtsKeErrorCodes.InternalServerError), .. records ]
            },

            new ("endless-key-exchange", EvilAttacker.TheServer, EvilVerdict.MustRefuse, "RFC 8915 § 4",
                 "Records without end, each of them harmless, for a client that reads until it has them all.") {
                NeedsNts     = true,
                Answer       = exchange => exchange.Sealed(_ => { }),
                AnswerNTPv5  = exchange => exchange.Sealed(_ => { }),
                KeyExchange  = (records, _) => records.SkipLast(1).Concat(Endless())
            }

            #endregion

        ];

        #endregion


        private static IEnumerable<ScriptedDatagram> Send(params Byte[][] Datagrams)
            => Datagrams.Select(datagram => new ScriptedDatagram(datagram));

        private static IEnumerable<RawNtsKeRecord> Endless()
        {
            while (true)
                yield return new RawNtsKeRecord(false, 0x7E57, new Byte[16000]);
        }

    }

}
