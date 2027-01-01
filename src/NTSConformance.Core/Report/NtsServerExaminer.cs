using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtpV5;
using NTSConformance.Core.RawNtsKe;
using NTSConformance.Core.RawRoughtime;

namespace NTSConformance.Core.Report
{

    /// <summary>
    /// Asks an NTS server, whoever runs it, for everything a client can find out about it, and holds
    /// the answers against RFC 8915 and RFC 5905.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The rest of this suite tests Norn, and may do to it what it likes. This is for servers of other
    /// people. So it asks no more than some fifteen times, waits between any two requests, sends
    /// nothing that is made to break a server - at the worst a request with a record nobody knows, or a
    /// cookie of random octets - and tells of itself nothing but its address.
    /// </para>
    /// <para>
    /// It is written with this suite's own codec: nothing of Norn takes part, so that Norn can be
    /// examined like any other.
    /// </para>
    /// </remarks>
    /// <param name="Host">The name or address of the NTS-KE server.</param>
    /// <param name="Port">Its TCP port.</param>
    public sealed class NtsServerExaminer(String Host, UInt16 Port = 4460)
    {

        #region Data / Properties

        private const String KeyExchange  = "Key exchange";
        private const String Time         = "Time under NTS";
        private const String Refusals     = "What the server refuses";
        private const String Others       = "Beyond NTS for NTPv4";
        private const String Roughtime    = "Roughtime (RFC 10049)";

        /// <summary>
        /// A record type and protocol of nobody, from the ranges for private or experimental use.
        /// </summary>
        private const UInt16 OfNobody     = 0x7E57;
        private const UInt16 ProtocolOfNobody = 0xFE57;

        private const UInt16 Aead         = 15;

        /// <summary>
        /// The certificate authority to trust, as PEM; by default those of this machine.
        /// </summary>
        public String?          TrustAnchorPem  { get; init; }

        /// <summary>
        /// How long to wait between two requests.
        /// </summary>
        public TimeSpan         Pause           { get; init; } = TimeSpan.FromSeconds(2);

        /// <summary>
        /// How long to wait for an answer.
        /// </summary>
        public TimeSpan         Timeout         { get; init; } = TimeSpan.FromSeconds(10);

        /// <summary>
        /// Whether to leave out what the server has to refuse and what lies beyond NTS for NTPv4: then
        /// it is asked for one key exchange and twice for the time, as by any client.
        /// </summary>
        public Boolean          Brief               { get; init; }

        /// <summary>
        /// Optional pinned long-term public key of an RFC 10049 Roughtime service on the same host.
        /// When set, the examiner also runs a gentle RFC 10049 compliance check (1 valid request, plus
        /// 1 short UDP amplification guard probe when using UDP and <see cref="Brief"/> is false).
        /// </summary>
        public Byte[]?          RoughtimePublicKey  { get; init; }

        /// <summary>
        /// Port of the Roughtime service (default: IANA port 5319, RFC 10049 § 12.1).
        /// </summary>
        public UInt16           RoughtimePort       { get; init; } = 5319;

        /// <summary>
        /// Roughtime version / signature suite ID (default: <c>0x00000001</c>, RFC 10049 v1 Ed25519).
        /// </summary>
        public UInt32           RoughtimeVersion    { get; init; } = RawRoughtimeConstants.VerV1_Ed25519;

        /// <summary>
        /// Whether to query Roughtime over TCP instead of UDP (automatically enabled for PQC suites).
        /// </summary>
        public Boolean          RoughtimeUseTcp     { get; init; }

        /// <summary>
        /// Whether to examine only RFC 10049 Roughtime and skip NTS-KE / NTP checks (requires
        /// <see cref="RoughtimePublicKey"/>).
        /// </summary>
        public Boolean          RoughtimeOnly       { get; init; }

        /// <summary>
        /// Is told what is being asked, as it is.
        /// </summary>
        public Action<String>?  Observer        { get; init; }

        private readonly Dictionary<String, String>  facts     = [];
        private readonly List<ReportFinding>         findings  = [];
        private readonly Queue<Byte[]>               cookies   = [];

        private IPAddress  address     = IPAddress.None;
        private IPAddress  ntpAddress  = IPAddress.None;
        private UInt16     ntpPort     = 123;
        private Boolean    asked;

        #endregion


        #region (private) Check(Id, Area, Reference, Level, Requirement, Passed, Detail)

        private void Check(String Id, String Area, String Reference, ReportLevel Level, String Requirement, Boolean? Passed, String? Detail = null)

            => findings.Add(new ReportFinding(Id,
                                              Area,
                                              Reference,
                                              Level,
                                              Requirement,
                                              Passed switch {
                                                  true   => ReportOutcome.Passed,
                                                  false  => ReportOutcome.Failed,
                                                  null   => ReportOutcome.Inconclusive
                                              },
                                              Detail));

        #endregion

        #region (private) Wait(What)

        private async Task Wait(String What, CancellationToken CancellationToken)
        {

            if (asked)
                await Task.Delay(Pause, CancellationToken);

            asked = true;

            Observer?.Invoke(What);

        }

        #endregion

        #region (private) Exchange(What, Records)

        private async Task<RawNtsKeSession> Exchange(String What, CancellationToken CancellationToken, params RawNtsKeRecord[] Records)
        {

            await Wait(What, CancellationToken);

            return await RawNtsKeTlsClient.ExchangeAsync(address, Port, Host, RawNtsKeCodec.Encode(Records), Timeout);

        }

        #endregion

        #region (private) Ask(What, Request)

        private sealed record Answer(Byte[] Octets, DateTime T1, DateTime T4, TimeSpan Elapsed);

        /// <summary>
        /// A time request, and the first answer from where it went; null where none came.
        /// </summary>
        private async Task<Answer?> Ask(String What, Byte[] Request, CancellationToken CancellationToken)
        {

            await Wait(What, CancellationToken);

            using var udp      = new UdpClient(ntpAddress.AddressFamily);
            using var timeout  = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);

            try
            {

                udp.Connect(ntpAddress, ntpPort);

                timeout.CancelAfter(Timeout);

                var started    = Stopwatch.GetTimestamp();
                var t1         = DateTime.UtcNow;

                await udp.SendAsync(Request, timeout.Token);

                var received   = await udp.ReceiveAsync(timeout.Token);
                var elapsed    = Stopwatch.GetElapsedTime(started);

                // By the stopwatch, so that a clock that is set in between does no harm.
                return new Answer(received.Buffer, t1, t1 + elapsed, elapsed);

            }
            catch (Exception e) when (e is SocketException or OperationCanceledException && !CancellationToken.IsCancellationRequested)
            {
                return null;
            }

        }

        #endregion


        #region Examine()

        /// <summary>
        /// Examine the server. An examiner is good for one examination.
        /// </summary>
        public async Task<NtsServerReport> Examine(CancellationToken CancellationToken = default)
        {

            var examinedAt = DateTime.UtcNow;

            #region Where it is

            try
            {
                address     = IPAddress.TryParse(Host, out var literal)
                                  ? literal
                                  : (await System.Net.Dns.GetHostAddressesAsync(Host, CancellationToken)).
                                        OrderBy(candidate => candidate.AddressFamily == AddressFamily.InterNetwork ? 0 : 1).
                                        First();
                ntpAddress  = address;
            }
            catch (Exception e) when (e is SocketException or InvalidOperationException or ArgumentException)
            {
                Check("reachable", KeyExchange, "RFC 8915 § 4", ReportLevel.Must, "The server can be reached.", null, $"The name does not resolve: {e.Message}");
                return new NtsServerReport($"{Host}:{Port}", examinedAt, facts, findings);
            }

            if (RoughtimeOnly)
            {
                facts["Address"] = $"{address}, Roughtime port {RoughtimePort}";
                await ExamineRoughtime(CancellationToken);
                return new NtsServerReport($"{Host}:{RoughtimePort}", examinedAt, facts, findings);
            }

            facts["Address"] = $"{address}, TCP port {Port}";

            #endregion

            var session = await ExamineKeyExchange(CancellationToken);

            if (session is not null)
            {

                await ExamineTime(session, CancellationToken);

                if (!Brief)
                {
                    await ExamineRefusals(session, CancellationToken);
                    await ExamineOthers(CancellationToken);
                }

            }

            if (RoughtimePublicKey is not null)
                await ExamineRoughtime(CancellationToken);

            return new NtsServerReport($"{Host}:{Port}", examinedAt, facts, findings);

        }

        #endregion

        #region (private) ExamineKeyExchange()

        /// <summary>
        /// The key exchange as a client makes it. Null where there is nothing to go on with.
        /// </summary>
        private async Task<RawNtsKeSession?> ExamineKeyExchange(CancellationToken CancellationToken)
        {

            var session = await Exchange("key exchange", CancellationToken,
                                         RawNtsKeRecord.NextProtocolNegotiation (RawNtsKeNextProtocols.Ntpv4),
                                         RawNtsKeRecord.AeadAlgorithmNegotiation(Aead),
                                         RawNtsKeRecord.EndOfMessage());

            Check("reachable", KeyExchange, "RFC 8915 § 4", ReportLevel.Must, "The server can be reached.",
                  session.Connected ? true : null, session.Connected ? null : session.Diagnosis);

            if (!session.Connected)
                return null;

            Check("tls-1.3", KeyExchange, "RFC 8915 § 3", ReportLevel.Must, "It speaks TLS 1.3.",
                  session.C2SKey is not null, session.C2SKey is null ? session.Diagnosis : null);

            if (session.C2SKey is null)
                return null;

            Check("alpn", KeyExchange, "RFC 8915 § 4", ReportLevel.Must, "It selects the application protocol \"ntske/1\".",
                  session.Alpn == "ntske/1", session.Alpn is null ? "none selected" : $"\"{session.Alpn}\"");

            ExamineCertificate(session.Certificates);

            Check("ke-response", KeyExchange, "RFC 8915 § 4", ReportLevel.Must, "It answers a request with records that end with End of Message.",
                  session.Records is not null, session.Diagnosis);

            if (session.Records is not List<RawNtsKeRecord> records)
                return null;

            List<RawNtsKeRecord> Of(UInt16 type)
                => [ .. records.Where(record => record.RecordType == type) ];

            #region The records

            var end        = Of(RawNtsKeRecordTypes.EndOfMessage);

            Check("end-of-message", KeyExchange, "RFC 8915 § 4.1.1", ReportLevel.Must, "End of Message occurs once, last, empty and critical.",
                  end.Count == 1 && records[^1] == end[0] && end[0].IsCritical && end[0].Body.Length == 0,
                  $"{end.Count} time(s){(end.Count > 0 && !end[0].IsCritical ? ", not critical" : "")}");

            var error      = Of(RawNtsKeRecordTypes.Error);

            Check("no-error", KeyExchange, "RFC 8915 § 4.1.3", ReportLevel.Must, "It answers a correct request without an error.",
                  error.Count == 0, error.Count > 0 ? $"error {Bytes.ToHex(error[0].Body)}" : null);

            if (error.Count > 0)
                return null;

            var protocols  = Of(RawNtsKeRecordTypes.NextProtocolNegotiation);
            var agreed     = protocols.SelectMany(RawNtsKeCodec.ReadUInt16Body).ToArray();

            Check("next-protocol", KeyExchange, "RFC 8915 § 4.1.2", ReportLevel.Must, "Next Protocol Negotiation occurs once and critical, and names only what was offered.",
                  protocols.Count == 1 && protocols[0].IsCritical && agreed.All(id => id == RawNtsKeNextProtocols.Ntpv4),
                  $"{protocols.Count} record(s): {(agreed.Length > 0 ? String.Join(", ", agreed) : "nothing agreed")}{(protocols.Any(record => !record.IsCritical) ? ", not critical" : "")}");

            var aeads      = Of(RawNtsKeRecordTypes.AeadAlgorithmNegotiation);
            var chosen     = aeads.SelectMany(RawNtsKeCodec.ReadUInt16Body).ToArray();

            Check("aead", KeyExchange, "RFC 8915 § 4.1.5", ReportLevel.Must, "It supports AEAD_AES_SIV_CMAC_256 and chooses it where nothing else is offered.",
                  aeads.Count == 1 && chosen.SequenceEqual([ Aead ]),
                  $"{aeads.Count} record(s): {(chosen.Length > 0 ? String.Join(", ", chosen) : "none chosen")}");

            var given      = Of(RawNtsKeRecordTypes.NewCookieForNtpv4);

            Check("cookies", KeyExchange, "RFC 8915 § 4.1.6", ReportLevel.Must, "It hands out at least one cookie.",
                  given.Count > 0, $"{given.Count}, of {String.Join(", ", given.Select(cookie => cookie.Body.Length).Distinct())} octets");

            Check("eight-cookies", KeyExchange, "RFC 8915 § 4.1.6", ReportLevel.Should, "It hands out eight cookies.",
                  given.Count == 8, $"{given.Count}");

            Check("cookies-not-critical", KeyExchange, "RFC 8915 § 4.1.6", ReportLevel.Should, "The cookies are not critical records.",
                  given.Count > 0 ? given.All(cookie => !cookie.IsCritical) : null);

            Check("cookies-differ", KeyExchange, "RFC 8915 § 9.1", ReportLevel.Should, "No two cookies are the same, so that nobody can link the requests that carry them.",
                  given.Count > 1 ? given.Select(cookie => Bytes.ToHex(cookie.Body)).Distinct().Count() == given.Count : null);

            foreach (var cookie in given)
                cookies.Enqueue(cookie.Body);

            var servers    = Of(RawNtsKeRecordTypes.Ntpv4ServerNegotiation);
            var ports      = Of(RawNtsKeRecordTypes.Ntpv4PortNegotiation);

            Check("one-server", KeyExchange, "RFC 8915 § 4.1.7", ReportLevel.Must, "It names no more than one NTP server.",
                  servers.Count <= 1, servers.Count > 0 ? String.Join(", ", servers.Select(server => Text(server.Body))) : "the same as for the key exchange");

            var unknown    = records.Where(record => record.IsCritical && record.RecordType > RawNtsKeRecordTypes.Ntpv4PortNegotiation).ToArray();

            Check("no-unknown-critical", KeyExchange, "RFC 8915 § 4", ReportLevel.Must, "It sends no critical record a client that knows RFC 8915 alone would have to give up at.",
                  unknown.Length == 0, unknown.Length > 0 ? String.Join(", ", unknown.Select(record => RawNtsKeRecordTypes.Describe(record.RecordType))) : null);

            #endregion

            #region Where the time is

            if (ports.Count > 0 && ports[0].Body.Length == 2)
                ntpPort = RawNtsKeCodec.ReadUInt16Body(ports[0])[0];

            if (servers.Count > 0)
            {

                var name = Text(servers[0].Body).TrimEnd('.');

                try
                {
                    ntpAddress = IPAddress.TryParse(name, out var literal)
                                     ? literal
                                     : (await System.Net.Dns.GetHostAddressesAsync(name, CancellationToken)).
                                           OrderBy(candidate => candidate.AddressFamily == address.AddressFamily ? 0 : 1).
                                           First();
                }
                catch (Exception e) when (e is SocketException or InvalidOperationException or ArgumentException)
                {
                    Check("ntp-server-resolves", KeyExchange, "RFC 8915 § 4.1.7", ReportLevel.Must, "The NTP server it names can be found.", false, $"{name}: {e.Message}");
                    return null;
                }

            }

            facts["NTP server"] = $"{ntpAddress}, UDP port {ntpPort}";

            #endregion

            return cookies.Count > 0
                       ? session
                       : null;

        }

        /// <summary>
        /// Text a server sent, as far as it is text.
        /// </summary>
        private static String Text(Byte[] Octets)
            => String.Concat(Octets.Take(255).Select(octet => octet is >= 0x20 and < 0x7F ? (Char) octet : '?'));

        #endregion

        #region (private) ExamineCertificate(Certificates)

        private void ExamineCertificate(IReadOnlyList<X509Certificate2> Certificates)
        {

            if (Certificates.Count == 0)
            {
                Check("certificate", KeyExchange, "RFC 8915 § 3", ReportLevel.Must, "Its certificate is valid.", false, "it showed none");
                return;
            }

            var leaf         = Certificates[0];

            using var chain  = new X509Chain();

            chain.ChainPolicy.RevocationMode  = X509RevocationMode.NoCheck;
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));

            foreach (var certificate in Certificates.Skip(1))
                chain.ChainPolicy.ExtraStore.Add(certificate);

            if (TrustAnchorPem is not null)
            {
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.Add(X509Certificate2.CreateFromPem(TrustAnchorPem));
            }

            var trusted      = chain.Build(leaf);

            Check("certificate", KeyExchange, "RFC 8915 § 3, RFC 5280 § 6", ReportLevel.Must, "Its certificate is valid and of an authority that is trusted here.",
                  trusted, trusted ? $"issued by {leaf.GetNameInfo(X509NameType.SimpleName, true)}"
                                   : String.Join(", ", chain.ChainStatus.Select(status => status.Status).Distinct()));

            Check("certificate-name", KeyExchange, "RFC 8915 § 3, RFC 9525 § 6", ReportLevel.Must, "Its certificate is for the name it was asked by.",
                  leaf.MatchesHostname(Host, allowWildcards: true, allowCommonName: false));

            var remaining    = leaf.NotAfter.ToUniversalTime() - DateTime.UtcNow;

            // Those of ACME are renewed when a third of their time is left, some of them live six days.
            Check("certificate-renewed", KeyExchange, "good practice", ReportLevel.Info, "Its certificate does not end within three days.",
                  remaining > TimeSpan.FromDays(3), String.Create(CultureInfo.InvariantCulture, $"ends on {leaf.NotAfter.ToUniversalTime():yyyy-MM-dd HH:mm} UTC"));

            facts["Certificate"] = $"{leaf.GetNameInfo(X509NameType.SimpleName, false)}, by {leaf.GetNameInfo(X509NameType.SimpleName, true)}, " +
                                   $"until {leaf.NotAfter.ToUniversalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}";

        }

        #endregion

        #region (private) ExamineTime(Session)

        /// <summary>
        /// The time under NTS: a request for it, and one with two placeholders, on the cookie of the
        /// first answer.
        /// </summary>
        private async Task ExamineTime(RawNtsKeSession Session, CancellationToken CancellationToken)
        {

            #region The first

            var spent        = cookies.Dequeue();
            var request      = RawNtsExtensionFields.BuildNtsRequest(Session.C2SKey!, spent);
            var octets       = RawNtpWriter.Write(request);
            var answer       = await Ask("time under NTS", octets, CancellationToken);

            // Once more, after a while: over UDP an answer may be lost, and a server may limit how often
            // it is asked.
            if (answer is null && cookies.Count > 0)
            {
                await Task.Delay(Pause * 4, CancellationToken);
                request      = RawNtsExtensionFields.BuildNtsRequest(Session.C2SKey!, spent = cookies.Dequeue());
                octets       = RawNtpWriter.Write(request);
                answer       = await Ask("time under NTS, once more", octets, CancellationToken);
            }

            Check("time", Time, "RFC 8915 § 5.7", ReportLevel.Must, "It answers a time request with a cookie of its key exchange.",
                  answer is not null ? true : null, answer is null ? "no answer, twice: UDP may be blocked on the way, or the server limits how often it is asked" : null);

            if (answer is null)
                return;

            var reads        = RawNtpReader.TryRead(answer.Octets, out var response, out var error, RawNtpReadOptions.Lenient);

            Check("ntpv4", Time, "RFC 5905 § 7.3, RFC 7822", ReportLevel.Must, "The answer is an NTPv4 packet of a server, with extension fields as they have to be.",
                  reads && response!.Version == 4 && response.Mode == RawNtpMode.Server && RawNtpReader.TryRead(answer.Octets, out _, out error, RawNtpReadOptions.Strict),
                  reads ? $"version {response!.Version}, mode {response.Mode}{(error is not null ? ": " + error : "")}" : error);

            if (!reads)
                return;

            if (response!.IsKissOfDeath)
            {
                Check("authentic", Time, "RFC 8915 § 5.7", ReportLevel.Must, "The answer is authentic.", false, $"the kiss \"{Text(response.ReferenceIdentifier)}\" instead of a time");
                return;
            }

            var authentic    = RawNtsExtensionFields.TryVerifyAuthenticator(response, Session.S2CKey!, out var encrypted, out error);

            Check("authentic", Time, "RFC 8915 § 5.6, § 5.7", ReportLevel.Must, "It is sealed under the server-to-client key, once.",
                  authentic && response.CountOfType(RawExtensionFieldTypes.NTSAuthenticatorAndEncrypted) == 1, error);

            var authenticator = response.ExtensionFields.FindIndex(field => field.FieldType == RawExtensionFieldTypes.NTSAuthenticatorAndEncrypted);
            var identifier    = response.ExtensionFields.FindIndex(field => field.FieldType == RawExtensionFieldTypes.UniqueIdentifier);

            Check("unique-identifier", Time, "RFC 8915 § 5.3, § 5.7", ReportLevel.Must, "It echoes the Unique Identifier once, and seals it.",
                  response.CountOfType(RawExtensionFieldTypes.UniqueIdentifier) == 1 && identifier < authenticator &&
                  response.UniqueIdentifier.AsSpan().SequenceEqual(request.UniqueIdentifier));

            Check("origin", Time, "RFC 5905 § 8", ReportLevel.Must, "Its origin timestamp is the request's transmit timestamp.",
                  response.OriginTimestamp == request.TransmitTimestamp);

            var fresh        = (encrypted ?? []).Where(field => field.FieldType == RawExtensionFieldTypes.NTSCookie).Select(field => field.Value).ToArray();

            Check("new-cookie", Time, "RFC 8915 § 5.7", ReportLevel.Must, "It brings a new cookie, encrypted, and no more than were asked for.",
                  authentic ? fresh.Length == 1 && response.CountOfType(RawExtensionFieldTypes.NTSCookie) == 0 : null,
                  $"{fresh.Length} encrypted, {response.CountOfType(RawExtensionFieldTypes.NTSCookie)} in the open");

            Check("not-larger", Time, "RFC 8915 § 8.4", ReportLevel.Should, "It is no larger than the request, so that nobody can use the server to flood others.",
                  answer.Octets.Length <= octets.Length, $"{answer.Octets.Length} octets to {octets.Length}");

            Judge(response, answer);

            #endregion

            #region The second

            var next         = fresh.Length > 0
                                   ? await Ask("time on a cookie of the last answer, with two placeholders",
                                               RawNtpWriter.Write(RawNtsExtensionFields.BuildNtsRequest(Session.C2SKey!, fresh[0], placeholders: 2)),
                                               CancellationToken)
                                   : null;

            List<RawExtensionField>? more = null;

            var works        = next is not null &&
                               RawNtpReader.TryRead(next.Octets, out var after, out _, RawNtpReadOptions.Lenient) &&
                               RawNtsExtensionFields.TryVerifyAuthenticator(after!, Session.S2CKey!, out more, out _);

            Check("new-cookie-works", Time, "RFC 8915 § 5.7", ReportLevel.Must, "The new cookie is good for the next request.",
                  next is null ? null : works, next is null ? "no answer" : null);

            var filled       = (more ?? []).Where(field => field.FieldType == RawExtensionFieldTypes.NTSCookie).Select(field => field.Value).ToArray();

            Check("placeholders", Time, "RFC 8915 § 5.7", ReportLevel.Should, "It brings a cookie for every placeholder: three for two of them.",
                  works ? filled.Length == 3 : null, works ? $"{filled.Length}" : null);

            Check("not-too-many-cookies", Time, "RFC 8915 § 5.7", ReportLevel.Must, "It brings no more cookies than that.",
                  works ? filled.Length <= 3 : null);

            // For what is to be refused: a server may have handed out but one in the key exchange.
            foreach (var unspent in filled)
                cookies.Enqueue(unspent);

            #endregion

        }

        #endregion

        #region (private) Judge(Response, Answer)

        /// <summary>
        /// What the answer says of the time, and whether it can be.
        /// </summary>
        private void Judge(RawNtpPacket Response, Answer Answer)
        {

            Check("synchronized", Time, "RFC 5905 § 7.3", ReportLevel.Should, "The server's clock is synchronized: a leap indicator other than 3, a stratum of 1 to 15.",
                  Response.LeapIndicator != RawNtpLeapIndicator.Unsynchronized && Response.Stratum is >= 1 and <= 15,
                  $"leap indicator {Response.LeapIndicator}, stratum {Response.Stratum}");

            facts["Stratum"]            = $"{Response.Stratum}, reference {(Response.Stratum == 1 ? Text(Response.ReferenceIdentifier).TrimEnd('?') : String.Join(".", Response.ReferenceIdentifier))}";

            if (Response.ReceiveTimestamp == 0 || Response.TransmitTimestamp == 0)
            {
                Check("timestamps", Time, "RFC 5905 § 6, § 8", ReportLevel.Must, "Its timestamps are there, and possible.", false, "a timestamp of zero");
                return;
            }

            var era          = RawNtpTimestamp.EraFor(DateTime.UtcNow);
            var t2           = RawNtpTimestamp.ToDateTime(Response.ReceiveTimestamp,  era);
            var held         = TimeSpan.FromSeconds(unchecked((Int64) (Response.TransmitTimestamp - Response.ReceiveTimestamp)) / 4294967296.0);

            // As much as clocks that advance in ticks may differ by.
            var tick         = TimeSpan.FromMilliseconds(50);

            Check("timestamps", Time, "RFC 5905 § 6, § 8", ReportLevel.Must, "Its timestamps are there, and possible: sent after received, and no longer held than the exchange took.",
                  held >= TimeSpan.Zero && held <= Answer.Elapsed + tick, $"held for {Milliseconds(held)} of {Milliseconds(Answer.Elapsed)}");

            var offset       = (t2 - Answer.T1 + (t2 + held - Answer.T4)) / 2;
            var delay        = Answer.Elapsed - held;
            var rootDelay    = RawNtpTimestamp.ShortToSeconds(Response.RootDelay);
            var dispersion   = RawNtpTimestamp.ShortToSeconds(Response.RootDispersion);
            var distance     = Math.Max(rootDelay + delay.TotalSeconds, 0.005) / 2 + dispersion + Math.Pow(2, Response.Precision);

            Check("root-distance", Time, "RFC 5905 § 11.2.1", ReportLevel.Should, "It can be wrong by less than a second (MAXDIST), by its own account and the delay from here.",
                  distance < 1, Milliseconds(TimeSpan.FromSeconds(distance)));

            Check("clock-was-set", Time, "RFC 5905 § 7.3, App. A.5.1.1", ReportLevel.Should, "Its clock was last set before it answered.",
                  Response.ReferenceTimestamp == 0 || unchecked((Int64) (Response.TransmitTimestamp - Response.ReferenceTimestamp)) >= 0);

            facts["Root delay"]         = Milliseconds(TimeSpan.FromSeconds(rootDelay));
            facts["Root dispersion"]    = Milliseconds(TimeSpan.FromSeconds(dispersion));
            facts["Precision"]          = $"2^{Response.Precision} s";
            facts["Round trip"]         = Milliseconds(delay);
            facts["Offset"]             = $"{Milliseconds(offset)} against the clock of this machine, which may be wrong itself";

        }

        private static String Milliseconds(TimeSpan Time)
            => Time.TotalMilliseconds.ToString("0.000", CultureInfo.InvariantCulture) + " ms";

        #endregion

        #region (private) ExamineRefusals(Session)

        /// <summary>
        /// What the server has to say no to, and how.
        /// </summary>
        private async Task ExamineRefusals(RawNtsKeSession Session, CancellationToken CancellationToken)
        {

            #region TLS 1.2

            await Wait("a key exchange over TLS 1.2", CancellationToken);

            var (tls12, seen) = await SpeaksTls12(address, Port, Host, Timeout, CancellationToken);

            Check("no-tls-1.2", Refusals, "RFC 8915 § 3", ReportLevel.Must, "It does not negotiate a version of TLS before 1.3.", !tls12, seen);

            #endregion

            #region Records nobody knows

            static UInt16? ErrorOf(RawNtsKeSession session)
                => session.Records?.FirstOrDefault(record => record.RecordType == RawNtsKeRecordTypes.Error) is RawNtsKeRecord error && error.Body.Length == 2
                       ? RawNtsKeCodec.ReadUInt16Body(error)[0]
                       : null;

            static String Seen(RawNtsKeSession session)
                => session.Records is null                                ? session.Diagnosis ?? "nothing"
                 : ErrorOf(session) is UInt16 code                        ? $"error {code}"
                 : $"a response of {session.Records.Count} records without an error";

            static Boolean? If(RawNtsKeSession session, Boolean passed)
                => session.Connected ? passed : null;

            var critical      = await Exchange("a critical record nobody knows", CancellationToken,
                                               RawNtsKeRecord.NextProtocolNegotiation (RawNtsKeNextProtocols.Ntpv4),
                                               RawNtsKeRecord.AeadAlgorithmNegotiation(Aead),
                                               new RawNtsKeRecord(true, OfNobody, []),
                                               RawNtsKeRecord.EndOfMessage());

            Check("unknown-critical", Refusals, "RFC 8915 § 4.1.3", ReportLevel.Must, "It answers a critical record it does not know with error 0, Unrecognized Critical Record.",
                  If(critical, ErrorOf(critical) == RawNtsKeErrorCodes.UnrecognizedCriticalRecord), Seen(critical));

            var harmless      = await Exchange("a record nobody knows that is not critical, and a protocol and an algorithm nobody knows first", CancellationToken,
                                               RawNtsKeRecord.NextProtocolNegotiation (ProtocolOfNobody, RawNtsKeNextProtocols.Ntpv4),
                                               RawNtsKeRecord.AeadAlgorithmNegotiation(ProtocolOfNobody, 30, Aead),
                                               new RawNtsKeRecord(false, OfNobody, [ 1, 2, 3 ]),
                                               RawNtsKeRecord.EndOfMessage());

            var aeads         = harmless.Records?.Where(record => record.RecordType == RawNtsKeRecordTypes.AeadAlgorithmNegotiation).SelectMany(RawNtsKeCodec.ReadUInt16Body).ToArray() ?? [];

            Check("unknown-ignored", Refusals, "RFC 8915 § 4", ReportLevel.Must, "It ignores a record it does not know that is not critical.",
                  If(harmless, harmless.Records is not null && ErrorOf(harmless) is null && harmless.Records.Any(record => record.RecordType == RawNtsKeRecordTypes.NewCookieForNtpv4)), Seen(harmless));

            Check("one-aead-offered", Refusals, "RFC 8915 § 4.1.5", ReportLevel.Must, "It chooses at most one AEAD algorithm, and one of those offered.",
                  If(harmless, aeads.Length == 1 && aeads[0] is 30 or Aead), aeads.Length > 0 ? String.Join(", ", aeads) : "none");

            if (aeads.Length > 0)
                Check("aes-128-gcm-siv", Others, "RFC 8452", ReportLevel.Info, "It supports AEAD_AES_128_GCM_SIV, and prefers it where the client does.", aeads[0] == 30);

            #endregion

            #region Nothing in common

            var noProtocol    = await Exchange("no protocol in common", CancellationToken,
                                               RawNtsKeRecord.NextProtocolNegotiation (ProtocolOfNobody),
                                               RawNtsKeRecord.AeadAlgorithmNegotiation(Aead),
                                               RawNtsKeRecord.EndOfMessage());

            Check("no-common-protocol", Refusals, "RFC 8915 § 4.1.2", ReportLevel.Must, "It agrees to no protocol that was not offered.",
                  If(noProtocol, noProtocol.Records?.Any(record => record.RecordType == RawNtsKeRecordTypes.NextProtocolNegotiation && record.Body.Length > 0) != true), Seen(noProtocol));

            var noAead        = await Exchange("no algorithm in common", CancellationToken,
                                               RawNtsKeRecord.NextProtocolNegotiation (RawNtsKeNextProtocols.Ntpv4),
                                               RawNtsKeRecord.AeadAlgorithmNegotiation(ProtocolOfNobody),
                                               RawNtsKeRecord.EndOfMessage());

            Check("no-common-aead", Refusals, "RFC 8915 § 4.1.5", ReportLevel.Must, "It leaves the AEAD algorithm empty where it supports none of those offered.",
                  If(noAead, noAead.Records?.Any(record => record.RecordType == RawNtsKeRecordTypes.AeadAlgorithmNegotiation && record.Body.Length > 0) != true), Seen(noAead));

            var incomplete    = await Exchange("a request without a protocol", CancellationToken,
                                               RawNtsKeRecord.AeadAlgorithmNegotiation(Aead),
                                               RawNtsKeRecord.EndOfMessage());

            Check("bad-request", Refusals, "RFC 8915 § 4.1.2, § 4.1.3", ReportLevel.Must, "It answers a request that is not complete with error 1, Bad Request.",
                  If(incomplete, ErrorOf(incomplete) == RawNtsKeErrorCodes.BadRequest), Seen(incomplete));

            #endregion

            #region Time requests that are not authentic

            if (!findings.Any(finding => finding.Id == "authentic" && finding.Outcome == ReportOutcome.Passed) || cookies.Count == 0)
                return;

            var random        = RandomNumberGenerator.GetBytes(cookies.Peek().Length);

            await ExamineNak("unreadable-cookie", "a cookie of random octets", "a cookie it cannot read",
                             RawNtsExtensionFields.BuildNtsRequest(Session.C2SKey!, random), CancellationToken);

            await ExamineNak("wrong-authenticator", "a request sealed with another key", "a request that is not sealed under the key of its cookie",
                             RawNtsExtensionFields.BuildNtsRequest(RandomNumberGenerator.GetBytes(32), cookies.Dequeue()), CancellationToken);

            #endregion

        }


        private async Task ExamineNak(String Id, String What, String Whom, RawNtpPacket Request, CancellationToken CancellationToken)
        {

            var octets     = RawNtpWriter.Write(Request);
            var answer     = await Ask(What, octets, CancellationToken) ??
                             await Ask(What + ", once more", octets, CancellationToken);

            if (answer is null)
            {
                Check($"{Id}-refused", Refusals, "RFC 8915 § 5.7", ReportLevel.Must,   $"It gives no time to {Whom}.",             true,  "no answer, twice");
                Check($"{Id}-nak",     Refusals, "RFC 8915 § 5.7", ReportLevel.Should, $"It answers {Whom} with the NTS NAK.",     false, "no answer, twice");
                return;
            }

            var reads      = RawNtpReader.TryRead(answer.Octets, out var response, out var error, RawNtpReadOptions.Lenient);
            var isNak      = reads && response!.Stratum == 0 && response.KissCode == "NTSN";

            Check($"{Id}-refused", Refusals, "RFC 8915 § 5.7", ReportLevel.Must, $"It gives no time to {Whom}.",
                  !reads || response!.Stratum == 0, reads ? $"stratum {response!.Stratum}" : error);

            Check($"{Id}-nak", Refusals, "RFC 8915 § 5.7", ReportLevel.Should, $"It answers {Whom} with the NTS NAK.",
                  isNak, reads ? $"the kiss \"{Text(response!.ReferenceIdentifier)}\"" : error);

            if (!isNak)
                return;

            Check($"{Id}-nak-form", Refusals, "RFC 8915 § 5.7", ReportLevel.Must, "This NTS NAK has no cookie and no authenticator.",
                  response!.CountOfType(RawExtensionFieldTypes.NTSCookie) == 0 &&
                  response. CountOfType(RawExtensionFieldTypes.NTSAuthenticatorAndEncrypted) == 0);

            // The RFC says so of the client only: "the client MUST verify that any KoD packets received
            // from the server contain the Unique Identifier extension field".
            var origin     = response.OriginTimestamp == Request.TransmitTimestamp;
            var identifier = response.UniqueIdentifier.AsSpan().SequenceEqual(Request.UniqueIdentifier);

            Check($"{Id}-nak-echo", Refusals, "RFC 8915 § 5.7, RFC 5905 § 8", ReportLevel.Should, "This NTS NAK echoes the request's transmit timestamp and Unique Identifier: a client this server has answered before has to discard it otherwise.",
                  origin && identifier,
                  origin && identifier                     ? null
                : !origin                                  ? "another origin timestamp"
                : response.UniqueIdentifier is null        ? "no Unique Identifier"
                                                           : "another Unique Identifier");

            Check($"{Id}-nak-size", Refusals, "RFC 8915 § 8.4", ReportLevel.Should, "This NTS NAK is no larger than the request.",
                  answer.Octets.Length <= octets.Length, $"{answer.Octets.Length} octets to {octets.Length}");

        }


        /// <summary>
        /// Whether the server completes a handshake of TLS 1.2, and what was seen.
        /// </summary>
        public static async Task<(Boolean? Speaks, String Seen)> SpeaksTls12(IPAddress          Address,
                                                                             UInt16             Port,
                                                                             String             Host,
                                                                             TimeSpan           Timeout,
                                                                             CancellationToken  CancellationToken  = default)
        {

            using var tcp      = new TcpClient(Address.AddressFamily);
            using var timeout  = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);

            timeout.CancelAfter(Timeout);

            try
            {
                await tcp.ConnectAsync(Address, Port, timeout.Token);
            }
            catch (Exception e) when (e is SocketException or OperationCanceledException && !CancellationToken.IsCancellationRequested)
            {
                return (null, "no connection");
            }

            await using var tls = new SslStream(tcp.GetStream());

            try
            {

                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
                                                        TargetHost                           = Host,
#pragma warning disable CA5398 // This is to be refused.
                                                        EnabledSslProtocols                  = SslProtocols.Tls12,
#pragma warning restore CA5398
                                                        ApplicationProtocols                 = [ RawNtsKeClient.NtsKeAlpn ],
                                                        CertificateRevocationCheckMode       = X509RevocationMode.NoCheck,
                                                        RemoteCertificateValidationCallback  = (_, _, _, _) => true
                                                    },
                                                    timeout.Token);

                return (true, $"completed a handshake of {tls.SslProtocol}");

            }
            catch (Exception e) when (e is AuthenticationException or IOException)
            {
                return (false, "refused");
            }
            catch (OperationCanceledException) when (!CancellationToken.IsCancellationRequested)
            {
                return (null, "no answer to the handshake");
            }

        }

        #endregion

        #region (private) ExamineOthers()

        /// <summary>
        /// What nobody asks of an NTS server: NTP without NTS, and NTPv5.
        /// </summary>
        private async Task ExamineOthers(CancellationToken CancellationToken)
        {

            #region NTP without NTS

            var plain       = RawNtpPacket.ClientRequest();
            var answer      = await Ask("time without NTS", RawNtpWriter.Write(plain), CancellationToken);
            var gives       = answer is not null &&
                              RawNtpReader.TryRead(answer.Octets, out var response, out _, RawNtpReadOptions.Lenient) &&
                              response!.Stratum > 0 && response.OriginTimestamp == plain.TransmitTimestamp;

            Check("plain-ntp", Others, "RFC 5905", ReportLevel.Info, "It answers NTP without NTS as well.", gives, answer is null ? "no answer" : null);

            #endregion

            #region NTPv5

            var session     = await Exchange("NTPv5", CancellationToken,
                                             RawNtsKeRecord.NextProtocolNegotiation (RawNtsKeNextProtocols.Ntpv5Draft),
                                             RawNtsKeRecord.AeadAlgorithmNegotiation(Aead),
                                             new RawNtsKeRecord(false, RawNtsKeRecordTypes.Ntpv5DraftIdentification, System.Text.Encoding.ASCII.GetBytes(RawNtpV5Draft.Identification)),
                                             RawNtsKeRecord.EndOfMessage());

            var agreed      = session.Records?.Any(record => record.RecordType == RawNtsKeRecordTypes.NextProtocolNegotiation &&
                                                             RawNtsKeCodec.ReadUInt16Body(record).Contains(RawNtsKeNextProtocols.Ntpv5Draft)) == true;

            Check("ntpv5", Others, $"{RawNtpV5Draft.Identification}, § 11", ReportLevel.Info, $"It agrees to NTPv5 ({RawNtpV5Draft.Identification}).", session.Connected ? agreed : null);

            if (!agreed || session.Records!.FirstOrDefault(record => record.RecordType == RawNtsKeRecordTypes.NewCookieForNtpv4) is not RawNtsKeRecord cookie)
                return;

            var identifier  = RandomNumberGenerator.GetBytes(32);
            var request     = RawNtpV5Packet.ClientRequest();
            var octets      = RawNtpV5Nts.Request(request, Aead, session.C2SKey!, cookie.Body, identifier);
            answer          = await Ask("time in NTPv5", octets, CancellationToken);

            String? error   = "no answer";
            RawNtpV5Nts.VerifiedResponse? verified = null;

            if (answer is not null)
                RawNtpV5Nts.TryVerifyResponse(answer.Octets, Aead, session.S2CKey!, identifier, out verified, out error);

            Check("ntpv5-time", Others, $"{RawNtpV5Draft.Identification}, § 9 step 4", ReportLevel.Should, "What it agreed to it does: an authentic answer in NTPv5, to this request, with a cookie.",
                  answer is null ? null : verified is not null && verified.Packet.Version == 5 && verified.Packet.Mode == 4 && verified.Packet.ClientCookie == request.ClientCookie && verified.Cookies.Count == 1,
                  error);

            #endregion

        }

        #endregion

        #region (private) ExamineRoughtime()

        /// <summary>
        /// Gentle RFC 10049 Roughtime compliance check using <see cref="RawRoughtimeWire"/> and
        /// <see cref="RawRoughtimeCrypto"/> (sharing zero protocol code with Norn).
        /// Sends one valid request (padded to &gt;= 1024 B over UDP) and, in non-brief UDP mode,
        /// one short unpadded request to verify the § 9.7 amplification guard.
        /// </summary>
        private async Task ExamineRoughtime(CancellationToken CancellationToken)
        {

            if (RoughtimePublicKey is null)
            {
                Check("roughtime-key", Roughtime, "RFC 10049 § 8.3", ReportLevel.Must,
                      "A pinned long-term server public key is required to verify Roughtime responses.",
                      null, "no --roughtime-pubkey provided");
                return;
            }

            var suiteName            = RawRoughtimeConstants.SuiteNameFor(RoughtimeVersion);
            var (pkSize, sigSize)    = RawRoughtimeCrypto.SizesFor(RoughtimeVersion);
            var useTcp               = RoughtimeUseTcp || RawRoughtimeConstants.IsPostQuantum(RoughtimeVersion);
            var transportLabel       = useTcp ? "TCP" : "UDP";

            if (RoughtimePublicKey.Length != pkSize)
            {
                Check("roughtime-key", Roughtime, "RFC 10049 § 8.3", ReportLevel.Must,
                      $"Pinned public key matches suite {suiteName} ({pkSize} octets).",
                      null, $"given {RoughtimePublicKey.Length} octets");
                return;
            }

            var nonce   = RandomNumberGenerator.GetBytes(RawRoughtimeConstants.NonceSize);
            var srvId   = RawRoughtimeCrypto.ServerId(RoughtimePublicKey);
            var baseMsg = RawRoughtimeWire.EncodeMessage([
                              (RawRoughtimeConstants.TagVER,  RawRoughtimeWire.UInt32ListLe(RoughtimeVersion)),
                              (RawRoughtimeConstants.TagSRV,  srvId),
                              (RawRoughtimeConstants.TagNONC, nonce),
                              (RawRoughtimeConstants.TagTYPE, RawRoughtimeWire.UInt32Le(0U))
                          ]);

            Byte[] reqMsg = baseMsg;
            if (!useTcp)
            {
                var padLen = Math.Max(0, RawRoughtimeConstants.MinUdpMessageBytes - baseMsg.Length - 8);
                padLen     = (padLen + 3) & ~3;
                reqMsg     = RawRoughtimeWire.EncodeMessage([
                                 (RawRoughtimeConstants.TagVER,  RawRoughtimeWire.UInt32ListLe(RoughtimeVersion)),
                                 (RawRoughtimeConstants.TagSRV,  srvId),
                                 (RawRoughtimeConstants.TagNONC, nonce),
                                 (RawRoughtimeConstants.TagTYPE, RawRoughtimeWire.UInt32Le(0U)),
                                 (RawRoughtimeConstants.TagZZZZ, new Byte[padLen])
                             ]);
            }

            var reqPacket = RawRoughtimeWire.WrapPacket(reqMsg);

            await Wait($"Roughtime ({suiteName} over {transportLabel} port {RoughtimePort})", CancellationToken);

            Byte[]?  respPacket = null;
            TimeSpan elapsed    = TimeSpan.Zero;
            String?  netError   = null;

            var started = Stopwatch.GetTimestamp();
            try
            {
                respPacket = useTcp
                                 ? await RawRoughtimeWire.ExchangeTcpAsync(address, RoughtimePort, reqPacket, Timeout, CancellationToken)
                                 : await RawRoughtimeWire.ExchangeUdpAsync(address, RoughtimePort, reqPacket, Timeout, CancellationToken);
                elapsed    = Stopwatch.GetElapsedTime(started);
            }
            catch (Exception e) when (e is SocketException or IOException or OperationCanceledException && !CancellationToken.IsCancellationRequested)
            {
                netError = e.Message;
            }

            Check("roughtime-reachable", Roughtime, "RFC 10049 § 5", ReportLevel.Must,
                  $"Roughtime server answers on {transportLabel} port {RoughtimePort} ({suiteName}).",
                  respPacket is not null ? true : null,
                  respPacket is not null ? $"{respPacket.Length} octets in {elapsed.TotalMilliseconds:0.1} ms" : $"no answer: {netError}");

            if (respPacket is null)
                return;

            if (!useTcp)
            {
                Check("roughtime-udp-size", Roughtime, "RFC 10049 § 9.7", ReportLevel.Must,
                      "UDP response is no larger than the request (no amplification).",
                      respPacket.Length <= reqPacket.Length,
                      $"{respPacket.Length} octets to {reqPacket.Length}");
            }

            var framedOk = RawRoughtimeWire.TryUnwrapPacket(respPacket, out var respBody, out var unwrapErr) &&
                           RawRoughtimeWire.TryParseMessage(respBody, out var top, out unwrapErr);

            Check("roughtime-framing", Roughtime, "RFC 10049 § 4, § 5", ReportLevel.Must,
                  "Response has valid ROUGHTIM packet header and strictly ascending 4-byte-aligned tags.",
                  framedOk, framedOk ? null : unwrapErr);

            if (!framedOk)
                return;

            // Parse top-level fields.
            RawRoughtimeWire.TryParseMessage(respBody, out top, out _);

            var typeOk = top.TryGetValue(RawRoughtimeConstants.TagTYPE, out var typeBytes) &&
                         typeBytes.Length == 4 &&
                         BinaryPrimitives.ReadUInt32LittleEndian(typeBytes) == 1U;
            var noncOk = top.TryGetValue(RawRoughtimeConstants.TagNONC, out var echoedNonc) &&
                         echoedNonc.AsSpan().SequenceEqual(nonce);

            Check("roughtime-type-nonc", Roughtime, "RFC 10049 § 5.2.2, § 5.2.3", ReportLevel.Must,
                  "Response carries TYPE=1 and echoes the request NONC.",
                  typeOk && noncOk,
                  !typeOk ? "TYPE is missing or != 1" : !noncOk ? "NONC mismatch" : null);

            // Parse nested SREP and CERT/DELE.
            var hasSrep = top.TryGetValue(RawRoughtimeConstants.TagSREP, out var srepRaw) &&
                          RawRoughtimeWire.TryParseMessage(srepRaw, out var srep, out _);

            UInt32  ver  = 0;
            UInt32  radi = 0;
            UInt64  midp = 0;
            Byte[]? root = null;
            Boolean srepOk = false;
            String? srepDetail = null;

            if (hasSrep && RawRoughtimeWire.TryParseMessage(srepRaw!, out srep, out _))
            {
                var hasVer  = srep.TryGetValue(RawRoughtimeConstants.TagVER,  out var verBytes)  && verBytes.Length == 4;
                var hasRadi = srep.TryGetValue(RawRoughtimeConstants.TagRADI, out var radiBytes) && radiBytes.Length == 4;
                var hasMidp = srep.TryGetValue(RawRoughtimeConstants.TagMIDP, out var midpBytes) && midpBytes.Length == 8;
                var hasRoot = srep.TryGetValue(RawRoughtimeConstants.TagROOT, out root)          && root.Length == RawRoughtimeConstants.HashSize;
                var hasVers = srep.TryGetValue(RawRoughtimeConstants.TagVERS, out var versBytes) && versBytes.Length >= 4 && (versBytes.Length & 3) == 0;

                if (hasVer)  ver  = BinaryPrimitives.ReadUInt32LittleEndian(verBytes!);
                if (hasRadi) radi = BinaryPrimitives.ReadUInt32LittleEndian(radiBytes!);
                if (hasMidp) midp = BinaryPrimitives.ReadUInt64LittleEndian(midpBytes!);

                var versContainsVer = false;
                if (hasVers)
                {
                    var count = versBytes!.Length / 4;
                    var ascending = true;
                    UInt32 prev = 0;
                    for (var i = 0; i < count; i++)
                    {
                        var v = BinaryPrimitives.ReadUInt32LittleEndian(versBytes.AsSpan(i * 4, 4));
                        if (i > 0 && v <= prev) ascending = false;
                        if (v == ver) versContainsVer = true;
                        prev = v;
                    }
                    versContainsVer &= ascending;
                }

                srepOk = hasVer && ver == RoughtimeVersion && hasRadi && radi > 0 && hasMidp && hasRoot && versContainsVer;
                if (!srepOk)
                    srepDetail = $"VER=0x{ver:X8} (expected 0x{RoughtimeVersion:X8}), RADI={radi}, VERS_ok={versContainsVer}";
            }
            else
            {
                srepDetail = "SREP missing or malformed";
            }

            Check("roughtime-srep", Roughtime, "RFC 10049 § 5.2.5", ReportLevel.Must,
                  "SREP carries offered VER (present in ascending VERS), non-zero RADI, uint64 MIDP and 32-byte ROOT.",
                  srepOk, srepDetail);

            // CERT + DELE + delegation signature.
            var hasCert = top.TryGetValue(RawRoughtimeConstants.TagCERT, out var certRaw) &&
                          RawRoughtimeWire.TryParseMessage(certRaw, out var cert, out _);

            Byte[]? onlinePubKey     = null;
            Boolean certSigOk        = false;
            Boolean windowOk         = false;
            Boolean usedCapitalTCtx  = false;
            String? certDetail       = null;

            if (hasCert && RawRoughtimeWire.TryParseMessage(certRaw!, out cert, out _) &&
                cert.TryGetValue(RawRoughtimeConstants.TagSIG,  out var certSigWire) &&
                cert.TryGetValue(RawRoughtimeConstants.TagDELE, out var deleRaw) &&
                RawRoughtimeWire.TryParseMessage(deleRaw, out var dele, out _) &&
                dele.TryGetValue(RawRoughtimeConstants.TagPUBK, out var pubkWire) &&
                dele.TryGetValue(RawRoughtimeConstants.TagMINT, out var mintBytes) && mintBytes.Length == 8 &&
                dele.TryGetValue(RawRoughtimeConstants.TagMAXT, out var maxtBytes) && maxtBytes.Length == 8)
            {
                var alignedSig = (sigSize + 3) & ~3;
                var alignedPk  = (pkSize  + 3) & ~3;
                var padOk = certSigWire.Length == alignedSig && certSigWire.Skip(sigSize).All(b => b == 0) &&
                            pubkWire.Length    == alignedPk  && pubkWire.Skip(pkSize).All(b => b == 0);

                if (padOk)
                {
                    onlinePubKey = pubkWire[..pkSize];
                    var (deleCtx, _) = RawRoughtimeCrypto.ContextsFor(RoughtimeVersion, UseAppendixBCasing: false);
                    certSigOk = RawRoughtimeCrypto.Verify(RoughtimeVersion, RoughtimePublicKey, deleCtx, deleRaw, certSigWire.AsSpan(0, sigSize));

                    if (!certSigOk && RoughtimeVersion == RawRoughtimeConstants.VerV1_Ed25519)
                    {
                        var (altDeleCtx, _) = RawRoughtimeCrypto.ContextsFor(RoughtimeVersion, UseAppendixBCasing: true);
                        certSigOk = RawRoughtimeCrypto.Verify(RoughtimeVersion, RoughtimePublicKey, altDeleCtx, deleRaw, certSigWire.AsSpan(0, sigSize));
                        usedCapitalTCtx = certSigOk;
                    }
                }
                else
                {
                    certDetail = "CERT.SIG or DELE.PUBK length/zero-padding invalid";
                }

                var mint = BinaryPrimitives.ReadUInt64LittleEndian(mintBytes);
                var maxt = BinaryPrimitives.ReadUInt64LittleEndian(maxtBytes);
                windowOk = srepOk && midp >= mint && midp <= maxt;
                if (certSigOk && !windowOk)
                    certDetail = $"MIDP {midp} outside [{mint}, {maxt}]";
            }
            else
            {
                certDetail = "CERT or DELE missing/malformed";
            }

            Check("roughtime-cert", Roughtime, "RFC 10049 § 5.2.6", ReportLevel.Must,
                  "CERT delegation signature verifies under the pinned root key and MINT <= MIDP <= MAXT.",
                  certSigOk && windowOk,
                  certSigOk && windowOk
                      ? (usedCapitalTCtx ? "signed with Appendix B / draft-19 capital-T context ('RoughTime v1 ...')" : null)
                      : certDetail ?? "delegation signature invalid");

            // Merkle inclusion proof.
            var hasIndx = top.TryGetValue(RawRoughtimeConstants.TagINDX, out var indxBytes) && indxBytes.Length == 4;
            var hasPath = top.TryGetValue(RawRoughtimeConstants.TagPATH, out var pathBytes);
            var merkleOk = hasIndx && hasPath && root is not null &&
                           RawRoughtimeCrypto.VerifyMerklePath(reqPacket, BinaryPrimitives.ReadUInt32LittleEndian(indxBytes!), pathBytes!, root);

            Check("roughtime-merkle", Roughtime, "RFC 10049 § 5.3.1", ReportLevel.Must,
                  "Merkle tree inclusion proof (INDX/PATH -> ROOT) commits to the full request packet.",
                  merkleOk, merkleOk ? null : "Merkle path or unused INDX bits invalid");

            // Top-level SREP signature under delegated online key.
            var respSigOk = false;
            if (onlinePubKey is not null && hasSrep &&
                top.TryGetValue(RawRoughtimeConstants.TagSIG, out var respSigWire) &&
                respSigWire.Length == ((sigSize + 3) & ~3) &&
                respSigWire.Skip(sigSize).All(b => b == 0))
            {
                var (_, respCtx) = RawRoughtimeCrypto.ContextsFor(RoughtimeVersion, UseAppendixBCasing: usedCapitalTCtx);
                respSigOk = RawRoughtimeCrypto.Verify(RoughtimeVersion, onlinePubKey, respCtx, srepRaw!, respSigWire.AsSpan(0, sigSize));
            }

            Check("roughtime-sig", Roughtime, "RFC 10049 § 5.2.1", ReportLevel.Must,
                  "Response SIG verifies over SREP under the delegated online public key.",
                  respSigOk, respSigOk ? null : "SREP signature invalid");

            if (srepOk)
            {
                const UInt64 maxUnixSeconds = 253_402_300_799UL;
                var representable = midp <= maxUnixSeconds;

                if (representable)
                {
                    var midpointUtc = DateTimeOffset.FromUnixTimeSeconds((Int64) midp);
                    var delta       = (midpointUtc - DateTimeOffset.UtcNow).Duration();
                    facts["Roughtime"] = $"{suiteName} (0x{RoughtimeVersion:X8}) over {transportLabel}/{RoughtimePort}, MIDP {midpointUtc:yyyy-MM-dd HH:mm:ss} UTC ± {radi} s, RTT {elapsed.TotalMilliseconds:0.1} ms";
                    Check("roughtime-clock", Roughtime, "RFC 10049 § 5.2.5", ReportLevel.Should,
                          "Reported MIDP agrees with local UTC within RADI + 60 s.",
                          delta <= TimeSpan.FromSeconds(radi + 60),
                          $"MIDP {midpointUtc:yyyy-MM-dd HH:mm:ss} UTC, delta {delta.TotalSeconds:0.1} s, RADI {radi} s");
                }
                else
                {
                    facts["Roughtime"] = $"{suiteName} (0x{RoughtimeVersion:X8}) over {transportLabel}/{RoughtimePort}, MIDP {midp} s (out of DateTimeOffset range) ± {radi} s, RTT {elapsed.TotalMilliseconds:0.1} ms";
                    Check("roughtime-clock", Roughtime, "RFC 10049 § 5.2.5", ReportLevel.Should,
                          "Reported MIDP agrees with local UTC within RADI + 60 s.",
                          false,
                          $"MIDP {midp} exceeds representable UTC timestamp range");
                }

                if (RoughtimeVersion == RawRoughtimeConstants.VerV1_Ed25519 && certSigOk)
                    facts["Roughtime ctx"] = usedCapitalTCtx
                                                 ? "RoughTime v1 ... (RFC 10049 Appendix B / draft-19)"
                                                 : "Roughtime v1 ... (RFC 10049 §§ 5.2.1/5.2.6)";
            }

            // Gentle amplification guard check (1 short unpadded UDP request in non-brief UDP mode).
            if (!Brief && !useTcp)
            {
                await Wait("Roughtime short UDP request (amplification guard)", CancellationToken);

                var shortReqPacket = RawRoughtimeWire.WrapPacket(baseMsg);
                var ampWait        = Timeout < TimeSpan.FromSeconds(2) ? Timeout : TimeSpan.FromSeconds(2);
                Boolean? noAmp     = null;
                String?  ampDetail = null;

                try
                {
                    var unexpected = await RawRoughtimeWire.ExchangeUdpAsync(address, RoughtimePort, shortReqPacket, ampWait, CancellationToken);
                    noAmp     = unexpected.Length <= shortReqPacket.Length;
                    ampDetail = $"answered {unexpected.Length} octets to a {shortReqPacket.Length}-octet UDP request";
                }
                catch (OperationCanceledException) when (!CancellationToken.IsCancellationRequested)
                {
                    noAmp     = true;
                    ampDetail = $"ignored {shortReqPacket.Length}-octet unpadded UDP request";
                }
                catch (SocketException)
                {
                    noAmp     = true;
                    ampDetail = "refused or dropped";
                }

                Check("roughtime-amplification", Roughtime, "RFC 10049 § 5.1, § 9.7", ReportLevel.Must,
                      "Server does not send a UDP response larger than a short unpadded request (no amplification).",
                      noAmp, ampDetail);
            }

        }

        #endregion

    }

}
