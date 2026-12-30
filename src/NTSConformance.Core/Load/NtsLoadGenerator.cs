using System.Buffers.Binary;
using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Cryptography;

using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtsKe;

using DotNetIPAddress = System.Net.IPAddress;

namespace NTSConformance.Core.Load
{

    /// <summary>
    /// What a server is to be loaded with.
    /// </summary>
    public enum LoadKind
    {

        /// <summary>
        /// NTPv4 without NTS: what the sockets and the server's loop cost.
        /// </summary>
        Ntp,

        /// <summary>
        /// NTPv4 under NTS: a cookie to open and two authenticators for every request.
        /// </summary>
        Nts,

        /// <summary>
        /// Key exchanges: a TCP connection and a TLS handshake each.
        /// </summary>
        KeyExchange

    }


    /// <summary>
    /// What came of a load.
    /// </summary>
    /// <param name="Kind">What was sent.</param>
    /// <param name="Clients">How many asked at the same time.</param>
    /// <param name="Elapsed">For how long.</param>
    /// <param name="Answered">Requests that were answered as they have to be.</param>
    /// <param name="Lost">Requests without an answer in time; of key exchanges those that failed.</param>
    /// <param name="Wrong">Answers that were not: to another request, a kiss, not authentic.</param>
    /// <param name="FirstProblem">The first of those, in words.</param>
    /// <param name="Latencies">How long each answer took, in seconds, in ascending order.</param>
    /// <param name="ClientCPU">The processor time this process took meanwhile, all of it.</param>
    public sealed record LoadResult(LoadKind   Kind,
                                    Int32      Clients,
                                    TimeSpan   Elapsed,
                                    Int64      Answered,
                                    Int64      Lost,
                                    Int64      Wrong,
                                    String?    FirstProblem,
                                    Double[]   Latencies,
                                    TimeSpan   ClientCPU)
    {

        public Double PerSecond
            => Answered / Elapsed.TotalSeconds;

        /// <summary>
        /// Within how many seconds the given share of the answers came.
        /// </summary>
        public Double Percentile(Double Share)
            => Latencies.Length == 0
                   ? Double.NaN
                   : Latencies[Math.Clamp((Int32) Math.Ceiling(Share * Latencies.Length) - 1, 0, Latencies.Length - 1)];

    }


    /// <summary>
    /// Loads an NTS server with as many clients as it is told, each of which asks again as soon as it
    /// was answered.
    /// </summary>
    /// <remarks>
    /// <para>
    /// It asks no server on a public address, and has no switch for that: a program that sends as fast
    /// as it can is a tool to find out what a server of one's own carries, and to a server of somebody
    /// else's it is an attack.
    /// </para>
    /// <para>
    /// A client that waits for its answer cannot send more than the server answers. So this says how
    /// many requests a server answers with so many clients waiting, and how long they wait; it does
    /// not say what becomes of a server that is sent more than it can take.
    /// </para>
    /// </remarks>
    public sealed class NtsLoadGenerator
    {

        #region Data

        /// <summary>
        /// How many requests a client makes in advance, and sends in turn. A server keeps no list of
        /// the cookies it has seen, so it has the same work with each; and the client has none, so that
        /// what is measured is the server.
        /// </summary>
        private const Int32 RequestsPerClient  = 32;

        /// <summary>
        /// Of how many answers one has its authenticator checked.
        /// </summary>
        private const Int32 VerifyOneOf        = 64;

        private readonly DotNetIPAddress address;
        private readonly UInt16          ntpPort;
        private readonly UInt16          kePort;

        #endregion

        #region Constructor(s)

        /// <param name="Address">Where the server is: this machine, or a private network.</param>
        /// <param name="NTPPort">Its UDP port.</param>
        /// <param name="KeyExchangePort">Its TCP port of NTS-KE.</param>
        /// <exception cref="ArgumentException">The address is a public one.</exception>
        public NtsLoadGenerator(DotNetIPAddress Address, UInt16 NTPPort, UInt16 KeyExchangePort)
        {

            if (!IsPrivate(Address))
                throw new ArgumentException($"{Address} is a public address: only a server on this machine or in a private network is loaded.");

            this.address  = Address;
            this.ntpPort  = NTPPort;
            this.kePort   = KeyExchangePort;

        }

        #endregion


        #region (static) IsPrivate(Address)

        /// <summary>
        /// Whether the address is that of this machine or of a private network: loopback, RFC 1918,
        /// link-local (RFC 3927, RFC 4291) or unique local (RFC 4193).
        /// </summary>
        public static Boolean IsPrivate(DotNetIPAddress Address)
        {

            if (Address.IsIPv4MappedToIPv6)
                Address = Address.MapToIPv4();

            if (DotNetIPAddress.IsLoopback(Address))
                return true;

            if (Address.AddressFamily == AddressFamily.InterNetworkV6)
                return Address.IsIPv6LinkLocal || Address.IsIPv6UniqueLocal;

            var octets = Address.GetAddressBytes();

            return octets[0] == 10                               ||
                  (octets[0] == 172 && (octets[1] & 0xF0) == 16) ||
                  (octets[0] == 192 && octets[1] == 168)         ||
                  (octets[0] == 169 && octets[1] == 254);

        }

        #endregion

        #region Run(Kind, Clients, Duration, Timeout = 1 s)

        /// <summary>
        /// Load the server.
        /// </summary>
        /// <param name="Kind">With what.</param>
        /// <param name="Clients">By how many at once.</param>
        /// <param name="Duration">For how long.</param>
        /// <param name="Timeout">When an answer counts as lost; of a key exchange ten times that.</param>
        public async Task<LoadResult> Run(LoadKind           Kind,
                                          Int32              Clients,
                                          TimeSpan           Duration,
                                          TimeSpan?          Timeout            = null,
                                          CancellationToken  CancellationToken  = default)
        {

            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(Clients);

            var timeout   = Timeout ?? TimeSpan.FromSeconds(1);

            // Before the clock runs, and one after the other: the key exchanges are not what is measured.
            var requests  = new List<PreparedRequest[]>();

            if (Kind != LoadKind.KeyExchange)
            {
                for (var i = 0; i < Clients; i++)
                {
                    CancellationToken.ThrowIfCancellationRequested();
                    requests.Add(Kind == LoadKind.Nts ? await PrepareNts() : PreparePlain());
                }
            }

            using var process  = Process.GetCurrentProcess();
            var       cpu      = process.TotalProcessorTime;
            var       started  = Stopwatch.GetTimestamp();
            var       end      = started + (Int64) (Duration.TotalSeconds * Stopwatch.Frequency);

            // Threads of their own, as the pool would add them one by one over many seconds.
            var tallies        = await Task.WhenAll(
                                           Enumerable.Range(0, Clients).
                                                      Select(i => Task.Factory.StartNew(
                                                                      () => Kind == LoadKind.KeyExchange
                                                                                ? ExchangeKeys(end, timeout * 10, CancellationToken)
                                                                                : AskForTime  (requests[i], end, timeout, CancellationToken),
                                                                      CancellationToken.None,
                                                                      TaskCreationOptions.LongRunning,
                                                                      TaskScheduler.Default
                                                                  )));

            var elapsed        = Stopwatch.GetElapsedTime(started);

            process.Refresh();

            var latencies      = tallies.SelectMany(tally => tally.Latencies).ToArray();
            Array.Sort(latencies);

            return new LoadResult(Kind,
                                  Clients,
                                  elapsed,
                                  latencies.Length,
                                  tallies.Sum(tally => tally.Lost),
                                  tallies.Sum(tally => tally.Wrong),
                                  tallies.Select(tally => tally.FirstProblem).FirstOrDefault(problem => problem is not null),
                                  latencies,
                                  process.TotalProcessorTime - cpu);

        }

        #endregion


        #region (private) Requests, and what a client counts

        /// <param name="Octets">The request.</param>
        /// <param name="Transmit">Its transmit timestamp, by which the answer is known.</param>
        /// <param name="Identifier">Its Unique Identifier, and the key of its answer; null without NTS.</param>
        private sealed record PreparedRequest(Byte[] Octets, UInt64 Transmit, Byte[]? Identifier = null, Byte[]? S2CKey = null);

        private sealed class Tally
        {

            public List<Double>  Latencies     { get; } = [];
            public Int64         Lost          { get; private set; }
            public Int64         Wrong         { get; private set; }
            public String?       FirstProblem  { get; private set; }

            public void HasLost (String how)   { Lost++;  FirstProblem ??= how; }
            public void IsWrong (String how)   { Wrong++; FirstProblem ??= how; }

        }

        /// <summary>
        /// A request whose transmit timestamp is random, so that no two are the same, whoever sends them.
        /// </summary>
        private static RawNtpPacket Request()
        {

            var request = RawNtpPacket.ClientRequest();

            request.TransmitTimestamp = BinaryPrimitives.ReadUInt64BigEndian(RandomNumberGenerator.GetBytes(8)) | 1;

            return request;

        }

        private static PreparedRequest[] PreparePlain()

            => [ .. Enumerable.Range(0, RequestsPerClient).Select(_ => {
                        var request = Request();
                        return new PreparedRequest(RawNtpWriter.Write(request), request.TransmitTimestamp);
                    }) ];

        private async Task<PreparedRequest[]> PrepareNts()
        {

            var session = await RawNtsKeTlsClient.ExchangeAsync(address, kePort, address.ToString(), RawNtsKeCodec.ClientRequest(), TimeSpan.FromSeconds(10));
            var cookies = session.Records?.Where(record => record.RecordType == RawNtsKeRecordTypes.NewCookieForNtpv4).Select(record => record.Body).ToArray() ?? [];

            if (cookies.Length == 0)
                throw new InvalidOperationException($"No cookies from {address}:{kePort}: {session.Diagnosis ?? "the server gave none"}");

            return [ .. Enumerable.Range(0, RequestsPerClient).Select(i => {

                            var request     = Request();
                            var identifier  = RandomNumberGenerator.GetBytes(32);

                            request.ExtensionFields.Add(RawNtsExtensionFields.UniqueIdentifier(identifier));
                            request.ExtensionFields.Add(RawNtsExtensionFields.NtsCookie(cookies[i % cookies.Length]));
                            RawNtsExtensionFields.AppendAuthenticator(request, session.C2SKey!, plaintextFields: null);

                            return new PreparedRequest(RawNtpWriter.Write(request), request.TransmitTimestamp, identifier, session.S2CKey);

                        }) ];

        }

        #endregion

        #region (private) AskForTime(Requests, End, Timeout, CancellationToken)

        private Tally AskForTime(PreparedRequest[] Requests, Int64 End, TimeSpan Timeout, CancellationToken CancellationToken)
        {

            var tally         = new Tally();
            var buffer        = new Byte[2048];

            using var socket  = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);

            socket.ReceiveTimeout = Math.Max(1, (Int32) Timeout.TotalMilliseconds);
            socket.Connect(address, ntpPort);

            for (var i = 0; !CancellationToken.IsCancellationRequested && Stopwatch.GetTimestamp() < End; i++)
            {

                var request   = Requests[i % Requests.Length];
                var sentAt    = Stopwatch.GetTimestamp();

                try
                {

                    socket.Send(request.Octets);

                    while (true)
                    {

                        var length   = socket.Receive(buffer);
                        var elapsed  = Stopwatch.GetElapsedTime(sentAt);

                        // The late answer to an earlier request, which was counted as lost.
                        if (length >= 48 && BinaryPrimitives.ReadUInt64BigEndian(buffer.AsSpan(24)) != request.Transmit && elapsed < Timeout)
                            continue;

                        var problem  = ProblemOf(buffer.AsSpan(0, length), request, Verify: i % VerifyOneOf == 0);

                        if (problem is null)
                            tally.Latencies.Add(elapsed.TotalSeconds);
                        else
                            tally.IsWrong(problem);

                        break;

                    }

                }
                catch (SocketException e)
                {

                    tally.HasLost(e.SocketErrorCode == SocketError.TimedOut
                                      ? $"no answer within {Timeout.TotalMilliseconds:0} ms"
                                      : e.SocketErrorCode.ToString());

                    // Where nobody listens the refusal comes at once, and would be all that is measured.
                    if (e.SocketErrorCode != SocketError.TimedOut)
                        Thread.Sleep(10);

                }

            }

            return tally;

        }


        private static String? ProblemOf(ReadOnlySpan<Byte> Answer, PreparedRequest Request, Boolean Verify)
        {

            if (Answer.Length < 48 || (Answer[0] & 0x07) != RawNtpMode.Server)
                return "no NTP response";

            if (BinaryPrimitives.ReadUInt64BigEndian(Answer[24..]) != Request.Transmit)
                return "the answer to another request";

            if (Answer[1] == 0)
                return $"the kiss \"{System.Text.Encoding.ASCII.GetString(Answer[12..16])}\"";

            if (Request.Identifier is null)
                return null;

            if (Answer.IndexOf(Request.Identifier) < 0)
                return "a response without the Unique Identifier of its request";

            if (!Verify)
                return null;

            return RawNtpReader.TryRead(Answer.ToArray(), out var response, out var error) &&
                   RawNtsExtensionFields.TryVerifyAuthenticator(response!, Request.S2CKey!, out var fields, out error) &&
                   fields!.Any(field => field.FieldType == RawExtensionFieldTypes.NTSCookie)
                       ? null
                       : $"not authentic, or without a cookie: {error}";

        }

        #endregion

        #region (private) ExchangeKeys(End, Timeout, CancellationToken)

        private Tally ExchangeKeys(Int64 End, TimeSpan Timeout, CancellationToken CancellationToken)
        {

            var tally = new Tally();

            while (!CancellationToken.IsCancellationRequested && Stopwatch.GetTimestamp() < End)
            {

                var startedAt  = Stopwatch.GetTimestamp();
                var session    = RawNtsKeTlsClient.Exchange(address, kePort, address.ToString(), RawNtsKeCodec.ClientRequest(), Timeout);

                if (session.Records?.Any(record => record.RecordType == RawNtsKeRecordTypes.NewCookieForNtpv4) == true)
                    tally.Latencies.Add(Stopwatch.GetElapsedTime(startedAt).TotalSeconds);

                else if (session.Records is null)
                    tally.HasLost(session.Diagnosis ?? "no response");

                else
                    tally.IsWrong("a response without a cookie");

            }

            return tally;

        }

        #endregion

    }

}
