using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

using NTSConformance.Core.Fixtures;
using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtpV5;

namespace NTSConformance.Core.RawNtpOverTls
{

    /// <summary>
    /// NTP over TLS after chapter 7 of BSI TR-03109-5, as this suite speaks it: the bare 48-octet
    /// NTPv4 header of RFC 5905 Figure 8 in a TLS connection, with no length prefix and no
    /// extension fields (§ 7.1.1, REQ.TA.NTP.BuildRequest.30).
    ///
    /// <para>
    /// The TLS here is the platform's own <see cref="SslStream"/> - SChannel on Windows, OpenSSL on
    /// Linux - and the NTP codec is this suite's, so that neither shares code with Norn, whose two
    /// ends both run on BouncyCastle.
    /// </para>
    /// <para>
    /// NTPv5 is section 6.1 of the white paper "Secure Time Synchronization": each NTPv5 message goes
    /// behind a big-endian uint16 of its length, 48 to 2,047, while NTPv4 stays bare. The first octet
    /// tells which - a length below 2,048 has the bits VN 0, which no NTP message has.
    /// </para>
    /// </summary>
    public static class RawNtpOverTls
    {

        public const Int32 PacketLength    = RawNtpPacket.HeaderLength;

        /// <summary>
        /// The shortest and the longest NTPv5 message behind a length (section 6.1).
        /// </summary>
        public const Int32 MinFramedLength = 48;
        public const Int32 MaxFramedLength = 2047;


        /// <summary>
        /// The message behind its two octets of length, without checking its size: a test may want
        /// to send a wrong one.
        /// </summary>
        public static Byte[] Frame(Byte[] message)
        {

            var framed = new Byte[2 + message.Length];
            framed[0]  = (Byte) (message.Length >> 8);
            framed[1]  = (Byte)  message.Length;
            message.CopyTo(framed, 2);

            return framed;

        }


        /// <summary>
        /// Whether this first octet of a message begins a length: its bits VN (3 to 5) are 0.
        /// </summary>
        public static Boolean BeginsALength(Byte firstOctet)
            => ((firstOctet >> 3) & 0x07) == 0;


        /// <summary>
        /// Read one message in either framing. Message is null where the stream ended before one
        /// began; Error says what was wrong with what came instead of a whole one.
        /// </summary>
        public static async Task<(Byte[]? Message, Boolean Framed, String? Error)> ReadMessageAsync(Stream            stream,
                                                                                                     CancellationToken cancellationToken)
        {

            var first = await ReadUpToAsync(stream, 1, cancellationToken);

            if (first.Length == 0)
                return (null, false, null);

            if (!BeginsALength(first[0]))
            {

                var rest = await ReadUpToAsync(stream, PacketLength - 1, cancellationToken);

                return rest.Length == PacketLength - 1
                           ? ([ first[0], .. rest ], false, null)
                           : (null, false, $"a bare message ended after {1 + rest.Length} of 48 octets");

            }

            var second = await ReadUpToAsync(stream, 1, cancellationToken);

            if (second.Length == 0)
                return (null, true, "the stream ended inside a length");

            var length = (first[0] << 8) | second[0];

            if (length is < MinFramedLength or > MaxFramedLength)
                return (null, true, $"a length of {length}");

            var message = await ReadUpToAsync(stream, length, cancellationToken);

            return message.Length == length
                       ? (message, true, null)
                       : (null, true, $"a framed message ended after {message.Length} of {length} octets");

        }


        /// <summary>
        /// Read up to <paramref name="count"/> octets: as many as come until then or the end of the
        /// stream. Returns what was read - fewer when the peer closed first.
        /// </summary>
        public static async Task<Byte[]> ReadUpToAsync(Stream            stream,
                                                       Int32             count,
                                                       CancellationToken cancellationToken)
        {

            var buffer = new Byte[count];
            var read   = 0;

            while (read < count)
            {

                Int32 n;

                try
                {
                    n = await stream.ReadAsync(buffer.AsMemory(read, count - read), cancellationToken);
                }
                catch (IOException)
                {
                    break;
                }

                if (n == 0)
                    break;

                read += n;

            }

            return buffer[..read];

        }

    }


    /// <summary>
    /// A TLS connection to an NTP-over-TLS server, made with <see cref="SslStream"/>.
    /// </summary>
    public sealed class RawNtpOverTlsConnection : IAsyncDisposable
    {

        private readonly TcpClient  tcp;

        public SslStream   Tls                { get; }
        public SslProtocols Protocol          => Tls.SslProtocol;
        public X509Certificate2? ServerCertificate { get; }

        private RawNtpOverTlsConnection(TcpClient tcp, SslStream tls, X509Certificate2? serverCertificate)
        {
            this.tcp               = tcp;
            this.Tls               = tls;
            this.ServerCertificate = serverCertificate;
        }


        /// <summary>
        /// Connect and complete the handshake. Every server certificate is taken; what it was is
        /// in <see cref="ServerCertificate"/>.
        /// </summary>
        public static async Task<RawNtpOverTlsConnection> ConnectAsync(Int32                          port,
                                                                       SslProtocols                   protocols          = SslProtocols.Tls12 | SslProtocols.Tls13,
                                                                       String                         targetHost         = "localhost",
                                                                       X509Certificate2?              clientCertificate  = null,
                                                                       List<SslApplicationProtocol>?  alpn               = null,
                                                                       CancellationToken              cancellationToken  = default)
        {

            var tcp = new TcpClient(AddressFamily.InterNetwork);

            try
            {

                await tcp.ConnectAsync(IPAddress.Loopback, port, cancellationToken);

                X509Certificate2? seen = null;

                var tls = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);

                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
                                                        TargetHost                          = targetHost,
                                                        EnabledSslProtocols                 = protocols,
                                                        ApplicationProtocols                = alpn,
                                                        ClientCertificates                  = clientCertificate is null ? null : [ clientCertificate ],
                                                        LocalCertificateSelectionCallback   = clientCertificate is null
                                                                                                  ? null
                                                                                                  : (sender, host, local, remote, issuers) => clientCertificate,
                                                        RemoteCertificateValidationCallback = (sender, certificate, chain, errors) => {
                                                                                                  seen = certificate is null ? null : X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                                                                                                  return true;
                                                                                              },
                                                        CertificateRevocationCheckMode      = X509RevocationMode.NoCheck
                                                    },
                                                    cancellationToken);

                return new RawNtpOverTlsConnection(tcp, tls, seen);

            }
            catch
            {
                tcp.Dispose();
                throw;
            }

        }


        /// <summary>
        /// Send one request and read what comes back, up to 48 octets: all of them, fewer where
        /// the server closed first, none where it closed at once.
        /// </summary>
        public async Task<Byte[]> ExchangeAsync(Byte[]            request,
                                                TimeSpan?         timeout            = null,
                                                CancellationToken cancellationToken  = default)
        {

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(timeout ?? TimeSpan.FromSeconds(10));

            await Tls.WriteAsync(request, cts.Token);
            await Tls.FlushAsync(cts.Token);

            return await RawNtpOverTls.ReadUpToAsync(Tls, RawNtpOverTls.PacketLength, cts.Token);

        }


        /// <summary>
        /// Send one NTPv5 message behind its length, as section 6.1 has it, and read one message back
        /// in either framing.
        /// </summary>
        public Task<(Byte[]? Message, Boolean Framed, String? Error)> ExchangeFramedAsync(Byte[]            message,
                                                                                        TimeSpan?         timeout            = null,
                                                                                        CancellationToken cancellationToken  = default)

            => ExchangeRawAsync(RawNtpOverTls.Frame(message), timeout, cancellationToken);


        /// <summary>
        /// Send exactly these octets, and read one message back in either framing.
        /// </summary>
        public async Task<(Byte[]? Message, Boolean Framed, String? Error)> ExchangeRawAsync(Byte[]            octets,
                                                                                           TimeSpan?         timeout            = null,
                                                                                           CancellationToken cancellationToken  = default)
        {

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(timeout ?? TimeSpan.FromSeconds(10));

            await Tls.WriteAsync(octets, cts.Token);
            await Tls.FlushAsync(cts.Token);

            return await RawNtpOverTls.ReadMessageAsync(Tls, cts.Token);

        }


        public async ValueTask DisposeAsync()
        {
            try { await Tls.DisposeAsync(); } catch { }
            tcp.Dispose();
        }

    }


    /// <summary>
    /// What a client sent to <see cref="ScriptedNtpOverTlsServer"/>, and how.
    /// </summary>
    public sealed record CapturedNtpOverTlsRequest(Byte[]        Bytes,
                                                   RawNtpPacket? Packet,
                                                   DateTime      ReceivedAt,
                                                   SslProtocols  Protocol,
                                                   String        TargetHostName,
                                                   String?       NegotiatedAlpn,
                                                   String?       ClientCertificateSubject)
    {

        /// <summary>
        /// Whether the request came behind a length (section 6.1): then <see cref="Bytes"/> is the
        /// message without it.
        /// </summary>
        public Boolean          Framed                 { get; init; }

        /// <summary>
        /// The request read as NTPv5, where it came behind a length and parsed.
        /// </summary>
        public RawNtpV5Packet?  PacketV5               { get; init; }

        /// <summary>
        /// Octets the client sent after its request, while the connection was open.
        /// </summary>
        public Int32   OctetsAfterTheRequest  { get; set; }

        /// <summary>
        /// Whether the client closed the connection after it had its response.
        /// </summary>
        public Boolean ClosedByTheClient      { get; set; }

    }


    /// <summary>
    /// An NTP-over-TLS server whose answers a test writes: it records each request, hands it to
    /// the script, and sends back exactly what the script returns - a response, a truncated one,
    /// one of the wrong mode, or nothing.
    /// </summary>
    public sealed class ScriptedNtpOverTlsServer : IAsyncDisposable
    {

        #region Data

        private readonly TcpListener                                     listener;
        private readonly X509Certificate2                                certificate;
        private readonly Func<CapturedNtpOverTlsRequest, Byte[]?>        respond;
        private readonly SslProtocols                                    protocols;
        private readonly Boolean                                         requireClientCertificate;
        private readonly TimeSpan                                        delay;
        private readonly CancellationTokenSource                         shutdown     = new ();
        private readonly Lock                                            requestLock  = new ();
        private readonly List<CapturedNtpOverTlsRequest>                 requests     = [];
        private readonly List<String>                                    failures     = [];
        private readonly Task                                            acceptLoop;

        #endregion

        #region Properties

        public Int32 Port { get; }

        public IReadOnlyList<CapturedNtpOverTlsRequest> Requests
        {
            get { lock (requestLock) return [ .. requests ]; }
        }

        public CapturedNtpOverTlsRequest? LastRequest
        {
            get { lock (requestLock) return requests.Count > 0 ? requests[^1] : null; }
        }

        public IReadOnlyList<String> Failures
        {
            get { lock (requestLock) return [ .. failures ]; }
        }

        #endregion

        #region Constructor / Start

        private ScriptedNtpOverTlsServer(TcpListener                               listener,
                                         X509Certificate2                          certificate,
                                         Func<CapturedNtpOverTlsRequest, Byte[]?>  respond,
                                         SslProtocols                              protocols,
                                         Boolean                                   requireClientCertificate,
                                         TimeSpan                                  delay)
        {

            this.listener                  = listener;
            this.certificate               = certificate;
            this.respond                   = respond;
            this.protocols                 = protocols;
            this.requireClientCertificate  = requireClientCertificate;
            this.delay                     = delay;
            this.Port                      = ((IPEndPoint) listener.LocalEndpoint).Port;
            this.acceptLoop                = Task.Run(AcceptLoop);

        }


        /// <param name="certificate">The server's certificate (default: a fresh one for "ntp-tls.test").</param>
        /// <param name="respond">The script: the response to a request, or null for none (default: <see cref="Answer"/>).</param>
        /// <param name="protocols">The TLS versions offered (default: 1.2 and 1.3).</param>
        /// <param name="requireClientCertificate">Whether a client certificate is asked for.</param>
        /// <param name="delay">How long to wait before answering.</param>
        public static ScriptedNtpOverTlsServer Start(TestCertificate?                           certificate               = null,
                                                     Func<CapturedNtpOverTlsRequest, Byte[]?>?  respond                   = null,
                                                     SslProtocols?                              protocols                 = null,
                                                     Boolean                                    requireClientCertificate  = false,
                                                     TimeSpan?                                  delay                     = null)
        {

            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();

            return new ScriptedNtpOverTlsServer(listener,
                                                (certificate ?? TestCertificate.Generate("ntp-tls.test", [ "ntp-tls.test", "localhost" ], ipAddresses: [ "127.0.0.1" ])).ToDotNetWithPrivateKey(),
                                                respond ?? (request => Answer(request)),
                                                protocols ?? (SslProtocols.Tls12 | SslProtocols.Tls13),
                                                requireClientCertificate,
                                                delay ?? TimeSpan.Zero);

        }

        #endregion

        #region Answer(Request, Tweak = null, ServerClockOffset = null)

        /// <summary>
        /// A correct RFC 5905 server response to the request: stratum 1, synchronized, the request's
        /// transmit timestamp as origin, and the server's time as receive and transmit - this
        /// machine's clock plus <paramref name="serverClockOffset"/>. <paramref name="tweak"/> may
        /// change anything before it is written.
        /// </summary>
        public static Byte[] Answer(CapturedNtpOverTlsRequest  request,
                                    Action<RawNtpPacket>?      tweak              = null,
                                    TimeSpan?                  serverClockOffset  = null)
        {

            var now      = DateTime.UtcNow + (serverClockOffset ?? TimeSpan.Zero);
            var received = request.ReceivedAt + (serverClockOffset ?? TimeSpan.Zero);

            var response = new RawNtpPacket {
                               LeapIndicator       = RawNtpLeapIndicator.NoWarning,
                               Version             = 4,
                               Mode                = RawNtpMode.Server,
                               Stratum             = 1,
                               Poll                = request.Packet?.Poll ?? 0,
                               Precision           = -20,
                               RootDelay           = RawNtpTimestamp.SecondsToShort(0.010),
                               RootDispersion      = RawNtpTimestamp.SecondsToShort(0.002),
                               ReferenceTimestamp  = RawNtpTimestamp.FromDateTime(now.AddSeconds(-16)),
                               OriginTimestamp     = request.Packet?.TransmitTimestamp ?? 0,
                               ReceiveTimestamp    = RawNtpTimestamp.FromDateTime(received),
                               TransmitTimestamp   = RawNtpTimestamp.FromDateTime(now)
                           }.WithReferenceIdentifier("GPS");

            tweak?.Invoke(response);

            return RawNtpWriter.WriteHeaderOnly(response);

        }

        #endregion

        #region AnswerV5(Request, Tweak = null, ServerClockOffset = null)

        /// <summary>
        /// A correct NTPv5 response to an NTPv5 request, behind its length (section 6.1): that of
        /// <see cref="RawNtpV5Responses.Answer"/> from a server whose clock is this machine's plus
        /// <paramref name="serverClockOffset"/>. <paramref name="tweak"/> may change anything before
        /// it is written; <paramref name="bare"/> leaves the length off.
        /// </summary>
        public static Byte[] AnswerV5(CapturedNtpOverTlsRequest  request,
                                      Action<RawNtpV5Packet>?    tweak              = null,
                                      TimeSpan?                  serverClockOffset  = null,
                                      Boolean                    bare               = false)
        {

            var response = RawNtpV5Responses.Answer(request.PacketV5 ?? throw new InvalidOperationException("The request is no NTPv5 request behind a length."),
                                                    request.ReceivedAt + (serverClockOffset ?? TimeSpan.Zero),
                                                    DateTime.UtcNow    + (serverClockOffset ?? TimeSpan.Zero));

            tweak?.Invoke(response);

            var message  = response.Write();

            return bare ? message : RawNtpOverTls.Frame(message);

        }

        #endregion

        #region (private) AcceptLoop() / Serve(Client)

        private async Task AcceptLoop()
        {

            while (!shutdown.IsCancellationRequested)
            {

                TcpClient client;

                try
                {
                    client = await listener.AcceptTcpClientAsync(shutdown.Token);
                }
                catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException or SocketException)
                {
                    return;
                }

                _ = Task.Run(() => Serve(client));

            }

        }


        private async Task Serve(TcpClient client)
        {

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token);
            timeout.CancelAfter(TimeSpan.FromSeconds(30));

            try
            {

                using (client)
                await using (var tls = new SslStream(client.GetStream(), leaveInnerStreamOpen: false))
                {

                    String? clientCertificateSubject = null;

                    await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions {
                                                            ServerCertificate                   = certificate,
                                                            EnabledSslProtocols                 = protocols,
                                                            ClientCertificateRequired           = requireClientCertificate,
                                                            CertificateRevocationCheckMode      = X509RevocationMode.NoCheck,
                                                            RemoteCertificateValidationCallback = (sender, clientCertificate, chain, errors) => {
                                                                                                      clientCertificateSubject = clientCertificate?.Subject;
                                                                                                      return !requireClientCertificate || clientCertificate is not null;
                                                                                                  }
                                                        },
                                                        timeout.Token);

                    var (bytes, framed, error) = await RawNtpOverTls.ReadMessageAsync(tls, timeout.Token);
                    var receivedAt = DateTime.UtcNow;

                    if (bytes is null)
                    {
                        if (error is not null)
                            lock (requestLock)
                                failures.Add($"No whole request: {error}");
                        return;
                    }

                    var request    = new CapturedNtpOverTlsRequest(bytes,
                                                                   !framed && RawNtpReader.TryRead(bytes, out var packet, out _, RawNtpReadOptions.Lenient) ? packet : null,
                                                                   receivedAt,
                                                                   tls.SslProtocol,
                                                                   tls.TargetHostName,
                                                                   tls.NegotiatedApplicationProtocol.Protocol.Length > 0 ? tls.NegotiatedApplicationProtocol.ToString() : null,
                                                                   clientCertificateSubject) {
                                         Framed    = framed,
                                         PacketV5  = framed && RawNtpV5Packet.TryRead(bytes, out var packetV5, out _) ? packetV5 : null
                                     };

                    lock (requestLock)
                        requests.Add(request);

                    if (delay > TimeSpan.Zero)
                        await Task.Delay(delay, timeout.Token);

                    var response   = respond(request);

                    if (response is not null)
                    {
                        await tls.WriteAsync(response, timeout.Token);
                        await tls.FlushAsync(timeout.Token);
                    }

                    // What the client does after its response: a client of one request per
                    // connection says nothing more and closes.
                    using var linger = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
                    linger.CancelAfter(TimeSpan.FromSeconds(1.5));

                    try
                    {
                        var after = await RawNtpOverTls.ReadUpToAsync(tls, 4096, linger.Token);
                        request.OctetsAfterTheRequest = after.Length;
                        request.ClosedByTheClient     = true;
                    }
                    catch (OperationCanceledException)
                    {
                        request.ClosedByTheClient     = false;
                    }

                }

            }
            catch (Exception e)
            {
                lock (requestLock)
                    failures.Add($"{e.GetType().Name}: {e.Message}");
            }

        }

        #endregion

        #region DisposeAsync()

        public async ValueTask DisposeAsync()
        {

            await shutdown.CancelAsync();

            try { listener.Stop(); } catch { }

            try { await acceptLoop.WaitAsync(TimeSpan.FromSeconds(5)); } catch { }

            certificate.Dispose();
            shutdown.Dispose();

        }

        #endregion

    }

}
