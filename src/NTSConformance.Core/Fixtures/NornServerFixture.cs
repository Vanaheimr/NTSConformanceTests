using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;
using org.GraphDefined.Vanaheimr.Norn.NTS;

using HermodIPAddress = org.GraphDefined.Vanaheimr.Hermod.IPAddress;

namespace NTSConformance.Core.Fixtures
{

    /// <summary>
    /// Runs a real Norn <c>NTSServer</c> on loopback for the duration of a fixture, and hands
    /// out clients wired to it.
    ///
    /// Two details worth knowing:
    ///
    /// <para>
    /// <c>NTSServer</c> takes its ports as constructor arguments and exposes no "actually
    /// bound port" property, so it cannot bind port 0 and report back. Ports are therefore
    /// pre-reserved and the whole start sequence is retried if the reservation is lost — see
    /// <see cref="FreePort"/>.
    /// </para>
    ///
    /// <para>
    /// <c>MasterKeysFilePath</c> is always null. Left at its default the server appends its
    /// rotating cookie master keys to <c>masterKeys.json</c> in the working directory, which
    /// would leak state between test runs and, worse, persist secrets from a test process.
    /// </para>
    /// </summary>
    public sealed class NornServerFixture : IAsyncDisposable
    {

        private NornServerFixture(NTSServer server, IPPort ntsKePort, IPPort ntpPort)
        {
            Server     = server;
            NTSKEPort  = ntsKePort;
            NTPPort    = ntpPort;
        }


        public NTSServer Server    { get; }
        public IPPort    NTSKEPort { get; }
        public IPPort    NTPPort   { get; }


        /// <summary>
        /// The certificate the NTS-KE endpoint presents, when one was injected.
        /// </summary>
        public TestCertificate? Certificate { get; private init; }


        /// <summary>
        /// The TCP port of the server's SSH listener for NTS-KE over SSH, when it was given one.
        /// </summary>
        public IPPort? SSHPort { get; private init; }


        /// <summary>
        /// Start a server on free ports.
        /// </summary>
        /// <param name="masterKeyLifetime">Shorten to exercise rotation.</param>
        /// <param name="masterKeyRotationGracePeriod">How long superseded keys stay acceptable.</param>
        /// <param name="certificate">
        /// A stable certificate for the NTS-KE endpoint. Without one Norn mints a fresh
        /// self-signed certificate per connection, which no external client can be told to trust
        /// in advance.
        /// </param>
        /// <param name="externalHostName">
        /// The host name to advertise in the NTPv4 Server Negotiation record. Defaults to
        /// localhost; interop clients outside this machine need a name or address they can reach.
        /// </param>
        /// <param name="advertisedNTPPort">
        /// The port to advertise in the NTPv4 Port Negotiation record, when it should differ from
        /// the port the server actually listens on. Only a divergence between the two makes it
        /// observable whether a client follows the record or ignores it.
        /// </param>
        /// <param name="listenIPAddress">
        /// The local address to listen on. Left null the server picks its own default, which is
        /// IPv4 0.0.0.0; <c>IPvXAddress.Any</c> serves both address families.
        /// </param>
        /// <param name="timeProvider">
        /// The clock the server reads and reports. Left null it reads the real one.
        /// </param>
        /// <param name="clockResolution">
        /// The clock granularity to report, overriding what the server measures.
        /// </param>
        /// <param name="interleavedMode">
        /// Who the server answers in the RFC 9769 interleaved mode. Everyone by default, as in the
        /// server itself; switching it off is how a test shows an assertion is detecting the mode
        /// rather than something inherent in the exchange.
        /// </param>
        /// <param name="rateLimiter">
        /// An RFC 8633 § 5.4 rate limiter. Null by default, as in the server itself — every other
        /// fixture in this suite sends bursts that a limiter would be right to refuse.
        /// </param>
        /// <param name="aeadAlgorithms">
        /// The AEAD algorithms the server agrees to. Left null it uses its own default, which is
        /// narrower than what it can perform; naming one is how a test reaches an algorithm that is
        /// implemented but not yet offered.
        /// </param>
        /// <param name="sshClientKey">
        /// Give the server an SSH listener for NTS-KE over SSH as well, which this key alone may log
        /// in to — see <see cref="ConnectSshAsync"/>.
        /// </param>
        /// <param name="accessList">
        /// Who may query the server at all, RFC 8633 § 5.1. Everyone by default, as in the server
        /// itself.
        /// </param>
        /// <param name="omitPortNegotiation">
        /// Advertise the host without a port, so the key exchange sends an NTPv4 Server Negotiation
        /// record and no NTPv4 Port Negotiation record.
        /// </param>
        /// <param name="ntpv5">
        /// Whether the server answers NTPv5, after the draft Norn implements. Off by default, as in
        /// the server itself.
        /// </param>
        /// <param name="plainNtp">
        /// Whether the server answers a request without NTS at all. On by default, as in the server
        /// itself; off makes it a server of NTS alone.
        /// </param>
        /// <param name="ntpOverSsh">
        /// Whether the SSH listener offers NTP over SSH as well, the subsystem
        /// <c>ntp@open.charging.cloud</c>. Off by default, as in the server itself; needs an
        /// <paramref name="sshClientKey"/>.
        /// </param>
        /// <param name="ntpOverSshIdleTimeout">How long an NTP channel may be idle; never below the server's least.</param>
        /// <param name="keyPairs">The keys responses are signed with (white paper "Secure Time Synchronization" § 2.3); none by default.</param>
        /// <param name="publicKeyLeadTime">How long before its notBefore a key is named in the key exchange; one day by default.</param>
        /// <param name="maxNtsKeConnectionsPerClient">How many NTS-KE connections one address may have open at the same time; 8 by default.</param>
        /// <remarks>
        /// That combination is the whole of RFC 8915 § 4.1.8's default: "If no record of this type
        /// is sent, the client SHALL assume a default of 123." It looked for a while as though
        /// proving it needed a scripted key-exchange server, because Norn's own always sends both
        /// records — but it only sends the port record when the advertised URL carries one, and
        /// Hermod registers the udp scheme with no default port. A port-less URL therefore produces
        /// exactly the response the rule is about.
        /// </remarks>
        public static Task<NornServerFixture> StartAsync(TimeSpan?        masterKeyLifetime            = null,
                                                        TimeSpan?        masterKeyRotationGracePeriod  = null,
                                                        TestCertificate? certificate                   = null,
                                                        String?          externalHostName              = null,
                                                        IPPort?          advertisedNTPPort             = null,
                                                        HermodIPAddress? listenIPAddress               = null,
                                                        TimeProvider?    timeProvider                  = null,
                                                        TimeSpan?        clockResolution               = null,
                                                        InterleavedModePolicy? interleavedMode         = null,
                                                        NTPRateLimiter?  rateLimiter                   = null,
                                                        Boolean          omitPortNegotiation           = false,
                                                        IEnumerable<AEADAlgorithms>? aeadAlgorithms    = null,
                                                        ISshHostKey?     sshClientKey                  = null,
                                                        NTPAccessList?   accessList                    = null,
                                                        NTPv5Support     ntpv5                         = NTPv5Support.Disabled,
                                                        Boolean          plainNtp                      = true,
                                                        Boolean          ntpOverSsh                    = false,
                                                        TimeSpan?        ntpOverSshIdleTimeout         = null,
                                                        IEnumerable<KeyPair>? keyPairs                 = null,
                                                        TimeSpan?        publicKeyLeadTime             = null,
                                                        Int32?           maxNtsKeConnectionsPerClient  = null)

            => FreePort.WithFreePorts(async (tcpPort, udpPort) => {

                   var host   = externalHostName  ?? "localhost";
                   var port   = advertisedNTPPort ?? udpPort;

                   IPPort? sshPort = null;

                   if (sshClientKey is not null)
                       using (var reservation = FreePort.ReserveTcp())
                           sshPort = reservation.Port;

                   var server = new NTSServer(
                                    NTSKEPort:                     tcpPort,
                                    NTSPort:                       udpPort,
                                    ExternalURLs:                  [ URL.Parse(omitPortNegotiation
                                                                                      ? $"udp://{host}"
                                                                                      : $"udp://{host}:{port}") ],
                                    MasterKeysFilePath:            null,
                                    MasterKeyLifetime:             masterKeyLifetime,
                                    MasterKeyRotationGracePeriod:  masterKeyRotationGracePeriod,
                                    TLSCertificate:                certificate?.Certificate,
                                    TLSPrivateKey:                 certificate?.PrivateKey,
                                    TLSCertificateChain:           certificate?.IntermediateCertificates,
                                    ListenIPAddress:               listenIPAddress,
                                    TimeProvider:                  timeProvider,
                                    ClockResolution:               clockResolution,
                                    InterleavedMode:               interleavedMode,
                                    RateLimiter:                   rateLimiter,
                                    AccessList:                    accessList,
                                    NTPv5:                         ntpv5,
                                    PlainNTP:                      plainNtp,
                                    NTPOverSSH:                    ntpOverSsh,
                                    NTPOverSSHIdleTimeout:         ntpOverSshIdleTimeout,
                                    KeyPairs:                      keyPairs,
                                    PublicKeyLeadTime:             publicKeyLeadTime,
                                    MaxNTSKEConnectionsPerClient:  maxNtsKeConnectionsPerClient,
                                    SupportedAEADAlgorithms:       aeadAlgorithms,
                                    SSHPort:                       sshPort,
                                    SSHAuthenticator:              sshClientKey is null
                                                                       ? null
                                                                       : SshUserAuthenticator.ForAuthorizedKeys(sshClientKey.PublicKeyBlob)
                                );

                   await server.Start();

                   return new NornServerFixture(server, tcpPort, udpPort) { Certificate = certificate, SSHPort = sshPort };

               });


        /// <summary>
        /// A client pointed at this server, accepting its self-signed certificate.
        ///
        /// IPv4 is forced: the client prefers IPv6 by default, and the server's default
        /// <c>ListenIPAddress</c> is the IPv4 wildcard.
        /// </summary>
        /// <param name="timeout">How long the client waits for each leg.</param>
        /// <param name="timeProvider">
        /// The clock the client stamps its requests from — independent of the server's, which is
        /// how a client-side clock can be checked against a server that keeps correct time.
        /// </param>
        /// <param name="interleavedMode">
        /// Whether the client uses the RFC 9769 interleaved mode. Off by default, as in the client
        /// itself: it needs an association that outlives a single query.
        /// </param>
        /// <param name="aeadAlgorithms">
        /// The AEAD algorithms the client offers. Left null it offers everything it can perform, in
        /// its own order — which is how it behaves in the field. Naming one is how a test reaches an
        /// algorithm the client would not otherwise choose.
        /// </param>
        /// <param name="compliantExporterContext">
        /// Whether the client claims RFC 8915 § 5.1's exporter context for AES-128-GCM-SIV. False
        /// makes it speak chrony's older dialect on purpose, which is the only way to reach that
        /// derivation deliberately.
        /// </param>
        /// <param name="ntpv5">
        /// Whether the client's key exchange offers NTPv5, before NTPv4 and naming its draft.
        /// </param>
        public NTSClient CreateClient(TimeSpan?      timeout          = null,
                                      TimeProvider?  timeProvider     = null,
                                      Boolean        interleavedMode  = false,
                                      IEnumerable<AEADAlgorithms>? aeadAlgorithms = null,
                                      Boolean        compliantExporterContext = true,
                                      NTSCookiePoolPolicy? cookiePoolPolicy = null,
                                      NTPv5Support   ntpv5            = NTPv5Support.Disabled,
                                      NTPv5InterleavedAssociation? ntpv5Interleaved = null)

            => new (DomainName.Localhost,
                    NTSKE_Port:                  NTSKEPort,
                    NTP_Port:                    NTPPort,
                    IPVersionPreference:         IPVersionPreference.IPv4Only,
                    Timeout:                     timeout,
                    RemoteCertificateValidator:  (sender, certificate, chain, tlsClient, policyErrors)
                                                     => TLSValidationResult.Success(),
                    InterleavedMode:             interleavedMode,
                    CookiePoolPolicy:            cookiePoolPolicy,
                    OfferedAEADAlgorithms:       aeadAlgorithms,
                    CompliantAES128GCMSIVExporterContext: compliantExporterContext,
                    TimeProvider:                timeProvider) {
                   NTPv5            = ntpv5,
                   NTPv5Interleaved = ntpv5Interleaved
               };


        /// <summary>
        /// An SSH connection to the server's listener for NTS-KE over SSH, with the given key and the
        /// server's host key pinned — the whole of the server's authentication over SSH.
        /// </summary>
        /// <param name="clientKey">The key to log in with.</param>
        /// <param name="host">
        /// The loopback address to connect to: <c>::1</c> reaches a listener on
        /// <c>IPvXAddress.Any</c> from IPv6, which is how a test comes by a second client address.
        /// </param>
        /// <param name="cancellationToken">A cancellation token.</param>
        /// <exception cref="InvalidOperationException">The server was started without one.</exception>
        public ValueTask<SSHClient> ConnectSshAsync(ISshHostKey        clientKey,
                                                    String             host               = "127.0.0.1",
                                                    CancellationToken  cancellationToken  = default)
        {

            if (SSHPort is not { } sshPort)
                throw new InvalidOperationException("The server was started without an SSH listener: give StartAsync an sshClientKey.");

            var hostKey = Server.SSHHostKeys[0].PublicKeyBlob;

            return SSHClient.Connect(host,
                                     sshPort,
                                     new SSHClientOptions {
                                         Username       = User_Id.Parse("ntske"),
                                         Credentials    = [ clientKey ],
                                         VerifyHostKey  = blob => blob.AsSpan().SequenceEqual(hostKey)
                                     },
                                     cancellationToken);

        }


        /// <summary>
        /// The measured system clock resolution, for diagnostics.
        /// </summary>
        public static String DescribeClockResolution()
            => $"{NTSServer.SystemClockResolution.TotalMilliseconds:F4} ms";


        public async ValueTask DisposeAsync()
        {
            try
            {
                await Server.ShutdownAsync();
            }
            catch
            {
                // A fixture teardown must not mask the failure that is actually under investigation.
            }
        }

    }

}
