using System.Net;
using System.Net.Sockets;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;
using org.GraphDefined.Vanaheimr.Norn.NTS;

using NTSConformance.Core;
using NTSConformance.Core.RawNtp;
using NTSConformance.Core.RawNtpOverSsh;
using NTSConformance.Core.RawNtpOverTls;
using NTSConformance.Core.RawNtpV5;
using NTSConformance.Core.RawNtsKe;

namespace NTSConformance.Server.Tests
{

    /// <summary>
    /// Sockets the server is handed rather than binds itself - what systemd does for a .socket
    /// unit: it binds the ports, starts the service on the first packet or connection, and passes
    /// the sockets on as file descriptors from 3 on (sd_listen_fds(3)). Norn takes them as
    /// <c>InheritedNTPSockets</c> (UDP, for NTP), <c>InheritedNTSKESockets</c> (listening TCP,
    /// for NTS-KE over TLS), <c>InheritedNTPOverTLSSockets</c> (listening TCP, for NTP over TLS
    /// after BSI TR-03109-5) and <c>InheritedSSHSocket</c> (one listening TCP socket, for its SSH
    /// listener).
    ///
    /// What a socket unit depends on, and so what is checked here:
    /// <list type="bullet">
    ///   <item>NTP of every kind and NTS-KE are answered on the sockets handed, also on a socket
    ///         made from a bare handle, as a service makes one from its descriptor - and NTP over
    ///         TLS and over SSH on theirs, by one server and the next;</item>
    ///   <item>the server binds no port of its own for what it was handed sockets for;</item>
    ///   <item>the key exchange names the port of the UDP socket handed, where no URL says
    ///         otherwise - a client told no port asks 123 (RFC 8915 § 4.1.8);</item>
    ///   <item>a shutdown leaves the sockets open, so the next server answers on them - and what
    ///         arrived in between, a request or a connection, waits in the socket for it;</item>
    ///   <item>the next server takes the cookies of the one before, where both keep their master
    ///         keys in the same file - a restart is no new key exchange for the clients;</item>
    ///   <item>a socket of the wrong kind is refused when the server is made, and so is one
    ///         socket handed to two listeners;</item>
    ///   <item>Norn's <c>SystemdSockets</c>, which reads LISTEN_PID, LISTEN_FDS and LISTEN_FDNAMES,
    ///         sorts them as a unit names them - and by their kind where it names none - so that
    ///         the server answers on each what it is for, and refuses a name that says nothing.</item>
    /// </list>
    ///
    /// Each test binds its sockets on loopback port 0, so no port is reserved and lost.
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Loopback)]
    public class InheritedSocketsTests
    {

        #region Answered on the sockets handed

        /// <summary>
        /// A service under systemd has no socket object, only a descriptor: it makes the socket
        /// from that, <c>new Socket(new SafeSocketHandle(3, ...))</c>, and .NET asks the operating
        /// system what kind of socket it is. A socket made that way here - from the handle of one
        /// bound elsewhere - is answered on like one .NET made: plain NTPv4, and NTS-KE over TLS
        /// followed by an authenticated NTPv4 query.
        /// </summary>
        [Test]
        public async Task SocketsMadeFromTheirHandles_AreAnswered()
        {

            using var boundUDP  = BoundUDP(IPAddress.Loopback);
            using var boundTCP  = ListeningTCP(IPAddress.Loopback);

            // As a service makes them from LISTEN_FDS: from the handle alone, which it does not own.
            using var udp       = new Socket(new SafeSocketHandle(boundUDP.Handle, ownsHandle: false));
            using var tcp       = new Socket(new SafeSocketHandle(boundTCP.Handle, ownsHandle: false));

            Assert.Multiple(() => {
                Assert.That(udp.SocketType,   Is.EqualTo(SocketType.Dgram),    "the kind of the socket made from the UDP handle");
                Assert.That(udp.ProtocolType, Is.EqualTo(ProtocolType.Udp));
                Assert.That(tcp.SocketType,   Is.EqualTo(SocketType.Stream),   "the kind of the socket made from the TCP handle");
                Assert.That(tcp.ProtocolType, Is.EqualTo(ProtocolType.Tcp));
            });

            await using var server = Made(udp, tcp);

            await server.Start();

            AssertPlainNTPv4IsAnswered(PortOf(udp));

            await AssertNTSIsAnswered(PortOf(tcp), PortOf(udp));

        }


        /// <summary>
        /// A server with NTPv5 answers it on the sockets handed as well: a plain NTPv5 request, and
        /// NTS for NTPv5 - the key exchange agreeing to it on the TCP socket and the authenticated
        /// query on the UDP one.
        /// </summary>
        [Test]
        public async Task NTPv5_IsAnsweredOnTheSocketsHanded()
        {

            using var udp  = BoundUDP(IPAddress.Loopback);
            using var tcp  = ListeningTCP(IPAddress.Loopback);

            await using var server = Made(udp, tcp, NTPv5: NTPv5Support.Draft);

            await server.Start();

            var octets = RawUdpExchange.TryExchange(RawNtpV5Packet.ClientRequest().Write(), "127.0.0.1", PortOf(udp));

            Assert.That(octets, Is.Not.Null, "no answer to a plain NTPv5 request");
            Assert.That(RawNtpV5Packet.TryRead(octets, out var response, out var error), Is.True, $"the answer is no NTPv5 message: {error}");
            Assert.Multiple(() => {
                Assert.That(response!.Version, Is.EqualTo(5), "the version of the answer");
                Assert.That(response.Mode,     Is.EqualTo(4), "the mode of the answer");
            });

            await using var client = Client(PortOf(tcp), PortOf(udp), NTPv5Support.Draft);

            using var exchange = await client.GetNTSKERecords(RequestNTSPublicKeys: false);

            Assert.That(exchange.Success,                  Is.True, $"the key exchange: {exchange.ErrorMessage}");
            Assert.That(exchange.Response!.NextProtocol,   Is.EqualTo(NTPv5Draft.NTSNextProtocolId), "the protocol agreed");

            var query = await client.QueryNTPv5(NTSKEResponse: exchange.Response, Timeout: TimeSpan.FromSeconds(10));

            Assert.Multiple(() => {
                Assert.That(query.Success,          Is.True, $"the NTPv5 query: {query.ErrorMessage}");
                Assert.That(query.IsAuthenticated,  Is.True, "the NTPv5 query was not authenticated");
            });

        }


        /// <summary>
        /// A socket unit may list several addresses - ListenDatagram and ListenStream once for each -
        /// and the service is handed a socket for each. Every one is answered: two UDP sockets on
        /// two ports, of them one of both families on [::], as systemd binds a bare port number,
        /// asked from 127.0.0.1 and ::1; and NTS-KE on two TCP sockets.
        /// </summary>
        [Test]
        public async Task EverySocketHanded_IsAnswered()
        {

            using var udp1  = BoundUDP(IPAddress.Loopback);
            using var udp2  = Socket.OSSupportsIPv6
                                  ? BoundDualModeUDP()
                                  : BoundUDP(IPAddress.Loopback);
            using var tcp1  = ListeningTCP(IPAddress.Loopback);
            using var tcp2  = ListeningTCP(IPAddress.Loopback);

            await using var server = new NTSServer(
                                         ExternalURLs:           [ URL.Parse($"udp://localhost:{PortOf(udp1)}") ],
                                         MasterKeysFilePath:     null,
                                         InheritedNTPSockets:    [ udp1, udp2 ],
                                         InheritedNTSKESockets:  [ tcp1, tcp2 ]
                                     );

            await server.Start();

            AssertPlainNTPv4IsAnswered(PortOf(udp1));
            AssertPlainNTPv4IsAnswered(PortOf(udp2));

            if (Socket.OSSupportsIPv6)
                AssertPlainNTPv4IsAnswered(PortOf(udp2), "::1", AddressFamily.InterNetworkV6);

            // The key exchange on either TCP socket; the cookies are for the NTP port advertised.
            await AssertNTSIsAnswered(PortOf(tcp1), PortOf(udp1));
            await AssertNTSIsAnswered(PortOf(tcp2), PortOf(udp1));

        }

        #endregion

        #region Nothing of its own

        /// <summary>
        /// Handed sockets for NTP and NTS-KE, the server binds neither port of its own: the ports
        /// it was given as well are left free - here taken by this test after the server started,
        /// on the wildcard address, where a socket of the server's would stand in the way. Under
        /// systemd a port of its own would be a second listener beside the unit's, or a start that
        /// fails because the unit holds it already.
        /// </summary>
        [Test]
        public async Task NoPortOfItsOwn_IsBound()
        {

            using var udp  = BoundUDP(IPAddress.Loopback);
            using var tcp  = ListeningTCP(IPAddress.Loopback);

            IPPort ntpPort;
            IPPort ntsKEPort;

            using (var reservedUDP = FreePort.ReserveUdp())
            using (var reservedTCP = FreePort.ReserveTcp())
            {
                ntpPort    = reservedUDP.Port;
                ntsKEPort  = reservedTCP.Port;
            }

            await using var server = new NTSServer(
                                         NTSKEPort:              ntsKEPort,
                                         NTSPort:                ntpPort,
                                         ExternalURLs:           [ URL.Parse($"udp://localhost:{PortOf(udp)}") ],
                                         MasterKeysFilePath:     null,
                                         InheritedNTPSockets:    [ udp ],
                                         InheritedNTSKESockets:  [ tcp ]
                                     );

            await server.Start();

            AssertPlainNTPv4IsAnswered(PortOf(udp));

            using var ownUDP = new Socket(AddressFamily.InterNetwork, SocketType.Dgram,  ProtocolType.Udp) { ExclusiveAddressUse = true };
            using var ownTCP = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { ExclusiveAddressUse = true };

            Assert.Multiple(() => {
                Assert.DoesNotThrow(() => ownUDP.Bind(new IPEndPoint(IPAddress.Any, ntpPort.  ToUInt16())), $"UDP port {ntpPort} is taken: the server bound its own NTP port");
                Assert.DoesNotThrow(() => ownTCP.Bind(new IPEndPoint(IPAddress.Any, ntsKEPort.ToUInt16())), $"TCP port {ntsKEPort} is taken: the server bound its own NTS-KE port");
            });

        }

        #endregion

        #region The port named in the key exchange

        /// <summary>
        /// RFC 8915 § 4.1.8: "If no record of this type is sent, the client SHALL assume a default
        /// of 123." A server handed a UDP socket on another port, and told no URL to advertise,
        /// names the port of that socket in an NTPv4 Port Negotiation record - and no host, for it
        /// knows none to name: the client asks the address it did the key exchange with. The
        /// server reports the ports of the sockets as its own.
        /// </summary>
        [Test]
        public async Task ThePortOfTheSocketHanded_IsNamed_WithoutAHost()
        {

            using var udp  = BoundUDP(IPAddress.Loopback);
            using var tcp  = ListeningTCP(IPAddress.Loopback);

            await using var server = new NTSServer(MasterKeysFilePath:     null,
                                                   InheritedNTPSockets:    [ udp ],
                                                   InheritedNTSKESockets:  [ tcp ]);

            await server.Start();

            var exchange = await RawNtsKeClient.ExchangeAsync("127.0.0.1", PortOf(tcp), RawNtsKeCodec.ClientRequest(), TimeSpan.FromSeconds(10));

            Assert.That(exchange.HandshakeSucceeded, Is.True, exchange.ToString());

            var ports = exchange.RecordsOfType(RawNtsKeRecordTypes.Ntpv4PortNegotiation).ToArray();

            Assert.Multiple(() => {
                Assert.That(ports,                                                                Has.Length.EqualTo(1), $"one NTPv4 Port Negotiation record\n{exchange}");
                Assert.That(ports.Length == 1 ? (UInt16) ((ports[0].Body[0] << 8) | ports[0].Body[1]) : 0,
                                                                                                  Is.EqualTo(PortOf(udp).ToUInt16()), "the port named is that of the UDP socket handed");
                Assert.That(exchange.RecordsOfType(RawNtsKeRecordTypes.Ntpv4ServerNegotiation),   Is.Empty, $"and no host\n{exchange}");
                Assert.That(server.UDPPort,                                                       Is.EqualTo(PortOf(udp)), "the UDP port the server reports");
                Assert.That(server.TCPPort,                                                       Is.EqualTo(PortOf(tcp)), "the TCP port the server reports");
            });

        }


        /// <summary>
        /// What the record is for: a client told the address of the key exchange alone, and no NTP
        /// port of its own, queries the port named - the socket handed - and is answered.
        /// </summary>
        [Test]
        public async Task AClientToldNoPort_QueriesTheSocketHanded()
        {

            using var udp  = BoundUDP(IPAddress.Loopback);
            using var tcp  = ListeningTCP(IPAddress.Loopback);

            await using var server = new NTSServer(MasterKeysFilePath:     null,
                                                   InheritedNTPSockets:    [ udp ],
                                                   InheritedNTSKESockets:  [ tcp ]);

            await server.Start();

            // No NTP_Port: told nothing, it would ask 123.
            await using var client = new NTSClient(DomainName.Localhost,
                                                   NTSKE_Port:                  PortOf(tcp),
                                                   IPVersionPreference:         IPVersionPreference.IPv4Only,
                                                   Timeout:                     TimeSpan.FromSeconds(10),
                                                   RemoteCertificateValidator:  (sender, certificate, chain, tlsClient, policyErrors)
                                                                                    => TLSValidationResult.Success());

            using var exchange = await client.GetNTSKERecords(RequestNTSPublicKeys: false);

            Assert.That(exchange.Success, Is.True, $"the key exchange: {exchange.ErrorMessage}");

            var query = await client.QueryTime(NTSKEResponse: exchange.Response!, Timeout: TimeSpan.FromSeconds(10));

            Assert.That(query.Success, Is.True, $"the NTS query to the port named: {query.ErrorMessage}");

        }


        /// <summary>
        /// A URL to advertise is what is named, also with sockets handed: the port clients reach
        /// may be another than that of the socket, where one is forwarded to it.
        /// </summary>
        [Test]
        public async Task AURLToAdvertise_IsNamedInstead()
        {

            using var udp  = BoundUDP(IPAddress.Loopback);
            using var tcp  = ListeningTCP(IPAddress.Loopback);

            await using var server = new NTSServer(ExternalURLs:           [ URL.Parse("udp://ntp.example.org:4123") ],
                                                   MasterKeysFilePath:     null,
                                                   InheritedNTPSockets:    [ udp ],
                                                   InheritedNTSKESockets:  [ tcp ]);

            await server.Start();

            var exchange = await RawNtsKeClient.ExchangeAsync("127.0.0.1", PortOf(tcp), RawNtsKeCodec.ClientRequest(), TimeSpan.FromSeconds(10));

            Assert.That(exchange.HandshakeSucceeded, Is.True, exchange.ToString());

            var ports = exchange.RecordsOfType(RawNtsKeRecordTypes.Ntpv4PortNegotiation).ToArray();
            var hosts = exchange.RecordsOfType(RawNtsKeRecordTypes.Ntpv4ServerNegotiation).ToArray();

            Assert.Multiple(() => {
                Assert.That(ports, Has.Length.EqualTo(1), $"one NTPv4 Port Negotiation record\n{exchange}");
                Assert.That(ports.Length == 1 ? (UInt16) ((ports[0].Body[0] << 8) | ports[0].Body[1]) : 0, Is.EqualTo(4123), "the port of the URL");
                Assert.That(hosts, Has.Length.EqualTo(1), $"one NTPv4 Server Negotiation record\n{exchange}");
                Assert.That(hosts.Length == 1 ? System.Text.Encoding.ASCII.GetString(hosts[0].Body) : null, Is.EqualTo("ntp.example.org"), "the host of the URL");
            });

        }


        /// <summary>
        /// A server that binds its own port names none without a URL, as before: what is bound may
        /// sit behind a port forwarded to it - 123 outside, another inside a container - and the
        /// default of 123 is then the right answer. Only a socket handed is named.
        /// </summary>
        [Test]
        public async Task APortOfItsOwn_IsNotNamed_WithoutAURL()
        {

            IPPort ntpPort;
            IPPort ntsKEPort;

            using (var reservedUDP = FreePort.ReserveUdp())
            using (var reservedTCP = FreePort.ReserveTcp())
            {
                ntpPort    = reservedUDP.Port;
                ntsKEPort  = reservedTCP.Port;
            }

            await using var server = new NTSServer(NTSKEPort:           ntsKEPort,
                                                   NTSPort:             ntpPort,
                                                   MasterKeysFilePath:  null);

            await server.Start();

            var exchange = await RawNtsKeClient.ExchangeAsync("127.0.0.1", ntsKEPort, RawNtsKeCodec.ClientRequest(), TimeSpan.FromSeconds(10));

            Assert.That(exchange.HandshakeSucceeded, Is.True, exchange.ToString());

            Assert.Multiple(() => {
                Assert.That(exchange.RecordsOfType(RawNtsKeRecordTypes.Ntpv4PortNegotiation),   Is.Empty, $"no port named\n{exchange}");
                Assert.That(exchange.RecordsOfType(RawNtsKeRecordTypes.Ntpv4ServerNegotiation), Is.Empty, $"no host named\n{exchange}");
            });

        }

        #endregion

        #region From one server to the next

        /// <summary>
        /// A shutdown leaves the sockets open, and what arrives before the next server is made
        /// waits in them: a request sent while no server runs is answered by the next one, and a
        /// key exchange connected in that time is completed by it. That is what a restart under
        /// systemd is - the unit keeps the sockets, and nothing sent in between is refused.
        /// </summary>
        [Test]
        public async Task WhatArrivesBetweenTwoServers_IsAnsweredByTheNext()
        {

            using var udp  = BoundUDP(IPAddress.Loopback);
            using var tcp  = ListeningTCP(IPAddress.Loopback);

            await using (var first = Made(udp, tcp))
            {
                await first.Start();
                AssertPlainNTPv4IsAnswered(PortOf(udp));
            }

            Assert.Multiple(() => {
                Assert.That(udp.LocalEndPoint, Is.Not.Null, "the shutdown closed the UDP socket it was handed");
                Assert.That(tcp.LocalEndPoint, Is.Not.Null, "the shutdown closed the TCP socket it was handed");
            });

            // Sent while no server runs: the request is queued in the UDP socket, the connection in
            // the backlog of the TCP one.
            using var asker       = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            var request           = RawNtpPacket.ClientRequest();

            await asker.SendAsync(RawNtpWriter.Write(request), new IPEndPoint(IPAddress.Loopback, PortOf(udp).ToUInt16()));

            await using var client = Client(PortOf(tcp), PortOf(udp));

            var keyExchange       = client.GetNTSKERecords(RequestNTSPublicKeys: false);

            await Task.Delay(TimeSpan.FromMilliseconds(300));

            Assert.That(keyExchange.IsCompleted, Is.False, "the key exchange ended before there was a server to answer it");

            await using var next  = Made(udp, tcp);

            await next.Start();

            UdpReceiveResult answer;

            try
            {
                answer = await asker.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(5));
            }
            catch (TimeoutException)
            {
                throw new AssertionException("the request sent between the two servers was not answered by the next");
            }

            Assert.That(RawNtpReader.TryRead(answer.Buffer, out var response, out var error), Is.True, $"the answer: {error}");
            Assert.That(response!.OriginTimestamp, Is.EqualTo(request.TransmitTimestamp), "the answer is not to the request sent in between");

            using var exchange = await keyExchange.WaitAsync(TimeSpan.FromSeconds(15));

            Assert.That(exchange.Success, Is.True, $"the key exchange connected in between: {exchange.ErrorMessage}");

            var query = await client.QueryTime(NTSKEResponse: exchange.Response!, Timeout: TimeSpan.FromSeconds(10));

            Assert.That(query.Success, Is.True, $"the NTS query to the next server: {query.ErrorMessage}");

        }


        /// <summary>
        /// The cookies the first server handed out are taken by the next where both keep their
        /// master keys in the same file: a client that did its key exchange before a restart goes
        /// on querying after it without another. Without the file the next server has keys of its
        /// own, and refuses the cookies of the one before - which shows that the first half checks
        /// the master keys, and not just that a query got through.
        /// </summary>
        [TestCase(true,  TestName = "TheCookiesOfTheServerBefore_AreTaken_WithTheSameMasterKeysFile")]
        [TestCase(false, TestName = "TheCookiesOfTheServerBefore_AreRefused_WithoutAMasterKeysFile")]
        public async Task TheCookiesOfTheServerBefore(Boolean SameMasterKeysFile)
        {

            using var udp       = BoundUDP(IPAddress.Loopback);
            using var tcp       = ListeningTCP(IPAddress.Loopback);

            var directory       = Directory.CreateTempSubdirectory("nts-inherited-");
            var masterKeysFile  = SameMasterKeysFile
                                      ? Path.Combine(directory.FullName, "masterKeys.json")
                                      : null;

            try
            {

                await using var client = Client(PortOf(tcp), PortOf(udp));

                NTSKEResult exchange;

                await using (var first = Made(udp, tcp, MasterKeysFilePath: masterKeysFile))
                {

                    await first.Start();

                    exchange = await client.GetNTSKERecords(RequestNTSPublicKeys: false);

                    Assert.That(exchange.Success, Is.True, $"the key exchange with the first server: {exchange.ErrorMessage}");

                }

                using var cookies = exchange;

                await using var next = Made(udp, tcp, MasterKeysFilePath: masterKeysFile);

                await next.Start();

                var query = await client.QueryTime(NTSKEResponse: cookies.Response!, Timeout: TimeSpan.FromSeconds(5));

                if (SameMasterKeysFile)
                    Assert.That(query.Success, Is.True,  $"the next server refused a cookie of the first: {query.ErrorMessage}");
                else
                    Assert.That(query.Success, Is.False, "the next server, with master keys of its own, took a cookie of the first");

            }
            finally
            {
                directory.Delete(recursive: true);
            }

        }

        #endregion

        #region NTP over TLS and SSH on the sockets handed

        /// <summary>
        /// NTP over TLS after BSI TR-03109-5 § 7 accepted on a socket handed, by one server and by
        /// the next made after it: its port is that of the socket, a request of 48 octets in a TLS
        /// connection is answered, and a shutdown leaves the socket open.
        /// </summary>
        [Test]
        public async Task NTPOverTLS_IsAnsweredOnTheSocketHanded_ByOneServerAndTheNext()
        {

            using var udp = BoundUDP(IPAddress.Loopback);
            using var tls = ListeningTCP(IPAddress.Loopback);

            for (var generation = 1; generation <= 2; generation++)
            {

                var server = new NTSServer(NTSKEOverTLS:                false,
                                           MasterKeysFilePath:          null,
                                           InheritedNTPSockets:         [ udp ],
                                           InheritedNTPOverTLSSockets:  [ tls ]);

                try
                {

                    Assert.That(server.NTPOverTLSPort, Is.EqualTo(PortOf(tls)), $"server {generation}: the NTP-over-TLS port is that of the socket handed");

                    await server.Start();

                    await using var connection = await RawNtpOverTlsConnection.ConnectAsync(PortOf(tls).ToUInt16());

                    var request  = RawNtpPacket.ClientRequest();

                    Assert.That(RawNtpReader.TryRead(await connection.ExchangeAsync(RawNtpWriter.WriteHeaderOnly(request)), out var response, out var error),
                                Is.True, $"server {generation}: {error}");

                    Assert.Multiple(() => {
                        Assert.That(response!.Mode,            Is.EqualTo(RawNtpMode.Server),         $"server {generation}: the mode of the answer over TLS");
                        Assert.That(response.OriginTimestamp,  Is.EqualTo(request.TransmitTimestamp), $"server {generation}: the answer over TLS is to another request");
                    });

                }
                finally
                {
                    await server.DisposeAsync();
                }

                Assert.That(tls.LocalEndPoint, Is.Not.Null, $"server {generation} closed the NTP-over-TLS socket it was handed");

            }

        }


        /// <summary>
        /// The SSH listener accepts on the socket handed, by one server and by the next made after
        /// it with the same host key, as a service keeps its key from one start to the next: its
        /// port is that of the socket, a client pinning the key logs in, and NTP over SSH - section
        /// 10 of the white paper "NTS Key Establishment over SSH" - is answered in the channel.
        /// </summary>
        [Test]
        public async Task NTPOverSSH_IsAnsweredOnTheSocketHanded_ByOneServerAndTheNext()
        {

            using var udp       = BoundUDP(IPAddress.Loopback);
            using var ssh       = ListeningTCP(IPAddress.Loopback);

            var       hostKey   = SshHostKey.GenerateEd25519();
            var       clientKey = SshHostKey.GenerateEd25519();

            for (var generation = 1; generation <= 2; generation++)
            {

                var server = new NTSServer(NTSKEOverTLS:        false,
                                           MasterKeysFilePath:  null,
                                           SSHHostKeys:         [ hostKey ],
                                           SSHAuthenticator:    SshUserAuthenticator.ForAuthorizedKeys(clientKey.PublicKeyBlob),
                                           NTPOverSSH:          true,
                                           InheritedNTPSockets: [ udp ],
                                           InheritedSSHSocket:  ssh);

                try
                {

                    Assert.That(server.SSHPort, Is.EqualTo(PortOf(ssh)), $"server {generation}: the SSH port is that of the socket handed");

                    await server.Start();

                    await using var connection = await SSHClient.Connect("127.0.0.1",
                                                                         PortOf(ssh),
                                                                         new SSHClientOptions {
                                                                             Username       = User_Id.Parse("ntske"),
                                                                             Credentials    = [ clientKey ],
                                                                             VerifyHostKey  = blob => blob.AsSpan().SequenceEqual(hostKey.PublicKeyBlob)
                                                                         });

                    await using var channel    = await RawNtpOverSsh.OpenAsync(connection);

                    Assert.That(channel, Is.Not.Null, $"server {generation}: the subsystem {RawNtpOverSsh.SubsystemName} was refused");

                    var request  = RawNtpPacket.ClientRequest();

                    await channel!.SendAsync(RawNtpWriter.Write(request));

                    var message  = await channel.ReceiveAsync();

                    Assert.That(message, Is.Not.Null, $"server {generation}: no answer in the channel");
                    Assert.That(RawNtpReader.TryRead(message!, out var response, out var error), Is.True, $"server {generation}: {error}");

                    Assert.Multiple(() => {
                        Assert.That(response!.Mode,            Is.EqualTo(RawNtpMode.Server),         $"server {generation}: the mode of the answer over SSH");
                        Assert.That(response.OriginTimestamp,  Is.EqualTo(request.TransmitTimestamp), $"server {generation}: the answer over SSH is to another request");
                    });

                }
                finally
                {
                    await server.DisposeAsync();
                }

                Assert.That(ssh.LocalEndPoint, Is.Not.Null, $"server {generation} closed the SSH socket it was handed");

            }

        }


        /// <summary>
        /// Handed sockets for NTP over TLS and SSH, the server binds neither port it was given as
        /// well: they are left free, as in <see cref="NoPortOfItsOwn_IsBound"/>.
        /// </summary>
        [Test]
        public async Task NoPortOfItsOwn_IsBound_ForNTPOverTLSOrSSH()
        {

            using var udp  = BoundUDP(IPAddress.Loopback);
            using var tls  = ListeningTCP(IPAddress.Loopback);
            using var ssh  = ListeningTCP(IPAddress.Loopback);

            IPPort tlsPort;
            IPPort sshPort;

            using (var reservedTLS = FreePort.ReserveTcp())
            using (var reservedSSH = FreePort.ReserveTcp())
            {
                tlsPort  = reservedTLS.Port;
                sshPort  = reservedSSH.Port;
            }

            await using var server = new NTSServer(NTSKEOverTLS:                false,
                                                   MasterKeysFilePath:          null,
                                                   NTPOverTLSPort:              tlsPort,
                                                   SSHPort:                     sshPort,
                                                   SSHAuthenticator:            SshUserAuthenticator.ForAuthorizedKeys(SshHostKey.GenerateEd25519().PublicKeyBlob),
                                                   InheritedNTPSockets:         [ udp ],
                                                   InheritedNTPOverTLSSockets:  [ tls ],
                                                   InheritedSSHSocket:          ssh);

            await server.Start();

            using var ownTLS = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { ExclusiveAddressUse = true };
            using var ownSSH = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { ExclusiveAddressUse = true };

            Assert.Multiple(() => {
                Assert.That(server.NTPOverTLSPort, Is.EqualTo(PortOf(tls)), "the NTP-over-TLS port is that of the socket handed, not the one given");
                Assert.That(server.SSHPort,        Is.EqualTo(PortOf(ssh)), "the SSH port is that of the socket handed, not the one given");
                Assert.DoesNotThrow(() => ownTLS.Bind(new IPEndPoint(IPAddress.Any, tlsPort.ToUInt16())), $"TCP port {tlsPort} is taken: the server bound its own NTP-over-TLS port");
                Assert.DoesNotThrow(() => ownSSH.Bind(new IPEndPoint(IPAddress.Any, sshPort.ToUInt16())), $"TCP port {sshPort} is taken: the server bound its own SSH port");
            });

        }

        #endregion

        #region As systemd hands them over

        /// <summary>
        /// The sockets of a unit with "ListenDatagram=", "ListenStream=" and a second
        /// "ListenStream=" named "ntp-over-tls", read as Norn's <c>SystemdSockets</c> reads
        /// LISTEN_PID, LISTEN_FDS and LISTEN_FDNAMES, each made from its handle as from a file
        /// descriptor: the two without a name of their own go by their kind, UDP to NTP and TCP to
        /// NTS-KE, the third where its name says - and each is answered for what it is.
        /// </summary>
        [Test]
        public async Task TheSocketsOfAUnit_SortedAsSystemdNamesThem_AreAnswered()
        {

            using var udp  = BoundUDP(IPAddress.Loopback);
            using var ke   = ListeningTCP(IPAddress.Loopback);
            using var tls  = ListeningTCP(IPAddress.Loopback);

            Socket[] descriptors = [ udp, ke, tls ];

            using var handed = SystemdSockets.From(Environment.ProcessId.ToString(),
                                                   "3",
                                                   "norn.socket:norn.socket:ntp-over-tls",
                                                   Environment.ProcessId,
                                                   fileDescriptor => new Socket(new SafeSocketHandle(descriptors[fileDescriptor - SystemdSockets.FirstFileDescriptor].Handle, ownsHandle: false)))!;

            Assert.That(handed, Is.Not.Null, "sockets handed to this very process");

            await using var server = new NTSServer(MasterKeysFilePath:          null,
                                                   ExternalURLs:                [ URL.Parse($"udp://localhost:{PortOf(udp)}") ],
                                                   InheritedNTPSockets:         handed.NTP,
                                                   InheritedNTSKESockets:       handed.NTSKE,
                                                   InheritedNTPOverTLSSockets:  handed.NTPOverTLS);

            await server.Start();

            AssertPlainNTPv4IsAnswered(PortOf(udp));

            await AssertNTSIsAnswered(PortOf(ke), PortOf(udp));

            await using var connection = await RawNtpOverTlsConnection.ConnectAsync(PortOf(tls).ToUInt16());

            var request  = RawNtpPacket.ClientRequest();

            Assert.That(RawNtpReader.TryRead(await connection.ExchangeAsync(RawNtpWriter.WriteHeaderOnly(request)), out var response, out var error),
                        Is.True, error);

            Assert.That(response!.OriginTimestamp, Is.EqualTo(request.TransmitTimestamp), "the answer over TLS is to another request");

        }


        /// <summary>
        /// A name of FileDescriptorName= that says nothing to Norn - "ntp-tls" for "ntp-over-tls" -
        /// is refused, rather than taken for NTS-KE by the socket's kind, where a client of NTP
        /// over TLS would meet a key exchange.
        /// </summary>
        [Test]
        public void ANameThatSaysNothing_IsRefused()
        {

            var touched = false;

            Assert.Throws<FormatException>(() => SystemdSockets.From(Environment.ProcessId.ToString(),
                                                                     "2",
                                                                     "ntp:ntp-tls",
                                                                     Environment.ProcessId,
                                                                     fileDescriptor => { touched = true; throw new InvalidOperationException(); }));

            Assert.That(touched, Is.False, "a file descriptor was made a socket before the names were read");

        }

        #endregion

        #region Sockets of the wrong kind

        /// <summary>
        /// NTP is answered on UDP alone and NTS-KE, NTP over TLS and SSH accepted on TCP alone: a
        /// unit that hands the sockets in the wrong order, or a wrong one, is refused when the
        /// server is made, before anything waits on them. So is one socket handed to two
        /// listeners, each of which would take the other's connections.
        /// </summary>
        [Test]
        public void SocketsOfTheWrongKind_AreRefused()
        {

            using var udp = BoundUDP(IPAddress.Loopback);
            using var tcp = ListeningTCP(IPAddress.Loopback);

            var authenticator = SshUserAuthenticator.ForAuthorizedKeys(SshHostKey.GenerateEd25519().PublicKeyBlob);

            Assert.Multiple(() => {
                Assert.Throws<ArgumentException>(() => new NTSServer(MasterKeysFilePath: null, InheritedNTPSockets:   [ tcp ]), "a TCP socket for NTP");
                Assert.Throws<ArgumentException>(() => new NTSServer(MasterKeysFilePath: null, InheritedNTSKESockets: [ udp ]), "a UDP socket for NTS-KE");
                Assert.Throws<ArgumentException>(() => new NTSServer(MasterKeysFilePath: null, InheritedNTPOverTLSSockets: [ udp ]), "a UDP socket for NTP over TLS");
                Assert.Throws<ArgumentException>(() => new NTSServer(MasterKeysFilePath: null, InheritedSSHSocket: udp, SSHAuthenticator: authenticator), "a UDP socket for SSH");
                Assert.Throws<ArgumentException>(() => new NTSServer(MasterKeysFilePath: null, InheritedSSHSocket: tcp), "an SSH socket without an authenticator");
                Assert.Throws<ArgumentException>(() => new NTSServer(MasterKeysFilePath: null, InheritedNTSKESockets: [ tcp ], InheritedNTPOverTLSSockets: [ tcp ]), "one socket for NTS-KE and NTP over TLS");
                Assert.Throws<ArgumentException>(() => new NTSServer(MasterKeysFilePath: null, InheritedNTSKESockets: [ tcp ], InheritedSSHSocket: tcp, SSHAuthenticator: authenticator), "one socket for NTS-KE and SSH");
            });

        }

        #endregion


        #region Helpers

        /// <summary>
        /// A server answering on the sockets given, advertising the UDP one in its key exchange.
        /// </summary>
        private static NTSServer Made(Socket        UDP,
                                      Socket        TCP,
                                      String?       MasterKeysFilePath  = null,
                                      NTPv5Support  NTPv5               = NTPv5Support.Disabled)

            => new (ExternalURLs:           [ URL.Parse($"udp://localhost:{PortOf(UDP)}") ],
                    MasterKeysFilePath:     MasterKeysFilePath,
                    NTPv5:                  NTPv5,
                    InheritedNTPSockets:    [ UDP ],
                    InheritedNTSKESockets:  [ TCP ]);


        private static NTSClient Client(IPPort        NTSKEPort,
                                        IPPort        NTPPort,
                                        NTPv5Support  NTPv5 = NTPv5Support.Disabled)

            => new (DomainName.Localhost,
                    NTSKE_Port:                  NTSKEPort,
                    NTP_Port:                    NTPPort,
                    IPVersionPreference:         IPVersionPreference.IPv4Only,
                    Timeout:                     TimeSpan.FromSeconds(10),
                    RemoteCertificateValidator:  (sender, certificate, chain, tlsClient, policyErrors)
                                                     => TLSValidationResult.Success()) {
                   NTPv5 = NTPv5
               };


        private static IPPort PortOf(Socket Socket)
            => IPPort.Parse((UInt16) ((IPEndPoint) Socket.LocalEndPoint!).Port);


        private static Socket BoundUDP(IPAddress Address)
        {
            var socket = new Socket(Address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            socket.Bind(new IPEndPoint(Address, 0));
            return socket;
        }


        /// <summary>
        /// What systemd binds for "ListenDatagram=123": one socket on [::] for both families.
        /// </summary>
        private static Socket BoundDualModeUDP()
        {
            var socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp) { DualMode = true };
            socket.Bind(new IPEndPoint(IPAddress.IPv6Any, 0));
            return socket;
        }


        private static Socket ListeningTCP(IPAddress Address)
        {
            var socket = new Socket(Address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new IPEndPoint(Address, 0));
            socket.Listen(16);
            return socket;
        }


        private static void AssertPlainNTPv4IsAnswered(IPPort         NTPPort,
                                                       String         Host    = "127.0.0.1",
                                                       AddressFamily  Family  = AddressFamily.InterNetwork)
        {

            var request  = RawNtpPacket.ClientRequest();
            var response = RawNtpExchange.TryExchange(request, Host, NTPPort, Family, TimeSpan.FromSeconds(5));

            Assert.That(response, Is.Not.Null, $"no answer from {Host} port {NTPPort} to a plain NTPv4 request");
            Assert.Multiple(() => {
                Assert.That(response!.Mode,            Is.EqualTo(RawNtpMode.Server),         $"the mode of the answer from {Host} port {NTPPort}");
                Assert.That(response.Version,          Is.EqualTo(4),                         $"the version of the answer from {Host} port {NTPPort}");
                Assert.That(response.OriginTimestamp,  Is.EqualTo(request.TransmitTimestamp), $"the answer from {Host} port {NTPPort} is to another request");
            });

        }


        private static async Task AssertNTSIsAnswered(IPPort NTSKEPort, IPPort NTPPort)
        {

            await using var client = Client(NTSKEPort, NTPPort);

            using var exchange = await client.GetNTSKERecords(RequestNTSPublicKeys: false);

            Assert.That(exchange.Success, Is.True, $"the key exchange on TCP port {NTSKEPort}: {exchange.ErrorMessage}");

            var query = await client.QueryTime(NTSKEResponse: exchange.Response!, Timeout: TimeSpan.FromSeconds(10));

            Assert.That(query.Success, Is.True, $"the NTS query on UDP port {NTPPort}: {query.ErrorMessage}");

        }

        #endregion

    }

}
