using NTSConformance.Core.Evil;
using NTSConformance.Core.RawRoughtime;

namespace EvilTimeServerCLI
{

    /// <summary>
    /// <c>evil-time-server</c>: one trick of the catalogue, until Ctrl+C, for whatever client is
    /// pointed at it.
    /// </summary>
    public static class Program
    {

        private const String Usage =
            """
            evil-time-server - an NTS server that deceives its clients, to see what they make of it.

            Usage:
              evil-time-server --list                              list all NTS/NTP and Roughtime tricks
              evil-time-server --list-roughtime                    list RFC 10049 Roughtime tricks only
              evil-time-server --trick NAME [options]              play an NTS/NTP trick, until Ctrl+C
              evil-time-server --roughtime-trick NAME [options]    play an RFC 10049 Roughtime trick (standalone or alongside --trick)

            Options:
              --address IP                   the address to listen on             (default 127.0.0.1)
              --name NAME                    a name or address clients know the server by, for its certificate;
                                             may be given more than once          (default localhost and --address)
              --ntske-port PORT              the TCP port of the key exchange     (default 4460, 0 for a free one)
              --ntp-port PORT                the UDP port of the time requests    (default 11123, 0 for a free one)
              --trust-anchor FILE            where to write the certificate authority the client has to trust
                                                                                  (default evil-time-server-ca.pem)
              --roughtime-trick NAME         play an RFC 10049 Roughtime trick    (see --list-roughtime)
              --roughtime-port PORT          the UDP+TCP port of Roughtime        (default 5319, 0 for a free one)
              --roughtime-suite NAME         Roughtime suite                      (default ed25519; also ed448,
                                             ml-dsa-44/65/87, ed25519+ml-dsa-65, ed448+ml-dsa-87, slh-dsa-sha2-128s)
              --roughtime-server-json FILE   write an RFC 10049 § 8.3 server list JSON for this Roughtime server

            A client is answered in the version of NTP it asks in, 4 or 5, the latter after
            draft-ietf-ntp-ntpv5-10, and/or in RFC 10049 Roughtime. Point nothing at it whose clock you need.
            """;


        public static async Task<Int32> Main(String[] Arguments)
        {

            using var cts = new CancellationTokenSource();

            Console.CancelKeyPress += (_, args) => {
                args.Cancel = true;
                cts.Cancel();
            };

            return await Run(Arguments, Console.Out, Console.Error, cts.Token);

        }


        /// <summary>
        /// The tool without its console, which is how a test runs it.
        /// </summary>
        /// <returns>0, or 2 where the arguments make no sense.</returns>
        public static async Task<Int32> Run(String[]           Arguments,
                                            TextWriter         Output,
                                            TextWriter         Errors,
                                            CancellationToken  CancellationToken)
        {

            // It is written to from the threads that answer.
            Output = TextWriter.Synchronized(Output);

            #region Arguments

            EvilTrick?           trick                = null;
            EvilRoughtimeTrick?  roughtimeTrick       = null;
            var                  address              = IPAddress.Loopback;
            var                  names                = new List<String>();
            UInt16               ntskePort            = 4460;
            UInt16               ntpPort              = 11123;
            UInt16               roughtimePort        = 5319;
            UInt32               roughtimeVersion     = RawRoughtimeConstants.VerV1_Ed25519;
            var                  trustAnchor          = "evil-time-server-ca.pem";
            String?              roughtimeServerJson  = null;

            Int32 Fail(String what)
            {
                Errors.WriteLine(what);
                Errors.WriteLine();
                Errors.WriteLine(Usage);
                return 2;
            }

            if (Arguments.Length == 0 || Arguments.Contains("--help"))
            {
                Output.WriteLine(Usage);
                return 0;
            }

            for (var i = 0; i < Arguments.Length; i++)
            {

                var option = Arguments[i];

                if (option == "--list")
                {
                    List(Output);
                    ListRoughtime(Output);
                    return 0;
                }

                if (option == "--list-roughtime")
                {
                    ListRoughtime(Output);
                    return 0;
                }

                if (++i == Arguments.Length)
                    return Fail($"'{option}' is unknown, or misses its value.");

                var value = Arguments[i];

                switch (option)
                {

                    case "--trick":
                        trick = EvilTricks.Find(value);
                        if (trick is null)
                            return Fail($"There is no trick '{value}'; --list has them all.");
                        break;

                    case "--roughtime-trick":
                        roughtimeTrick = EvilRoughtimeTricks.Find(value);
                        if (roughtimeTrick is null)
                            return Fail($"There is no Roughtime trick '{value}'; --list-roughtime has them all.");
                        break;

                    case "--address":
                        if (!IPAddress.TryParse(value, out address!))
                            return Fail($"'{value}' is no IP address.");
                        break;

                    case "--name":
                        names.Add(value);
                        break;

                    case "--ntske-port":
                        if (!UInt16.TryParse(value, out ntskePort))
                            return Fail($"'{value}' is no port.");
                        break;

                    case "--ntp-port":
                        if (!UInt16.TryParse(value, out ntpPort))
                            return Fail($"'{value}' is no port.");
                        break;

                    case "--roughtime-port":
                        if (!UInt16.TryParse(value, out roughtimePort))
                            return Fail($"'{value}' is no port.");
                        break;

                    case "--roughtime-suite":
                        if (!RawRoughtimeConstants.TryParseSuiteName(value, out roughtimeVersion))
                            return Fail($"'{value}' is no known Roughtime suite.");
                        break;

                    case "--roughtime-server-json":
                        roughtimeServerJson = value;
                        break;

                    case "--trust-anchor":
                        trustAnchor = value;
                        break;

                    default:
                        return Fail($"'{option}' is unknown.");

                }

            }

            if (trick is null && roughtimeTrick is null)
                return Fail("Which trick? Pass --trick NAME and/or --roughtime-trick NAME (--list has them all).");

            #endregion

            Action<String> log = what => Output.WriteLine($"{DateTime.UtcNow:HH:mm:ss.fff}  {what}");

            await using var server = trick is not null
                                         ? new EvilTimeServer(trick,
                                                              address,
                                                              names.Count > 0 ? names : null,
                                                              ntskePort,
                                                              ntpPort,
                                                              log)
                                         : null;

            await using var roughtimeServer = roughtimeTrick is not null
                                                  ? new EvilRoughtimeServer(roughtimeTrick,
                                                                            address,
                                                                            roughtimePort,
                                                                            roughtimeVersion,
                                                                            Observer: log)
                                                  : null;

            if (server is not null)
            {
                await File.WriteAllTextAsync(trustAnchor, server.TrustAnchorPem, CancellationToken);

                Output.WriteLine($"{trick!.Name}: {trick.Description}");
                Output.WriteLine($"A client {Meaning(trick.Verdict)} ({trick.Reference}).");
                Output.WriteLine();
                Output.WriteLine($"NTS-KE        {address}:{server.NTSKEPort} (TCP)");
                Output.WriteLine($"NTP           {address}:{server.NTPPort} (UDP), {Versions(trick)}{(trick.NeedsNts ? ", with NTS only" : "")}");
                Output.WriteLine($"Trust anchor  {Path.GetFullPath(trustAnchor)}");
                Output.WriteLine();
            }

            if (roughtimeServer is not null)
            {
                if (roughtimeServerJson is not null)
                    await File.WriteAllTextAsync(roughtimeServerJson, roughtimeServer.ToServerListJson(address.ToString()), CancellationToken);

                Output.WriteLine($"Roughtime ({roughtimeTrick!.Name}): {roughtimeTrick.Description}");
                Output.WriteLine($"A client {Meaning(roughtimeTrick.Verdict)} ({roughtimeTrick.Reference}).");
                Output.WriteLine();
                Output.WriteLine($"Roughtime UDP {address}:{roughtimeServer.UdpPort}");
                Output.WriteLine($"Roughtime TCP {address}:{roughtimeServer.TcpPort}");
                Output.WriteLine($"Roughtime key ({roughtimeServer.SuiteName}, 0x{roughtimeServer.VersionId:X8}): {roughtimeServer.PublicKeyBase64}");
                if (roughtimeServerJson is not null)
                    Output.WriteLine($"Server JSON   {Path.GetFullPath(roughtimeServerJson)}");
                Output.WriteLine();
            }

            try
            {
                await Task.Delay(Timeout.Infinite, CancellationToken);
            }
            catch (OperationCanceledException)
            { }

            Output.WriteLine();
            if (server is not null)
                Output.WriteLine($"{server.KeyExchangesAnswered} key exchange(s), {server.TimeRequestsAnswered} time request(s) answered, " +
                                 $"{server.CookiesSpentTwice} cookie(s) spent more than once, the planted one {server.PlantedCookiesReceived} time(s).");
            if (roughtimeServer is not null)
                Output.WriteLine($"{roughtimeServer.RequestsAnswered} Roughtime request(s) answered.");

            return 0;

        }


        private static void List(TextWriter Output)
        {

            foreach (var trick in EvilTricks.All)
            {
                Output.WriteLine($"{trick.Name}  [{Versions(trick)}{(trick.NeedsNts ? ", NTS only" : "")}]");
                Output.WriteLine($"    {trick.Description}");
                Output.WriteLine($"    A client {Meaning(trick.Verdict)} ({trick.Reference}).");
                Output.WriteLine();
            }

        }


        private static void ListRoughtime(TextWriter Output)
        {

            Output.WriteLine("Roughtime tricks (RFC 10049, --roughtime-trick NAME):");
            Output.WriteLine();

            foreach (var trick in EvilRoughtimeTricks.All)
            {
                Output.WriteLine($"{trick.Name}  [RFC 10049 Roughtime]");
                Output.WriteLine($"    {trick.Description}");
                Output.WriteLine($"    A client {Meaning(trick.Verdict)} ({trick.Reference}).");
                Output.WriteLine();
            }

        }


        private static String Versions(EvilTrick Trick)
            => String.Join(" and ", new[] { 4, 5 }.Where(Trick.Speaks).Select(version => $"NTPv{version}"));

        private static String Meaning(EvilVerdict Verdict)

            => Verdict switch {
                   EvilVerdict.Believe            => "measures this time",
                   EvilVerdict.MustRefuse         => "has to refuse this",
                   EvilVerdict.ShouldRefuse       => "can tell, and should refuse this",
                   EvilVerdict.TrueTimeOrNothing  => "takes the true time from this, or nothing",
                   _                              => "cannot tell from this server alone"
               };

    }

}
