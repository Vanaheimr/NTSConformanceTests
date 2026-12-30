using System.Globalization;
using System.Net.Sockets;

using NTSConformance.Core.Load;

namespace NTSLoadTestCLI
{

    /// <summary>
    /// <c>nts-load-test</c>: how many requests an NTS server answers, and how long they take.
    /// </summary>
    public static class Program
    {

        private const String Usage =
            """
            nts-load-test - how many requests an NTS server of your own answers, and how long they take.

            Usage:
              nts-load-test ADDRESS [options]

            ADDRESS is a server on this machine or in a private network. A public address is refused:
            what this does to a server of somebody else's is an attack.

            Options:
              --port PORT        the UDP port of NTP                              (default 123)
              --ke-port PORT     the TCP port of NTS-KE                           (default 4460)
              --kind KIND,...    ntp, nts and ke                                  (default ntp,nts,ke)
              --clients N,...    how many ask at the same time, one after another (default 1,4,16,64; ke: 1,4)
              --seconds N        for how long each                                (default 5)
              --timeout MS       when an answer counts as lost                    (default 1000)

            Run it on another machine than the server's if you can: on the same they share its
            processors. Every client asks again as soon as it was answered. A server may limit how many
            key exchanges one address has open: Norn's allows eight, and refuses some from there on.

            Exit code: 0 every request was answered as it has to be, 1 some were not, 2 the arguments
            make no sense or there was nobody to ask.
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
        public static async Task<Int32> Run(String[]           Arguments,
                                            TextWriter         Output,
                                            TextWriter         Errors,
                                            CancellationToken  CancellationToken)
        {

            #region Arguments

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

            static Boolean Number(String text, Int32 from, Int32 to, out Int32 number)
                => Int32.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out number) && number >= from && number <= to;

            String?     server      = null;
            var         ntpPort     = 123;
            var         kePort      = 4460;
            var         seconds     = 5;
            var         timeout     = 1000;
            Int32[]?    clients     = null;
            LoadKind[]  kinds       = [ LoadKind.Ntp, LoadKind.Nts, LoadKind.KeyExchange ];

            for (var i = 0; i < Arguments.Length; i++)
            {

                var option = Arguments[i];

                if (!option.StartsWith('-'))
                {

                    if (server is not null)
                        return Fail("One server at a time.");

                    server = option;
                    continue;

                }

                if (++i == Arguments.Length)
                    return Fail($"'{option}' is unknown, or misses its value.");

                var value  = Arguments[i];
                var makes  = true;

                switch (option)
                {

                    case "--port":     makes = Number(value, 1, 65535, out ntpPort);   break;
                    case "--ke-port":  makes = Number(value, 1, 65535, out kePort);    break;
                    case "--seconds":  makes = Number(value, 1, 3600,  out seconds);   break;
                    case "--timeout":  makes = Number(value, 1, 60000, out timeout);   break;

                    case "--clients":
                        clients  = [ .. value.Split(',').Select(text => Number(text, 1, 1024, out var number) ? number : 0) ];
                        makes    = !clients.Contains(0);
                        break;

                    case "--kind":
                        var named = value.Split(',').Select(text => text switch {
                                                                        "ntp"  => LoadKind.Ntp,
                                                                        "nts"  => LoadKind.Nts,
                                                                        "ke"   => LoadKind.KeyExchange,
                                                                        _      => (LoadKind?) null
                                                                    }).ToArray();
                        makes    = !named.Contains(null);
                        kinds    = [ .. named.OfType<LoadKind>() ];
                        break;

                    default:
                        return Fail($"'{option}' is unknown.");

                }

                if (!makes)
                    return Fail($"'{value}' makes no sense for {option}.");

            }

            if (server is null)
                return Fail("Which server?");

            NtsLoadGenerator generator;

            try
            {

                var address  = System.Net.IPAddress.TryParse(server.Trim('[', ']'), out var literal)
                                   ? literal
                                   : (await System.Net.Dns.GetHostAddressesAsync(server, CancellationToken)).
                                         OrderBy(candidate => candidate.AddressFamily == AddressFamily.InterNetwork ? 0 : 1).
                                         First();

                generator    = new NtsLoadGenerator(address, (UInt16) ntpPort, (UInt16) kePort);

            }
            catch (Exception e) when (e is SocketException or InvalidOperationException or ArgumentException)
            {
                return Fail(e.Message);
            }

            #endregion

            Output.WriteLine("| Kind | Clients | Answers/s | Median | 95 % | 99 % | 99.9 % | Slowest | Lost | Wrong | This process |");
            Output.WriteLine("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");

            var good = true;

            try
            {
                foreach (var kind in kinds)
                {
                    foreach (var count in clients ?? (kind == LoadKind.KeyExchange ? [ 1, 4 ] : [ 1, 4, 16, 64 ]))
                    {

                        var result  = await generator.Run(kind, count, TimeSpan.FromSeconds(seconds), TimeSpan.FromMilliseconds(timeout), CancellationToken);

                        String Time(Double share)
                            => result.Answered > 0
                                   ? (result.Percentile(share) * 1000).ToString("0.000", CultureInfo.InvariantCulture) + " ms"
                                   : "-";

                        Output.WriteLine(String.Create(CultureInfo.InvariantCulture,
                                                       $"| {Name(kind)} | {count} | {result.PerSecond:N0} | {Time(0.5)} | {Time(0.95)} | {Time(0.99)} | {Time(0.999)} | {Time(1)} | {result.Lost} | {result.Wrong} | {result.ClientCPU / result.Elapsed:0.0} cores |"));

                        if (result.FirstProblem is not null)
                            Errors.WriteLine($"{Name(kind)} with {count} client(s): {result.FirstProblem}");

                        good &= result is { Lost: 0, Wrong: 0, Answered: > 0 };

                        CancellationToken.ThrowIfCancellationRequested();

                    }
                }
            }
            catch (InvalidOperationException e)
            {
                Errors.WriteLine(e.Message);
                return 2;
            }
            catch (OperationCanceledException)
            {
                return 1;
            }

            return good ? 0 : 1;

        }

        private static String Name(LoadKind Kind)

            => Kind switch {
                   LoadKind.Ntp  => "NTP",
                   LoadKind.Nts  => "NTS",
                   _             => "NTS-KE"
               };

    }

}
