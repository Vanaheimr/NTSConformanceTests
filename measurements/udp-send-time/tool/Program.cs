using System.Diagnostics;
using System.Globalization;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;

CultureInfo.DefaultThreadCurrentCulture = CultureInfo.InvariantCulture;
CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;

var samples = args.Length > 0 ? Int32.Parse(args[0]) : 400;
var rounds  = args.Length > 1 ? Int32.Parse(args[1]) : 3;
var modes   = args.Length > 2 ? args[2].Split(',') : new[] { "before", "capped", "after" };
var tcpPort = IPPort.Parse(24461);
var udpPort = IPPort.Parse(24124);

var server = new NTSServer(NTSKEPort: tcpPort, NTSPort: udpPort, MasterKeysFilePath: null, NTPv5: NTPv5Support.Draft);
await server.Start();

NTSClient Client(Boolean v4Interleaved = false, Boolean v5Interleaved = false)
    => new (DomainName.Localhost, NTSKE_Port: tcpPort, NTP_Port: udpPort, IPVersionPreference: IPVersionPreference.IPv4Only,
            Timeout: TimeSpan.FromSeconds(5), InterleavedMode: v4Interleaved) {
           NTPv5Interleaved = v5Interleaved ? new NTPv5InterleavedAssociation() : null
       };

const Double MsPerNTPUnit = 1000.0 / 4294967296.0;
static Double Ms(UInt64 a, UInt64 b) => ((Int64) (a - b)) * MsPerNTPUnit;

async Task<List<(Double Delay, Double Offset, Double T3Late)>> Measure(Func<Task<(Double, Double, Double)?>> query)
{
    var list = new List<(Double, Double, Double)>();
    for (var i = 0; i < 8; i++) await query();
    var fails = 0;
    while (list.Count < samples && fails < 100)
    {
        if (await query() is { } s) list.Add(s); else fails++;
        await Task.Delay(20);
    }
    return list;
}

static Double Pct(IEnumerable<Double> v, Double p) { var s = v.Order().ToList(); return s.Count == 0 ? Double.NaN : s[(Int32) Math.Round(p * (s.Count - 1))]; }

static List<(Double Delay, Double Offset, Double T3Late)> Filtered(List<(Double Delay, Double Offset, Double T3Late)> s)
{
    var f = new List<(Double, Double, Double)>();
    for (var end = 8; end <= s.Count; end++) f.Add(s.Skip(end - 8).Take(8).MinBy(x => x.Delay));
    return f;
}

var paths = new (String Name, Func<NTSClient> Make, Func<NTSClient, Task<(Double, Double, Double)?>> Query)[] {
    ("NTP basic",          () => Client(),                    async c => { var r = await c.QueryTime(); return r.Success && r.Response is { RoundTripDelay: TimeSpan d, ClockOffset: TimeSpan o, TransmitTimestamp: UInt64 t3, DestinationTimestamp: UInt64 t4 } ? (d.TotalMilliseconds, o.TotalMilliseconds, Ms(t3, t4)) : null; }),
    ("NTP interleaved",    () => Client(v4Interleaved: true), async c => { var r = await c.QueryTime(); return r.Success && r.InterleavedMeasurement is { } m ? (m.RoundtripDelay.TotalMilliseconds, m.ClockOffset.TotalMilliseconds, Ms(m.T3, m.T4)) : null; }),
    ("NTPv5 basic",        () => Client(),                    async c => { var r = await c.QueryNTPv5(); return r.Success && r.Measurement is { Interleaved: false } m ? (m.Delay.TotalMilliseconds, m.Offset.TotalMilliseconds, (m.T3 - m.T4).TotalMilliseconds) : null; }),
    ("NTPv5 interleaved",  () => Client(v5Interleaved: true), async c => { var r = await c.QueryNTPv5(); return r.Success && r.Measurement is { Interleaved: true } m ? (m.Delay.TotalMilliseconds, m.Offset.TotalMilliseconds, (m.T3 - m.T4).TotalMilliseconds) : null; }),
};

Console.WriteLine($"{Environment.OSVersion}, {Environment.ProcessorCount} processors; {samples} samples per path, {rounds} rounds; ms");
Console.WriteLine("round | T3 mode | path | delay med | offset med (bias) | filtered offset med | filtered |err| p95 | T3>T4 | server send med/p95 (us) | credited med (us) | client T1");
for (var round = 1; round <= rounds; round++)
foreach (var mode in modes)
{
    T3Diag.Mode = mode;
    foreach (var (name, make, query) in paths)
    {
        if (mode != modes[0] && name.EndsWith("basic")) continue;   // the basic mode does not use T3Diag
        while (T3Diag.Sends.TryDequeue(out _)) { }
        while (T3Diag.ClientSends.TryDequeue(out _)) { }
        var c = make();
        var s = await Measure(() => query(c));
        var sends = T3Diag.Sends.ToArray();
        var csends = T3Diag.ClientSends.ToArray();
        var f = Filtered(s);
        Console.WriteLine($"{round} | {(name.EndsWith("basic") ? "-" : mode)} | {name} | {Pct(s.Select(x => x.Delay), .5):0.000} | {Pct(s.Select(x => x.Offset), .5):+0.000;-0.000} | {Pct(f.Select(x => x.Offset), .5):+0.000;-0.000} | {Pct(f.Select(x => Math.Abs(x.Offset)), .95):0.000} | {s.Count(x => x.T3Late > 0)} | {Pct(sends.Select(x => x.Took / 10.0), .5):0}/{Pct(sends.Select(x => x.Took / 10.0), .95):0} | {Pct(sends.Select(x => x.Credited / 10.0), .5):0} | client send med {Pct(csends.Select(x => x.Took / 10.0), .5):0} credited med {Pct(csends.Select(x => x.Credited / 10.0), .5):0} median {(csends.Length > 0 ? csends[^1].Shortest / 10.0 : Double.NaN):0.0} us");
    }
}
await server.ShutdownAsync();
