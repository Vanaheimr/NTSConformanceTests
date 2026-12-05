namespace org.GraphDefined.Vanaheimr.Norn.NTS
{
    // Diagnostic only, for measurements/udp-send-time: not part of Norn.
    public static class T3Diag
    {
        public static volatile String Mode = Environment.GetEnvironmentVariable("NORN_T3_MODE") ?? "capped";
        public static readonly System.Collections.Concurrent.ConcurrentQueue<(Int64 Took, Int64 Credited)> Sends = new();
        public static readonly System.Collections.Concurrent.ConcurrentQueue<(Int64 Took, Int64 Credited, Int64 Shortest)> ClientSends = new();
        internal static DateTime Pick(DateTime Before, DateTime After, UDPSendTime SendTime)
        {
            var t3 = Mode switch {
                         "before" => Before,
                         "after"  => After,
                         _        => SendTime.T3(Before, After)
                     };
            Sends.Enqueue(((After - Before).Ticks, (t3 - Before).Ticks));
            return t3;
        }
    }
}
