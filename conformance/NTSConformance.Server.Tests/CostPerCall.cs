using System.Diagnostics;

namespace NTSConformance.Server.Tests
{

    /// <summary>
    /// What one call costs, on a machine that has other things to do as well.
    /// </summary>
    /// <remarks>
    /// A run of 20,000 calls takes milliseconds on a table of 256 entries and several times that on
    /// one of 16,384, whose memory is not all in the cache. Where more threads want to run than there
    /// are cores, the short run fits between two turns of the scheduler and the long one does not, so
    /// that timing whole runs compares the scheduler with itself: with nine processes on two cores the
    /// rate limiter measured 6.3 and 10.9 that way on 2026-12-28, as the fastest of five runs.
    ///
    /// Hence blocks of a few hundred calls, each timed on its own and each well under a millisecond.
    /// Most of them run undisturbed whatever the machine is doing, and the fastest surely did. It does
    /// not hide what is looked for: whoever scans the table on every call does so in every block.
    /// </remarks>
    internal static class CostPerCall
    {

        private const Int32 CallsPerBlock = 500;

        /// <summary>
        /// The seconds one call took in the fastest block.
        /// </summary>
        /// <param name="calls">How many calls to make in all.</param>
        /// <param name="call">The call, given its number.</param>
        public static Double InTheFastestBlock(Int32 calls, Action<Int32> call)
        {

            var fastest = Double.MaxValue;

            for (var first = 0; first < calls; first += CallsPerBlock)
            {

                var started = Stopwatch.GetTimestamp();

                for (var i = first; i < first + CallsPerBlock; i++)
                    call(i);

                fastest = Math.Min(fastest, Stopwatch.GetElapsedTime(started).TotalSeconds);

            }

            return fastest / CallsPerBlock;

        }

    }

}
