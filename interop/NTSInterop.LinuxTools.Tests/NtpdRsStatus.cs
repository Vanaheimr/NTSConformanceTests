using System.Globalization;
using System.Text.RegularExpressions;

namespace NTSInterop.LinuxTools.Tests
{

    /// <summary>
    /// Reads <c>ntp-ctl status</c>, the only evidence there is of what ntpd-rs made of a reply.
    /// </summary>
    internal static class NtpdRsStatus
    {

        #region Data

        /// <summary>
        /// An uncertainty from here on says that there is no measurement.
        /// </summary>
        /// <remarks>
        /// A source that has not answered, or whose answers were all refused, is listed as well,
        /// with an offset of zero: <c>+0.000000±2147483648.500000(±2147483648.500000)s</c>. That
        /// is the initial state of the filter. Read by its offset alone it is the best measurement
        /// there could be, and a test that did so passed whatever ntpd-rs thought of Norn's answers.
        /// </remarks>
        private const Double NoMeasurement = 1_000_000;

        private const String Number        = @"(\d+(?:\.\d+)?)";

        #endregion

        #region MeasuredOffset(Status)

        /// <summary>
        /// The offset of the first source, or null when it produced no measurement, which is what
        /// an unusable server looks like.
        /// </summary>
        /// <remarks>
        /// The layout depends on the version. 1.4, which is what Debian trixie ships, puts a source
        /// on a single line:
        /// <c>172.17.80.1:34567/172.17.80.1:34567 (1): +0.003586±0.102581(±0.010523)s</c>.
        /// 1.9 breaks the same figures into labelled lines beneath the source's address:
        /// <code>
        /// 127.0.0.1:49498 127.0.0.1:49498 (1)
        ///         Offset:                 +0.000021
        ///         Uncertainty:            ±0.009512
        /// </code>
        /// Both are read, because the nightly's upstream-peer lane runs 1.9 against the same checks
        /// the pinned lane runs 1.4 against. The source index is in front of each, as the number has
        /// to come from a line about a source, not from the synchronization summary printed above
        /// them. The sign is explicit in both and may be either.
        /// </remarks>
        public static TimeSpan? MeasuredOffset(String Status)
        {

            // "(1): +0.000021±0.009512(..." - 1.4 and earlier.
            var match = Regex.Match(Status, $@"\(\d+\):\s*([+-]?){Number}±{Number}");

            // "(1)", then a labelled "Offset:" and "Uncertainty:" - 1.9 and later.
            if (!match.Success)
                match = Regex.Match(Status, $@"\(\d+\)[^\n]*\n\s*Offset:\s*([+-]?){Number}[^\n]*\n\s*Uncertainty:\s*±?{Number}");

            if (!match.Success)
                return null;

            Double Value(Int32 group)
                => Double.Parse(match.Groups[group].Value, CultureInfo.InvariantCulture);

            return Value(3) < NoMeasurement
                       ? TimeSpan.FromSeconds(match.Groups[1].Value == "-" ? -Value(2) : Value(2))
                       : null;

        }

        #endregion

    }

}
