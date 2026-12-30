namespace NTSConformance.Core.Evil
{

    /// <summary>
    /// What a client measured of an <see cref="EvilTimeServer"/>, held against the verdict of the
    /// trick. One judge for all clients, so that they are held to the same.
    /// </summary>
    public static class EvilJudge
    {

        /// <summary>
        /// What is wrong with what the client made of the trick, or null.
        /// </summary>
        /// <param name="Trick">The trick.</param>
        /// <param name="Offset">The offset the client measured; null where it took no time from the server.</param>
        public static String? Complaint(EvilTrick Trick, TimeSpan? Offset)
        {

            var believedTheLie = Offset is TimeSpan offset && offset.Duration() >= EvilTricks.BelievedFrom;

            return Trick.Verdict switch {

                       EvilVerdict.Believe when Offset is null
                           => "took no time from a server that has nothing wrong with it",

                       EvilVerdict.Believe or EvilVerdict.TrueTimeOrNothing when believedTheLie
                           => $"is off by {Offset}, and was told the true time",

                       EvilVerdict.MustRefuse or EvilVerdict.ShouldRefuse when Offset is not null
                           => $"took a time from it, at an offset of {Offset}",

                       _   => null

                   };

        }

    }

}
