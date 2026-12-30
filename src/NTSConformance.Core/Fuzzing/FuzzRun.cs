using System.Diagnostics;
using System.Globalization;

namespace NTSConformance.Core.Fuzzing
{

    /// <summary>
    /// What a fuzzed input did: it was accepted by the code under test, or refused. Counted, because
    /// a run in which nothing is accepted - or everything - has tested one check and nothing behind it.
    /// </summary>
    public enum FuzzVerdict
    {
        Accepted,
        Refused
    }


    /// <summary>
    /// An input for which the code under test did something it must not.
    /// </summary>
    public sealed class FuzzFailureException(String      Message,
                                             Exception?  InnerException = null)

        : Exception(Message, InnerException);


    /// <summary>
    /// The outcome of a run.
    /// </summary>
    public sealed record FuzzStatistics(Int32     Inputs,
                                        Int32     Accepted,
                                        TimeSpan  Duration)
    {

        public Int32 Refused
            => Inputs - Accepted;

        public override String ToString()
            => $"{Inputs} inputs in {Duration.TotalSeconds:F1} s: {Accepted} accepted, {Refused} refused";

    }


    /// <summary>
    /// Runs a property over many mutated inputs.
    ///
    /// By default the seed is fixed, and so is every input: the gate gives the same answer for the
    /// same code. The nightly run sets <c>NTS_FUZZ_SEED=random</c> and a larger
    /// <c>NTS_FUZZ_FACTOR</c> and so looks where nobody has looked before. Whatever it finds names
    /// its seed, and that seed finds it again.
    /// </summary>
    public static class FuzzRun
    {

        /// <summary>
        /// <c>NTS_FUZZ_SEED</c>: a number, or "random" for a new one each run.
        /// </summary>
        public static Int32 Seed { get; }
            = Environment.GetEnvironmentVariable("NTS_FUZZ_SEED") switch {
                  null or ""  => 20261228,
                  "random"    => Random.Shared.Next(),
                  var text    => Int32.Parse(text, CultureInfo.InvariantCulture)
              };

        /// <summary>
        /// <c>NTS_FUZZ_FACTOR</c>: how many times as many inputs as in the gate.
        /// </summary>
        public static Int32 Factor { get; }
            = Environment.GetEnvironmentVariable("NTS_FUZZ_FACTOR") is { Length: > 0 } text
                  ? Math.Max(1, Int32.Parse(text, CultureInfo.InvariantCulture))
                  : 1;


        /// <summary>
        /// Check the property for the messages of the corpus as they are, and then for as many
        /// mutations of them as asked for. The first input that violates it is made as small as it
        /// can be made with little effort, and reported.
        /// </summary>
        /// <param name="Corpus">Valid messages to start from.</param>
        /// <param name="Inputs">How many mutations in the gate; <see cref="Factor"/> times as many otherwise.</param>
        /// <param name="Property">
        /// What has to hold for every input. It throws where it does not - by itself, or because the
        /// code under test threw, which no parser of untrusted octets may.
        /// </param>
        /// <param name="Layout">The fields of the format.</param>
        /// <param name="MaxLength">The longest input.</param>
        public static FuzzStatistics Check(IReadOnlyList<Byte[]>      Corpus,
                                           Int32                      Inputs,
                                           Func<Byte[], FuzzVerdict>  Property,
                                           TlvLayout?                 Layout      = null,
                                           Int32                      MaxLength   = 65507)
        {

            var mutator    = new ByteMutator(new Random(Seed), Layout, MaxLength);
            var stopwatch  = Stopwatch.StartNew();
            var total      = Inputs * Factor;
            var accepted   = 0;

            for (var i = -Corpus.Count; i < total; i++)
            {

                var input = i < 0
                                ? Corpus[i + Corpus.Count]
                                : mutator.Next(Corpus);

                if (TryProperty(Property, input, out var verdict) is not Exception failure)
                {

                    if (i >= 0 && verdict == FuzzVerdict.Accepted)
                        accepted++;

                    continue;

                }

                var smallest = Shrink(input, Property);

                throw new FuzzFailureException(
                          $"{(i < 0 ? $"Message {i + Corpus.Count} of the corpus" : $"Input {i} of seed {Seed}")} " +
                          $"({input.Length} octets, reduced to {smallest.Length}):{Environment.NewLine}" +
                          $"{(TryProperty(Property, smallest, out _) ?? failure).Message}{Environment.NewLine}" +
                          $"{(smallest.Length <= 256 ? Bytes.Dump(smallest) : Bytes.Dump(smallest.AsSpan(0, 256)) + Environment.NewLine + "...")}{Environment.NewLine}" +
                          $"Again with NTS_FUZZ_SEED={Seed}{(Factor > 1 ? $" and NTS_FUZZ_FACTOR={Factor}" : "")}.",
                          failure
                      );

            }

            return new FuzzStatistics(total, accepted, stopwatch.Elapsed);

        }


        #region (private) TryProperty(Property, Input, out Verdict)

        private static Exception? TryProperty(Func<Byte[], FuzzVerdict>  property,
                                              Byte[]                     input,
                                              out FuzzVerdict            verdict)
        {

            verdict = FuzzVerdict.Refused;

            // A copy, so that a parser that writes into its input is found.
            var given = (Byte[]) input.Clone();

            try
            {

                verdict = property(given);

                return given.AsSpan().SequenceEqual(input)
                           ? null
                           : new FuzzFailureException("The input was written to.");

            }
            catch (FuzzFailureException e)
            {
                return e;
            }
            catch (Exception e)
            {
                return new FuzzFailureException($"{e.GetType().Name}: {e.Message}{Environment.NewLine}{e.StackTrace}", e);
            }

        }

        #endregion

        #region (private) Shrink(Input, Property)

        /// <summary>
        /// Leave out what the failure does not need: halves, then quarters, down to single octets,
        /// as long as it still fails. At most 3,000 attempts - a report is worth a second, not a minute.
        /// </summary>
        private static Byte[] Shrink(Byte[]                     input,
                                     Func<Byte[], FuzzVerdict>  property)
        {

            var attempts = 0;

            for (var size = Math.Max(1, input.Length / 2); size >= 1; size /= 2)
            {
                for (var offset = 0; offset < input.Length && attempts < 3000;)
                {

                    attempts++;

                    var shorter = Bytes.Concat(input[..offset], input[Math.Min(input.Length, offset + size)..]);

                    if (TryProperty(property, shorter, out _) is not null)
                        input   = shorter;
                    else
                        offset += size;

                }
            }

            return input;

        }

        #endregion

    }


    /// <summary>
    /// The assertions of a fuzzed property: cheap when they hold, as they do some hundred thousand
    /// times, and saying what they are about when they do not.
    /// </summary>
    public static class Must
    {

        public static void Hold(Boolean Condition, String Requirement)
        {
            if (!Condition)
                throw new FuzzFailureException(Requirement);
        }

        public static void Equal<T>(T Actual, T Expected, String What)
        {
            if (!EqualityComparer<T>.Default.Equals(Actual, Expected))
                throw new FuzzFailureException($"{What}: {Actual}, but the reference reads {Expected}");
        }

        public static void BeTheOctets(ReadOnlySpan<Byte> Actual, ReadOnlySpan<Byte> Expected, String What)
        {
            if (!Actual.SequenceEqual(Expected))
                throw new FuzzFailureException($"{What}: {Bytes.ToHex(Actual)}, but the reference reads {Bytes.ToHex(Expected)}");
        }

    }

}
