using System.Buffers.Binary;

namespace NTSConformance.Core.Fuzzing
{

    /// <summary>
    /// How the type-length-value chain of a format is laid out, so that the mutator can break it
    /// where a parser reads it rather than only where chance puts a flipped bit.
    /// </summary>
    /// <param name="Start">Where the first field begins: 48 behind an NTP header, 0 in NTS-KE.</param>
    /// <param name="LengthCountsHeader">Whether the Length counts its own 4-octet header, as in NTP, or the body alone, as in NTS-KE.</param>
    /// <param name="PaddedToFour">Whether the next field begins at the next multiple of 4.</param>
    /// <param name="Types">The field types the format knows, for a field to be turned into another.</param>
    public sealed record TlvLayout(Int32     Start,
                                   Boolean   LengthCountsHeader,
                                   Boolean   PaddedToFour,
                                   UInt16[]  Types);


    /// <summary>
    /// Turns valid messages into nearly valid ones.
    ///
    /// Random octets are refused by the first check of a parser and never see the second. So every
    /// input begins as a valid message and is changed in one to four places: bits, octets and
    /// lengths, but also whole fields - removed, repeated, moved, retyped, resized with a length that
    /// is right for the new size - and messages are cut short, extended and spliced together.
    ///
    /// Everything follows from the <see cref="Random"/> given: the same seed makes the same inputs.
    /// </summary>
    public sealed class ByteMutator(Random      Random,
                                    TlvLayout?  Layout      = null,
                                    Int32       MaxLength   = 65507)
    {

        /// <summary>
        /// The lengths parsers get wrong: around zero, the headers, the minima of RFC 7822 and
        /// RFC 8915, and the largest that 16 bits hold, with and without room for a header.
        /// </summary>
        private static readonly UInt16[] InterestingLengths = [
            0, 1, 2, 3, 4, 5, 7, 8, 12, 15, 16, 17, 20, 27, 28, 29, 31, 32, 33, 36, 64, 100, 255, 256, 257,
            0x7FFF, 0x8000, 0xFFF8, 0xFFFB, 0xFFFC, 0xFFFD, 0xFFFE, 0xFFFF
        ];

        private static readonly Byte[] InterestingOctets = [ 0x00, 0x01, 0x03, 0x04, 0x7F, 0x80, 0xC0, 0xFE, 0xFF ];


        /// <summary>
        /// The next input: one of the given messages, changed in one to four places.
        /// </summary>
        public Byte[] Next(IReadOnlyList<Byte[]> Corpus)
        {

            var input = (Byte[]) Corpus[Random.Next(Corpus.Count)].Clone();
            var steps = 1 + Random.Next(4);

            for (var i = 0; i < steps; i++)
                input = Mutate(input, Corpus);

            return input.Length > MaxLength
                       ? input[..MaxLength]
                       : input;

        }


        #region Mutate(Input, Corpus)

        private Byte[] Mutate(Byte[] input, IReadOnlyList<Byte[]> corpus)
        {

            // Two of three changes know the format, where there is one to know.
            if (Layout is not null && Random.Next(3) != 0 && Fields(input, Layout) is { Count: > 0 } fields)
                return MutateField(input, Layout, fields);

            switch (Random.Next(9))
            {

                case 0 when input.Length > 0:
                    input[Random.Next(input.Length)] ^= (Byte) (1 << Random.Next(8));
                    return input;

                case 1 when input.Length > 0:
                    input[Random.Next(input.Length)] = InterestingOctets[Random.Next(InterestingOctets.Length)];
                    return input;

                case 2 when input.Length > 0:
                    input[Random.Next(input.Length)] = (Byte) Random.Next(256);
                    return input;

                case 3 when input.Length > 1:
                    BinaryPrimitives.WriteUInt16BigEndian(input.AsSpan(Random.Next(input.Length - 1)), Length());
                    return input;

                case 4:
                    return input[..Random.Next(input.Length + 1)];

                case 5:
                    return Bytes.Concat(input, Filling(1 + Random.Next(40)));

                case 6:
                {
                    var at = Random.Next(input.Length + 1);
                    return Bytes.Concat(input[..at], Filling(1 + Random.Next(40)), input[at..]);
                }

                case 7:
                {
                    var from = Random.Next(input.Length + 1);
                    var to   = Math.Min(input.Length, from + 1 + Random.Next(40));
                    return Bytes.Concat(input[..from], input[to..]);
                }

                default:
                {
                    var other = corpus[Random.Next(corpus.Count)];
                    return Bytes.Concat(input[..Random.Next(input.Length + 1)],
                                        other[Random.Next(other.Length + 1)..]);
                }

            }

        }

        #endregion

        #region MutateField(Input, Layout, Fields)

        private Byte[] MutateField(Byte[] input, TlvLayout layout, List<(Int32 Offset, Int32 End)> fields)
        {

            var (offset, end) = fields[Random.Next(fields.Count)];

            switch (Random.Next(8))
            {

                // Its length: one that is known for trouble, or one that is off by a little.
                case 0:
                    BinaryPrimitives.WriteUInt16BigEndian(input.AsSpan(offset + 2), Length());
                    return input;

                case 1:
                    BinaryPrimitives.WriteUInt16BigEndian(input.AsSpan(offset + 2),
                                                          (UInt16) (BinaryPrimitives.ReadUInt16BigEndian(input.AsSpan(offset + 2)) + Random.Next(-8, 9)));
                    return input;

                // Its type: another one the format knows, or none it knows.
                case 2:
                    BinaryPrimitives.WriteUInt16BigEndian(input.AsSpan(offset),
                                                          Random.Next(6) == 0
                                                              ? (UInt16) Random.Next(65536)
                                                              : layout.Types[Random.Next(layout.Types.Length)]);
                    return input;

                // Gone, twice, or elsewhere.
                case 3:
                    return Bytes.Concat(input[..offset], input[end..]);

                case 4:
                    return Bytes.Concat(input[..end], input[offset..end], input[end..]);

                case 5:
                {
                    var rest   = Bytes.Concat(input[..offset], input[end..]);
                    var places = Fields(rest, layout).Select(field => field.Offset).Append(rest.Length).ToArray();
                    var place  = places[Random.Next(places.Length)];
                    return Bytes.Concat(rest[..place], input[offset..end], rest[place..]);
                }

                // Another value, with a length that is right for it: what the framing has nothing
                // against, and only the parser of the value can refuse. Now and then a large one.
                default:
                {

                    var size   = Random.Next(40) == 0
                                     ? Random.Next(65528)
                                     : Random.Next(3) == 0
                                           ? Random.Next(700)
                                           : Random.Next(80);

                    if (layout.PaddedToFour && Random.Next(4) != 0)
                        size &= ~3;

                    return Bytes.Concat(input[..offset],
                                        Field(layout, layout.Types[Random.Next(layout.Types.Length)], Filling(size)),
                                        input[end..]);

                }

            }

        }

        #endregion


        #region Field(Layout, Type, Value)

        /// <summary>
        /// A field whose length says how long it is.
        /// </summary>
        private static Byte[] Field(TlvLayout layout, UInt16 type, Byte[] value)
        {

            var padded = layout.PaddedToFour ? (value.Length + 3) & ~3 : value.Length;
            var field  = new Byte[4 + padded];

            BinaryPrimitives.WriteUInt16BigEndian(field,           type);
            BinaryPrimitives.WriteUInt16BigEndian(field.AsSpan(2), (UInt16) (value.Length + (layout.LengthCountsHeader ? 4 : 0)));
            value.CopyTo(field, 4);

            return field;

        }

        #endregion

        #region Fields(Input, Layout)

        /// <summary>
        /// Where the fields of the input are, as far as its lengths can be followed.
        /// </summary>
        private static List<(Int32 Offset, Int32 End)> Fields(Byte[] input, TlvLayout layout)
        {

            var fields = new List<(Int32, Int32)>();
            var offset = layout.Start;

            while (offset + 4 <= input.Length)
            {

                var length = BinaryPrimitives.ReadUInt16BigEndian(input.AsSpan(offset + 2)) + (layout.LengthCountsHeader ? 0 : 4);

                if (layout.PaddedToFour)
                    length = (length + 3) & ~3;

                if (length < 4 || offset + length > input.Length)
                    break;

                fields.Add((offset, offset + length));
                offset += length;

            }

            return fields;

        }

        #endregion

        #region Length() / Filling(Length)

        private UInt16 Length()
            => Random.Next(4) == 0
                   ? (UInt16) Random.Next(65536)
                   : InterestingLengths[Random.Next(InterestingLengths.Length)];


        /// <summary>
        /// Zeros, one octet over and over, or random octets: a parser that treats zeros as padding
        /// or text as UTF-8 takes a different way through each.
        /// </summary>
        private Byte[] Filling(Int32 length)
        {

            var filling = new Byte[length];

            switch (Random.Next(4))
            {
                case 0:  break;
                case 1:  Array.Fill(filling, InterestingOctets[Random.Next(InterestingOctets.Length)]); break;
                default: Random.NextBytes(filling); break;
            }

            return filling;

        }

        #endregion

    }

}
