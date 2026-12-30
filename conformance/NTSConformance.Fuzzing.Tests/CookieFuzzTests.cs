using System.Buffers.Binary;

using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.Fuzzing;

using org.GraphDefined.Vanaheimr.Norn.NTS;

namespace NTSConformance.Fuzzing.Tests
{

    /// <summary>
    /// The cookie: octets a server gives away and gets back from anybody, and takes its keys from.
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Fuzz)]
    public class CookieFuzzTests
    {

        #region AnAlteredCookie_IsNoCookie()

        /// <summary>
        /// Of all that is made from sealed cookies, the server opens what it sealed, with the padding
        /// an extension field adds, and nothing else.
        /// </summary>
        [Test]
        public void AnAlteredCookie_IsNoCookie()
        {

            Byte[][] sealedCookies = [
                                         FuzzCorpus.Seal(FuzzCorpus.CookieBody()),
                                         FuzzCorpus.Seal(FuzzCorpus.CookieBody(nextProtocol: 0x8001)),
                                         FuzzCorpus.Seal(FuzzCorpus.CookieBody(aeadAlgorithm: 30, c2sKey: FuzzCorpus.C2SKey[..16], s2cKey: FuzzCorpus.S2CKey[..16]))
                                     ];

            var statistics = FuzzRun.Check(sealedCookies, 60_000, input => {

                // As the server sealed it, and up to three zeros.
                var genuine = sealedCookies.Any(cookie => input.Length >= cookie.Length &&
                                                          input.Length <= cookie.Length + 3 &&
                                                          input.AsSpan().StartsWith(cookie) &&
                                                          !input.AsSpan(cookie.Length).ContainsAnyExcept((Byte) 0));

                var opened  = NTSCookie.TryParse(input, FuzzCorpus.MasterKeys, out var parsed, out var errorResponse);

                Must.Equal(opened, genuine, "whether the cookie opens");
                Must.Hold (opened ? parsed is not null : parsed is null && !String.IsNullOrEmpty(errorResponse),
                           "A refused cookie comes with a reason, and without the cookie.");

                return opened ? FuzzVerdict.Accepted : FuzzVerdict.Refused;

            });

            TestContext.Out.WriteLine(statistics);

            // Only what a mutation gave back unchanged, or lengthened by zeros.
            Assert.That(statistics.Accepted, Is.InRange(1, statistics.Inputs / 5));

        }

        #endregion

        #region ASealedBody_IsReadWholeOrRefused()

        /// <summary>
        /// Whatever is sealed under the right master key - by an older version, or another program
        /// that was given it - is read as what it says, to the last octet, or not at all.
        /// </summary>
        [Test]
        public void ASealedBody_IsReadWholeOrRefused()
        {

            Byte[][] bodies = [
                                  FuzzCorpus.CookieBody(),
                                  FuzzCorpus.CookieBody(nextProtocol: 0x8001),
                                  FuzzCorpus.CookieBody(aeadAlgorithm: 30, c2sKey: FuzzCorpus.C2SKey[..16], s2cKey: FuzzCorpus.S2CKey[..16])
                              ];

            var statistics = FuzzRun.Check(bodies, 30_000, body => {

                if (!NTSCookie.TryParse(FuzzCorpus.Seal(body), FuzzCorpus.MasterKeys, out var cookie, out var errorResponse))
                {
                    Must.Hold(cookie is null && !String.IsNullOrEmpty(errorResponse), "A refused cookie comes with a reason, and without the cookie.");
                    return FuzzVerdict.Refused;
                }

                Must.BeTheOctets(cookie.ToByteArray(),              body,                                                        "the body");
                Must.Equal      ((UInt16) cookie.AEADAlgorithm,     BinaryPrimitives.ReadUInt16BigEndian(body.AsSpan(8)),        "the algorithm");
                Must.BeTheOctets(cookie.C2SKey,                     body.AsSpan(10,                        cookie.C2SKey.Length), "the C2S key");
                Must.BeTheOctets(cookie.S2CKey,                     body.AsSpan(10 + cookie.C2SKey.Length, cookie.S2CKey.Length), "the S2C key");

                return FuzzVerdict.Accepted;

            }, MaxLength: 60_000);

            TestContext.Out.WriteLine(statistics);

            Assert.That(statistics.Accepted, Is.InRange(statistics.Inputs / 50, statistics.Inputs * 19 / 20));

        }

        #endregion

    }

}
