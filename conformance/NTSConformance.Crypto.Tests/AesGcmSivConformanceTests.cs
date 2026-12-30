using NUnit.Framework;

using NTSConformance.Core;
using NTSConformance.Core.RawNtp;

using org.GraphDefined.Vanaheimr.Norn.NTS;

namespace NTSConformance.Crypto.Tests
{

    /// <summary>
    /// RFC 8452 Appendix C.1: every published AEAD_AES_128_GCM_SIV vector, sealed and opened.
    ///
    /// <para>
    /// Norn's AES-GCM-SIV is BouncyCastle's <c>GcmSivBlockCipher</c>, so what is under test here is
    /// not the mathematics — it is the wiring. Which of the two key lengths selects which AEAD, the
    /// tag length, the byte order of the nonce, whether the tag comes before or after the
    /// ciphertext, and whether associated data reaches the primitive at all. Every one of those can
    /// be wrong while the round trip still works perfectly against itself, and every one of them
    /// makes the result unreadable to chrony.
    /// </para>
    /// <para>
    /// So the vectors are the point. A round trip proves Norn agrees with Norn; these prove it
    /// agrees with the document, which is the only thing another implementation also read.
    /// </para>
    /// <para>
    /// Twenty-four cases, taken verbatim from the RFC: empty plaintext, empty associated data,
    /// lengths on and off the block boundary, and the long ones at the end where a mistake in how
    /// POLYVAL is fed the length block shows up and nowhere earlier.
    /// </para>
    /// </summary>
    [TestFixture]
    public class AesGcmSivConformanceTests
    {

        #region RFC 8452 Appendix C.1

        /// <summary>
        /// Sealing the plaintext produces exactly the octets the RFC prints.
        /// </summary>
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "",
                  "",
                  "dc20e2d83f25705bb49e439eca56de25")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "",
                  "0100000000000000",
                  "b5d839330ac7b786578782fff6013b815b287c22493a364c")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "",
                  "010000000000000000000000",
                  "7323ea61d05932260047d942a4978db357391a0bc4fdec8b0d106639")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "",
                  "01000000000000000000000000000000",
                  "743f7c8077ab25f8624e2e948579cf77303aaf90f6fe21199c6068577437a0c4")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "",
                  "0100000000000000000000000000000002000000000000000000000000000000",
                  "84e07e62ba83a6585417245d7ec413a9fe427d6315c09b57ce45f2e3936a94451a8e45dcd4578c667cd86847bf6155ff")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "",
                  "010000000000000000000000000000000200000000000000000000000000000003000000000000000000000000000000",
                  "3fd24ce1f5a67b75bf2351f181a475c7b800a5b4d3dcf70106b1eea82fa1d64df42bf7226122fa92e17a40eeaac1201b5e6e311dbf395d35b0fe39c2714388f8")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "",
                  "01000000000000000000000000000000020000000000000000000000000000000300000000000000000000000000000004000000000000000000000000000000",
                  "2433668f1058190f6d43e360f4f35cd8e475127cfca7028ea8ab5c20f7ab2af02516a2bdcbc08d521be37ff28c152bba36697f25b4cd169c6590d1dd39566d3f8a263dd317aa88d56bdf3936dba75bb8")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "01",
                  "0200000000000000",
                  "1e6daba35669f4273b0a1a2560969cdf790d99759abd1508")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "01",
                  "020000000000000000000000",
                  "296c7889fd99f41917f4462008299c5102745aaa3a0c469fad9e075a")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "01",
                  "02000000000000000000000000000000",
                  "e2b0c5da79a901c1745f700525cb335b8f8936ec039e4e4bb97ebd8c4457441f")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "01",
                  "0200000000000000000000000000000003000000000000000000000000000000",
                  "620048ef3c1e73e57e02bb8562c416a319e73e4caac8e96a1ecb2933145a1d71e6af6a7f87287da059a71684ed3498e1")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "01",
                  "020000000000000000000000000000000300000000000000000000000000000004000000000000000000000000000000",
                  "50c8303ea93925d64090d07bd109dfd9515a5a33431019c17d93465999a8b0053201d723120a8562b838cdff25bf9d1e6a8cc3865f76897c2e4b245cf31c51f2")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "01",
                  "02000000000000000000000000000000030000000000000000000000000000000400000000000000000000000000000005000000000000000000000000000000",
                  "2f5c64059db55ee0fb847ed513003746aca4e61c711b5de2e7a77ffd02da42feec601910d3467bb8b36ebbaebce5fba30d36c95f48a3e7980f0e7ac299332a80cdc46ae475563de037001ef84ae21744")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "010000000000000000000000",
                  "02000000",
                  "a8fe3e8707eb1f84fb28f8cb73de8e99e2f48a14")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "010000000000000000000000000000000200",
                  "0300000000000000000000000000000004000000",
                  "6bb0fecf5ded9b77f902c7d5da236a4391dd029724afc9805e976f451e6d87f6fe106514")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "0100000000000000000000000000000002000000",
                  "030000000000000000000000000000000400",
                  "44d0aaf6fb2f1f34add5e8064e83e12a2adabff9b2ef00fb47920cc72a0c0f13b9fd")]
        [TestCase("e66021d5eb8e4f4066d4adb9c33560e4",
                  "f46e44bb3da0015c94f70887",
                  "",
                  "",
                  "a4194b79071b01a87d65f706e3949578")]
        [TestCase("36864200e0eaf5284d884a0e77d31646",
                  "bae8e37fc83441b16034566b",
                  "46bb91c3c5",
                  "7a806c",
                  "af60eb711bd85bc1e4d3e0a462e074eea428a8")]
        [TestCase("aedb64a6c590bc84d1a5e269e4b47801",
                  "afc0577e34699b9e671fdd4f",
                  "fc880c94a95198874296",
                  "bdc66f146545",
                  "bb93a3e34d3cd6a9c45545cfc11f03ad743dba20f966")]
        [TestCase("d5cc1fd161320b6920ce07787f86743b",
                  "275d1ab32f6d1f0434d8848c",
                  "046787f3ea22c127aaf195d1894728",
                  "1177441f195495860f",
                  "4f37281f7ad12949d01d02fd0cd174c84fc5dae2f60f52fd2b")]
        [TestCase("b3fed1473c528b8426a582995929a149",
                  "9e9ad8780c8d63d0ab4149c0",
                  "c9882e5386fd9f92ec489c8fde2be2cf97e74e93",
                  "9f572c614b4745914474e7c7",
                  "f54673c5ddf710c745641c8bc1dc2f871fb7561da1286e655e24b7b0")]
        [TestCase("2d4ed87da44102952ef94b02b805249b",
                  "ac80e6f61455bfac8308a2d4",
                  "2950a70d5a1db2316fd568378da107b52b0da55210cc1c1b0a",
                  "0d8c8451178082355c9e940fea2f58",
                  "c9ff545e07b88a015f05b274540aa183b3449b9f39552de99dc214a1190b0b")]
        [TestCase("bde3b2f204d1e9f8b06bc47f9745b3d1",
                  "ae06556fb6aa7890bebc18fe",
                  "1860f762ebfbd08284e421702de0de18baa9c9596291b08466f37de21c7f",
                  "6b3db4da3d57aa94842b9803a96e07fb6de7",
                  "6298b296e24e8cc35dce0bed484b7f30d5803e377094f04709f64d7b985310a4db84")]
        [TestCase("f901cfe8a69615a93fdf7a98cad48179",
                  "6245709fb18853f68d833640",
                  "7576f7028ec6eb5ea7e298342a94d4b202b370ef9768ec6561c4fe6b7e7296fa859c21",
                  "e42a3c02c25b64869e146d7b233987bddfc240871d",
                  "391cc328d484a4f46406181bcd62efd9b3ee197d052d15506c84a9edd65e13e9d24a2a6e70")]
        [Test]
        public void RFC8452_C1_Encrypt(String Key, String Nonce, String AAD, String Plaintext, String Expected)
        {

            var key       = Bytes.FromHex(Key);
            var nonce     = Bytes.FromHex(Nonce);
            var aad       = Bytes.FromHex(AAD);
            var plaintext = Bytes.FromHex(Plaintext);

            var nornResult = new AES_GCM_SIV(key).Encrypt(aad, nonce, plaintext);
            var rawResult  = new RawAesGcmSiv(key).Encrypt(aad, nonce, plaintext);

            Assert.Multiple(() => {

                Assert.That(Bytes.ToHex(nornResult),
                            Is.EqualTo(Expected),
                            $"Norn: key {Key}, nonce {Nonce}, AAD {AAD.Length / 2} bytes, plaintext {Plaintext.Length / 2} bytes");

                Assert.That(Bytes.ToHex(rawResult),
                            Is.EqualTo(Expected),
                            $"RawAesGcmSiv: key {Key}, nonce {Nonce}, AAD {AAD.Length / 2} bytes, plaintext {Plaintext.Length / 2} bytes");

            });

        }

        #endregion


        #region And back again

        /// <summary>
        /// Opening the RFC's own ciphertext returns the RFC's own plaintext.
        /// </summary>
        /// <remarks>
        /// Not implied by the test above. An implementation that sealed correctly and opened
        /// incorrectly would pass every encryption vector and reject every real packet — and a
        /// decrypt tested only against a ciphertext this same code produced would never notice.
        /// </remarks>
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "",
                  "",
                  "dc20e2d83f25705bb49e439eca56de25")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "",
                  "0100000000000000",
                  "b5d839330ac7b786578782fff6013b815b287c22493a364c")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "",
                  "010000000000000000000000",
                  "7323ea61d05932260047d942a4978db357391a0bc4fdec8b0d106639")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "",
                  "01000000000000000000000000000000",
                  "743f7c8077ab25f8624e2e948579cf77303aaf90f6fe21199c6068577437a0c4")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "",
                  "0100000000000000000000000000000002000000000000000000000000000000",
                  "84e07e62ba83a6585417245d7ec413a9fe427d6315c09b57ce45f2e3936a94451a8e45dcd4578c667cd86847bf6155ff")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "",
                  "010000000000000000000000000000000200000000000000000000000000000003000000000000000000000000000000",
                  "3fd24ce1f5a67b75bf2351f181a475c7b800a5b4d3dcf70106b1eea82fa1d64df42bf7226122fa92e17a40eeaac1201b5e6e311dbf395d35b0fe39c2714388f8")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "",
                  "01000000000000000000000000000000020000000000000000000000000000000300000000000000000000000000000004000000000000000000000000000000",
                  "2433668f1058190f6d43e360f4f35cd8e475127cfca7028ea8ab5c20f7ab2af02516a2bdcbc08d521be37ff28c152bba36697f25b4cd169c6590d1dd39566d3f8a263dd317aa88d56bdf3936dba75bb8")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "01",
                  "0200000000000000",
                  "1e6daba35669f4273b0a1a2560969cdf790d99759abd1508")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "01",
                  "020000000000000000000000",
                  "296c7889fd99f41917f4462008299c5102745aaa3a0c469fad9e075a")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "01",
                  "02000000000000000000000000000000",
                  "e2b0c5da79a901c1745f700525cb335b8f8936ec039e4e4bb97ebd8c4457441f")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "01",
                  "0200000000000000000000000000000003000000000000000000000000000000",
                  "620048ef3c1e73e57e02bb8562c416a319e73e4caac8e96a1ecb2933145a1d71e6af6a7f87287da059a71684ed3498e1")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "01",
                  "020000000000000000000000000000000300000000000000000000000000000004000000000000000000000000000000",
                  "50c8303ea93925d64090d07bd109dfd9515a5a33431019c17d93465999a8b0053201d723120a8562b838cdff25bf9d1e6a8cc3865f76897c2e4b245cf31c51f2")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "01",
                  "02000000000000000000000000000000030000000000000000000000000000000400000000000000000000000000000005000000000000000000000000000000",
                  "2f5c64059db55ee0fb847ed513003746aca4e61c711b5de2e7a77ffd02da42feec601910d3467bb8b36ebbaebce5fba30d36c95f48a3e7980f0e7ac299332a80cdc46ae475563de037001ef84ae21744")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "010000000000000000000000",
                  "02000000",
                  "a8fe3e8707eb1f84fb28f8cb73de8e99e2f48a14")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "010000000000000000000000000000000200",
                  "0300000000000000000000000000000004000000",
                  "6bb0fecf5ded9b77f902c7d5da236a4391dd029724afc9805e976f451e6d87f6fe106514")]
        [TestCase("01000000000000000000000000000000",
                  "030000000000000000000000",
                  "0100000000000000000000000000000002000000",
                  "030000000000000000000000000000000400",
                  "44d0aaf6fb2f1f34add5e8064e83e12a2adabff9b2ef00fb47920cc72a0c0f13b9fd")]
        [TestCase("e66021d5eb8e4f4066d4adb9c33560e4",
                  "f46e44bb3da0015c94f70887",
                  "",
                  "",
                  "a4194b79071b01a87d65f706e3949578")]
        [TestCase("36864200e0eaf5284d884a0e77d31646",
                  "bae8e37fc83441b16034566b",
                  "46bb91c3c5",
                  "7a806c",
                  "af60eb711bd85bc1e4d3e0a462e074eea428a8")]
        [TestCase("aedb64a6c590bc84d1a5e269e4b47801",
                  "afc0577e34699b9e671fdd4f",
                  "fc880c94a95198874296",
                  "bdc66f146545",
                  "bb93a3e34d3cd6a9c45545cfc11f03ad743dba20f966")]
        [TestCase("d5cc1fd161320b6920ce07787f86743b",
                  "275d1ab32f6d1f0434d8848c",
                  "046787f3ea22c127aaf195d1894728",
                  "1177441f195495860f",
                  "4f37281f7ad12949d01d02fd0cd174c84fc5dae2f60f52fd2b")]
        [TestCase("b3fed1473c528b8426a582995929a149",
                  "9e9ad8780c8d63d0ab4149c0",
                  "c9882e5386fd9f92ec489c8fde2be2cf97e74e93",
                  "9f572c614b4745914474e7c7",
                  "f54673c5ddf710c745641c8bc1dc2f871fb7561da1286e655e24b7b0")]
        [TestCase("2d4ed87da44102952ef94b02b805249b",
                  "ac80e6f61455bfac8308a2d4",
                  "2950a70d5a1db2316fd568378da107b52b0da55210cc1c1b0a",
                  "0d8c8451178082355c9e940fea2f58",
                  "c9ff545e07b88a015f05b274540aa183b3449b9f39552de99dc214a1190b0b")]
        [TestCase("bde3b2f204d1e9f8b06bc47f9745b3d1",
                  "ae06556fb6aa7890bebc18fe",
                  "1860f762ebfbd08284e421702de0de18baa9c9596291b08466f37de21c7f",
                  "6b3db4da3d57aa94842b9803a96e07fb6de7",
                  "6298b296e24e8cc35dce0bed484b7f30d5803e377094f04709f64d7b985310a4db84")]
        [TestCase("f901cfe8a69615a93fdf7a98cad48179",
                  "6245709fb18853f68d833640",
                  "7576f7028ec6eb5ea7e298342a94d4b202b370ef9768ec6561c4fe6b7e7296fa859c21",
                  "e42a3c02c25b64869e146d7b233987bddfc240871d",
                  "391cc328d484a4f46406181bcd62efd9b3ee197d052d15506c84a9edd65e13e9d24a2a6e70")]
        [Test]
        public void RFC8452_C1_Decrypt(String Key, String Nonce, String AAD, String Plaintext, String Sealed_)
        {

            var key     = Bytes.FromHex(Key);
            var nonce   = Bytes.FromHex(Nonce);
            var aad     = Bytes.FromHex(AAD);
            var sealed_ = Bytes.FromHex(Sealed_);

            var nornResult = new AES_GCM_SIV(key).Decrypt(aad, nonce, sealed_);
            var rawResult  = new RawAesGcmSiv(key).Decrypt(aad, nonce, sealed_);

            Assert.Multiple(() => {
                Assert.That(Bytes.ToHex(nornResult), Is.EqualTo(Plaintext), $"Norn: key {Key}, nonce {Nonce}");
                Assert.That(Bytes.ToHex(rawResult),  Is.EqualTo(Plaintext), $"RawAesGcmSiv: key {Key}, nonce {Nonce}");
            });

        }

        #endregion

        #region RFC 8452 Appendix C.2 — AEAD_AES_256_GCM_SIV

        /// <summary>
        /// Published AEAD_AES_256_GCM_SIV vectors from RFC 8452 Appendix C.2 (encrypt and decrypt):
        /// empty plaintext, 8-byte plaintext without AAD, and 4-byte plaintext with 12-byte AAD.
        /// </summary>
        [TestCase("0100000000000000000000000000000000000000000000000000000000000000",
                  "030000000000000000000000",
                  "",
                  "",
                  "07f5f4169bbf55a8400cd47ea6fd400f")]
        [TestCase("0100000000000000000000000000000000000000000000000000000000000000",
                  "030000000000000000000000",
                  "",
                  "0100000000000000",
                  "c2ef328e5c71c83b843122130f7364b761e0b97427e3df28")]
        [TestCase("0100000000000000000000000000000000000000000000000000000000000000",
                  "030000000000000000000000",
                  "010000000000000000000000",
                  "02000000",
                  "22b3f4cd1835e517741dfddccfa07fa4661b74cf")]
        [Test]
        public void RFC8452_C2_Aes256GcmSiv_EncryptAndDecrypt(String Key, String Nonce, String AAD, String Plaintext, String Expected)
        {

            var key       = Bytes.FromHex(Key);
            var nonce     = Bytes.FromHex(Nonce);
            var aad       = Bytes.FromHex(AAD);
            var plaintext = Bytes.FromHex(Plaintext);
            var expected  = Bytes.FromHex(Expected);

            var cipher    = new AES_GCM_SIV(key);
            var raw       = new RawAesGcmSiv(key);

            var sealed_   = cipher.Encrypt(aad, nonce, plaintext);
            var opened    = cipher.Decrypt(aad, nonce, expected);
            var rawSealed = raw.Encrypt(aad, nonce, plaintext);
            var rawOpened = raw.Decrypt(aad, nonce, expected);

            Assert.Multiple(() => {
                Assert.That(cipher.Algorithm,         Is.EqualTo(AEADAlgorithms.AES_256_GCM_SIV));
                Assert.That(Bytes.ToHex(sealed_),     Is.EqualTo(Expected),  $"Norn encrypt mismatch for key {Key}");
                Assert.That(Bytes.ToHex(opened),      Is.EqualTo(Plaintext), $"Norn decrypt mismatch for key {Key}");
                Assert.That(Bytes.ToHex(rawSealed),   Is.EqualTo(Expected),  $"RawAesGcmSiv encrypt mismatch for key {Key}");
                Assert.That(Bytes.ToHex(rawOpened),   Is.EqualTo(Plaintext), $"RawAesGcmSiv decrypt mismatch for key {Key}");
            });

        }


        /// <summary>
        /// Differential test: Norn's BouncyCastle-backed <c>AES_GCM_SIV</c> and the suite's independent
        /// BCL-only <see cref="RawAesGcmSiv"/> must produce identical ciphertexts and open each other's
        /// outputs across both key sizes and block-boundary/non-boundary AAD and plaintext lengths.
        /// </summary>
        [TestCase(16)]
        [TestCase(32)]
        public void Differential_RawAesGcmSivAndNornAgreeAcrossLengths(Int32 KeyLength)
        {

            var key   = Enumerable.Range(1, KeyLength).Select(i => (Byte) (i * 7)).ToArray();
            var nonce = Enumerable.Range(1, 12).       Select(i => (Byte) (i * 13)).ToArray();
            var norn  = new AES_GCM_SIV(key);
            var raw   = new RawAesGcmSiv(key);

            Int32[] lengths = [ 0, 1, 15, 16, 17, 31, 32, 33, 64, 100 ];

            foreach (var aadLen in lengths)
            {
                var aad = Enumerable.Range(0, aadLen).Select(i => (Byte) (i ^ 0xA5)).ToArray();

                foreach (var ptLen in lengths)
                {
                    var pt         = Enumerable.Range(0, ptLen).Select(i => (Byte) (i ^ 0x5A)).ToArray();
                    var nornSealed = norn.Encrypt(aad, nonce, pt);
                    var rawSealed  = raw.Encrypt(aad, nonce, pt);

                    Assert.That(nornSealed, Is.EqualTo(rawSealed).AsCollection,
                                $"key={KeyLength}, aad={aadLen}, pt={ptLen}");
                    Assert.That(norn.Decrypt(aad, nonce, rawSealed), Is.EqualTo(pt).AsCollection);
                    Assert.That(raw.Decrypt(aad, nonce, nornSealed), Is.EqualTo(pt).AsCollection);
                }
            }

        }

        #endregion

        #region Authentication failures & input validation

        [Test]
        public void TamperedCiphertextTagOrAad_ThrowsCryptographicException()
        {

            var key       = Bytes.FromHex("01000000000000000000000000000000");
            var wrongKey  = Bytes.FromHex("02000000000000000000000000000000");
            var nonce     = Bytes.FromHex("030000000000000000000000");
            var aad       = Bytes.FromHex("01020304");
            var plaintext = Bytes.FromHex("1122334455667788");

            var cipher    = new AES_GCM_SIV(key);
            var sealed_   = cipher.Encrypt(aad, nonce, plaintext);

            var flippedCiphertext = (Byte[]) sealed_.Clone();
            flippedCiphertext[0] ^= 0x01;

            var flippedTag = (Byte[]) sealed_.Clone();
            flippedTag[^1] ^= 0x80;

            var flippedAad = (Byte[]) aad.Clone();
            flippedAad[0] ^= 0x01;

            Assert.Multiple(() => {

                Assert.That(() => cipher.Decrypt(aad, nonce, flippedCiphertext),
                            Throws.TypeOf<System.Security.Cryptography.CryptographicException>(),
                            "tampered ciphertext must throw CryptographicException");

                Assert.That(() => cipher.Decrypt(aad, nonce, flippedTag),
                            Throws.TypeOf<System.Security.Cryptography.CryptographicException>(),
                            "tampered tag must throw CryptographicException");

                Assert.That(() => cipher.Decrypt(flippedAad, nonce, sealed_),
                            Throws.TypeOf<System.Security.Cryptography.CryptographicException>(),
                            "tampered AAD must throw CryptographicException");

                Assert.That(() => new AES_GCM_SIV(wrongKey).Decrypt(aad, nonce, sealed_),
                            Throws.TypeOf<System.Security.Cryptography.CryptographicException>(),
                            "wrong key must throw CryptographicException");

                Assert.That(() => cipher.Encrypt(aad, new Byte[11], plaintext),
                            Throws.TypeOf<ArgumentException>(),
                            "nonce shorter than 12 octets must be rejected");

                Assert.That(() => cipher.Encrypt(aad, new Byte[13], plaintext),
                            Throws.TypeOf<ArgumentException>(),
                            "nonce longer than 12 octets must be rejected");

            });

        }

        #endregion

    }

}
