/*
    This file is part of the updater command line interface.
    Copyright (C) 2017 - 2026  Dirk Stolle

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using updater.data;
using updater.versions;

namespace updater.software
{
    /// <summary>
    /// Firefox Developer Edition (i.e. aurora channel)
    /// </summary>
    public class FirefoxAurora : NoPreUpdateProcessSoftware
    {
        /// <summary>
        /// NLog.Logger for FirefoxAurora class
        /// </summary>
        private static readonly NLog.Logger logger = NLog.LogManager.GetLogger(typeof(FirefoxAurora).FullName);


        /// <summary>
        /// publisher name for signed executables of Firefox Aurora
        /// </summary>
        private const string publisherX509 = "CN=Mozilla Corporation, OU=Firefox Engineering Operations, O=Mozilla Corporation, L=San Francisco, S=California, C=US";


        /// <summary>
        /// expiration date of certificate
        /// </summary>
        private static readonly DateTime certificateExpiration = new(2027, 6, 18, 23, 59, 59, DateTimeKind.Utc);


        /// <summary>
        /// the currently known newest version
        /// </summary>
        private const string currentVersion = "163.0b6";


        /// <summary>
        /// constructor with language code
        /// </summary>
        /// <param name="langCode">the language code for the Firefox Developer Edition software,
        /// e.g. "de" for German, "en-GB" for British English, "fr" for French, etc.</param>
        /// <param name="autoGetNewer">whether to automatically get
        /// newer information about the software when calling the info() method</param>
        public FirefoxAurora(string langCode, bool autoGetNewer)
            : base(autoGetNewer)
        {
            if (string.IsNullOrWhiteSpace(langCode))
            {
                logger.Error("The language code must not be null, empty or whitespace!");
                throw new ArgumentNullException(nameof(langCode), "The language code must not be null, empty or whitespace!");
            }
            languageCode = langCode.Trim();
            var validCodes = validLanguageCodes();
            if (!validCodes.Contains(languageCode))
            {
                logger.Error("The string '" + langCode + "' does not represent a valid language code!");
                throw new ArgumentOutOfRangeException(nameof(langCode), "The string '" + langCode + "' does not represent a valid language code!");
            }
            checksum32Bit = knownChecksums32Bit()[langCode];
            checksum64Bit = knownChecksums64Bit()[langCode];
        }


        /// <summary>
        /// Gets a dictionary with the known checksums for the installers (key: language, value: checksum).
        /// </summary>
        /// <returns>Returns a dictionary where keys are the language codes and values are the associated checksums.</returns>
        private static Dictionary<string, string> knownChecksums32Bit()
        {
            // These are the checksums for Windows 32-bit installers from
            // https://ftp.mozilla.org/pub/devedition/releases/163.0b6/SHA512SUMS
            return new Dictionary<string, string>(102)
            {
                { "ach", "d238578ef50a24d30b31a293429c41116f48a514526c5ae597ad258bfb442ac2730152a29dd8ff9872776674918c864fe75c946cba009861cb12aa7d59ab0e6f" },
                { "af", "3f9ab2f1eac372346dbcdb9cc26ffb6a124ca4d19d023925d718d98f0d8da7e53358079c6d097771f5a42dfcea36dff970efef382d4510f3a746417b73325a83" },
                { "an", "601e864e71cd3e4f70189894e07934df66eb27bee6dcd876d6306dc7fc539e42c31fa7680f72d409dafc46da82a9f681666c69282dae6eaacde5659b5c0a1f0c" },
                { "ar", "517c1636f8e0015dbeafb1fb2e6ab3580218f26aa58c51134e6a087252932ecf8c74fe058f16da40436894a62336eec0c848aed00f5d25b0050304595293336a" },
                { "ast", "e565411926727503de53f157556a80bee82790ecf4571b6169eb0131946d78810c9aac0305b6b0d92d632c8bb6891da017db25643f4ffda523bfe0dfb0a4c8b6" },
                { "az", "785772a83f3eb673645352615daa8b69ee2146f242bfb33e54791ee8bdfc01dbd958c91cbc9ac82466ea5d9d23efc4113635de81e8fe736fa60f57a3aa25b56e" },
                { "be", "0b9c4d10dcc3fe997411c73c16e99fe41b34ec95741f8b46ce9b1746d777e4cfac8eebc37924e3c2196fb171c40cdd9943d21c4955ba053b58dc0014337b6b3b" },
                { "bg", "783452d10e05356403d702b05cf8fa050580bdb9e15883066472e785579bf2993a640f88959c2b80ea1803f159e99b9209d5645c9d2c47e34c5e92fe4edaab30" },
                { "bn", "d95f66265b69890b32d96d7249b7c1824e539377f90f70c26811228c33589968f2e7f9fe4c23e4bc8ab926878eb8ad3466e43ed32c620684891f131f0bc768bb" },
                { "br", "a3eaa5dcafcb6fc5715cfa81bf557efde902a0ace7d16a8120d94e9a2c98af97a62eed6dc109f75de71aa385f171d662317f5db676306d34d3aae8dcaea71e7f" },
                { "bs", "439eab50be8fb4339b005fc793e31469bad904657b5bbbe9d1311d3d369132b1588defb894b9dd8530b0e911763e2ffae8d6d7bc94df65fd5b90c2cb7e533faa" },
                { "ca", "dd395021f6e8be5694c3f42a20640c163ad77a2ca74d21497e1c6f45eaecbc62667e0c7ceefa52a445e8d9842c9f5ba1a257cfd32161ff8191bfaa99476a0626" },
                { "cak", "243ac845ca7c3946fd1b1349cc8426ab42d916cee787306da5fc684edc73dc4733b07fbb0fc7a01e064ce31cfa4434cafb9a25713f2471df00899d9ee846af92" },
                { "cs", "b4c7e3f9d890f3ba2c466ac2fbd4960267c1cf5da402c26553c3cc6e27718ff636224e3de4776abf6ba41bd41006989c376d0a252eb5dbd0c3b36a721712c7db" },
                { "cy", "3b5452d19f51c1352383c7aebd6b2f6b888cb2d76f44ad999fc197d1dc91c968fef7042b70f5b82781300d6540a7dc44036d7c8611a642fe821d38a644895aa6" },
                { "da", "e09bbdd2fc937b94a16166682719735b072575e0df6d364d93ac6dc132feda7fe1b4bb53806a2e2e6f2b01650f5c7c05656e5f5b90ff10c86fdcb705653ad167" },
                { "de", "834c72525d9783d261dcaeaadc1b649a586c123a8389fef00b37406995a9a3b3ed3e583d9f0318c3813fb2ea20ef02ca0ff21f9f85fa8c66755690f94934ad24" },
                { "dsb", "a72aa5b9a26832d267890ec12d71c3b417913e2e90e5a1c1f1a4cb5d5cb8989babd393e92d80430e0049509675510edfee17cb7c347ada49959b2c353cad09f4" },
                { "el", "a538a33ab388b6270bb038691edf6171a9faebff5987ad146f3340f4b0bb2aa181737707c99c1898b8193c3a47ae96af37ab2a783d4277aa414dbedd31128610" },
                { "en-CA", "187f85fa4c59e59ee66d558a3fd9b7e806e6cf6893e462500d0bb511f8de373807a7a6a9e721c4d853e38258af7331d42fa1259f259216da8f075019aa053086" },
                { "en-GB", "277347dd81492389fddeedea308ee1bccfaa1a508adc328ac5975bf9088afb2729031508057462937e21479ba3d4d23ff4f3444b21ddcdcb403a27f9da0e19da" },
                { "en-US", "777e52aba2083f18d90d381df7a569494d22668192a8da4a24a25f87c8ab397cdf59286986cc72c7631ee497cfeae292be554889b185f42ad0f27a58f65fd8a8" },
                { "eo", "32c0b4141303af99227794ca1a953e0deb1894d4299797eb32387fb7f95d72a96066575d94d985f679e44ad4e0106257fe67b1b711d927181170c2272ff032a5" },
                { "es-AR", "49a720c7a5f4a68afa85b0d3812cff34be02af356c2e0c26bf8cc05f6d28e362a73afe6c471eea22701f60bb940ca4eae07a75bb40f0b19f5fea5745394c48b0" },
                { "es-CL", "c4321ad0ef7db13592dbd72595a5bfa10516cdb4dcd28c1753ac384d9ae7a43ab63d5d64c4286f2a1d32ca68456a607038c501e79a7b0c387f1f13852233ccd7" },
                { "es-ES", "b8af15b2cc6be2ddf6811fef1d54bf18950f120a416f15fc25179f49dec5bdcad506e76ef26b7bf176cedfadbd7ff45fbf32f1c9c7eacc4cabb7486fa142293f" },
                { "es-MX", "39d33294c3c14c35b966bf24da071494305d0c7d9ca5ae2d3d720b3a941e7181d36a6825b719e41d749736f379e8a4e3883598026716c5467ea555d8afe95d3b" },
                { "et", "007a3fe369d51924cdd8bc0c7a0182f029388eeb613ed4b34f9c4a23c49db586f1c877a1e94ec7744189d2f23c0c68aa5519a5d9fb0576ced31fd2ca87c7c272" },
                { "eu", "d150aa561352c6e8a58ef05252708672eb7dc754a9218b8de316305b4553a3f1cd417ba31042cf2540e54baee1b8eb18e0f823064e9c7f6de97f1778d16a86b9" },
                { "fa", "5211f4f9f276451904ea14bb7a5bf61ff21ee88a19b509fca3212ba8e65437371352ccc4779a90f4793abe8df89bfa7106ac3bed819830a903f9c766a7d8740a" },
                { "ff", "4a3905961ef0c058e2f9d384d5cc428c5fc279cf0cb2a666ce68ed68644d44c450c4d617e485718e210a7de05fa56b97185d253a549f280cafdf9851f5260d1c" },
                { "fi", "b8c11d61aa94756e83754e8bc25b1afc55239994603f54f4015e44320200641bd37b61a833e9c0b607ba36150880c33078ea2733f3eb6931d25ab5b130fc0fa6" },
                { "fr", "c912b0832242659a6a657063ca4af8d284e043f1f12462a68222de69ba4af248a100a441fb221b96db9f19a52ed168988dee592edd0e54bdcaabc863dbe4d989" },
                { "fur", "37486b9cb71cc3638dabe97564023acb559092dc982121b5eb20ec4e602dca0add5c98b4e6d0382842691ade1bd78fc9a43ac0a58abaf4113263272ab28f7496" },
                { "fy-NL", "31c84eea14075d89096443fe520a7fc0b3535996c1d05703d4bc42b42f686cc07471edf82b1204219a37797f3c20c4d26e1b3d41b9adfeb7d09b9310254fc5d5" },
                { "ga-IE", "ab4e8360df5bb7e73cccdce57a456b0ff8529416a1513f09e5f86fd172fac24d4675c1c35be668e504f381340b7b85dd938ff7c131c55ea5372b04fe7de43b86" },
                { "gd", "1cc6faff1a4cca44556d1193c7720aa61683206dda09d3f0d3b7d20f9e5573eb02de8076f859bf05574633e89ff77438e02ca4672645cb519a743b9d6a446ab6" },
                { "gl", "08d34bcb09afee6de4a13a51967214256e069fbd646bad278978d92d39d1cc1e7b51afc2d357952d5ec47c3809e32022acd02a17acdc65dab6fc26269c3aa19c" },
                { "gn", "bbbf3798fc9b52a7cd3e6ad13fcb2f6641fe474027c373015cc3473b4923581c1c14e924a16898d496e8db70c6cda7508bf1a1ff6ec9a1bb91a0b0156edf28b5" },
                { "gu-IN", "299e58721d0820d209d884224616f137badfd8da568b554805def434836799e61750efb9ad1cac462b5fb029e9bdc5bce3ea32a3b4cffb5b3be2e159a240ff8c" },
                { "he", "21365f0f1e4cb84b045c36bff604ad6364fe8c22a362aeb39facfefceb35be01a4135c01c729cd37b8ebe3136f78d05bd435ff3675a4b7f591f4ebf7056e0c55" },
                { "hi-IN", "8987bdf4daceeac500d82795309970fd2c4fee5a212ea94dd149dedf37adc5c6ff44c69e2791b0f43ee9d373f57514d9122ba01c73e0cf9b39e9e704fb9d7a13" },
                { "hr", "c09e764fff1380e66e4a108fce2f48185b93a64782fe07f8df48f84e3ca4592b7e36cfedb6781ed07237f3e8bf0e6436ef9b196db288f04a57c60d0c4576d81d" },
                { "hsb", "0805e82043e9303a7d2da2abae78746b4a15a4758592d605c5a1191ebfb551e4a45183589239d44ae1c91679b883accf8a5d6b532352d2d43e4707e71cde10a9" },
                { "hu", "50a936b252041cb332a4b886a628033e2dba99d93dcf3b28612269300aac96f4b10594c5d5e7bab99aacfff75cb84efa289bf51f2f3e37fd50e9884815f0847d" },
                { "hy-AM", "eb4d354ed8330379f128112274dc9419f0215c9619c663c8675f6b781d764471d4e6130595b6559fe4e163e832a7e0e41cae94c707997f4243ca84fc3b0adae6" },
                { "ia", "12d0dc51f8800eb8977bb720c4269228bb3814a1bab20a51f2bc55fd2e926c65f7e713f0860d8a21b2f6d3a15252e0016999b81d4c230ac6e9b686b034d169d4" },
                { "id", "27ab2042169465a9e580c4afa209e828abe1c69ab94b1ec91d1e7338f96675bd577fba85561926c68537ea9cd207333b64fb52e9eb550d1d9f169ae50b700123" },
                { "is", "b3a16958a3574187d3289badb660fcaf340a3c36245f54f1a114b871661a284e5c3f97a78020e8806d35f79dbfabcf9e4bf74df9637d7d39b89effecde99516d" },
                { "it", "00fc7b86d16a4c48c245cd000dbd91837de78d7c97bb0ae5121022e948c6580f8f4cf9eaa89f8f47777937e044ae8d64729da64e0e1461b283af87182fb1ba9c" },
                { "ja", "f5be4b26a8065097ab6a12773e2575e9bc23ed16e46342e2c80db2e40e520f8813a06e0c969618c43f527b1d05e758286257850b2ab5927a8b8fabf5f9757922" },
                { "ka", "860613f18a7128ae3182a877095b09ddd75080f1c6455aea5e09c0ce1d69156d903aa01e5b8fcfd781ecf1d4a856b677566f3a55a87e66dd885aebb83703c4a7" },
                { "kab", "d698849e42b896c94a7fea0d88f5a2aafe83a5beac1d22af7fe27417f8914e01d5476db438a9ddb8224ddf97e3fdb6d38b9c71929143e0be6cbb7db6f630538b" },
                { "kk", "ef9a063420127747f3efd0d98a14eebc0e6ea8d34812cb531aa706847c027986e7a0046405a1ce23a0e4f31b89c74da70ad72c2df4611e2d680d4e233e0cf082" },
                { "km", "bd540cd1f5b80607cdb659fb0ef1c4d6a69822cef39b222cc964705c4336351ed11ab66e6844d5da086256f7b669fe8eacf7e1ea0ef86ca1ccdc4aa1f938ef9e" },
                { "kn", "982371c58257cc4043ed6fefa21cc943163022d8fed91a3f99995a0ac00385ed8231a59c133eb84e2ee2ce282eb18e7742e5e483a5bf18d30b6ae7b4e8870722" },
                { "ko", "e08a188ad43c0f7c7db3e0f57ce15f5f6ffaab00bea41a9c3555a14cd247dd3d8db69b66b0f1f09076efa9ae867c6dc42478ceae29b7fcd97d454820be31c872" },
                { "lij", "14f32bf11d1f35f953631c257aa451e12be7b85db84159b6cc271c5c44050a6a57e6f2c8d77bfd18e068801b3f3e9b1212c5e9a939710ecac829c6cad7c75e36" },
                { "lt", "7223e576d058c5cd27f956e9d6768f5c2773d6e511e5d74d179001f78f379b7f5782f9111c8ae911116749cc079e989e9dbf3fce1515d0d6788d1f61afd127d5" },
                { "lv", "a6955ffda66603042a0a6dae319e0ac359b7043b07a2769b46dae823e09d33728f01f4938929552305ba98a8e85fdb1c73ec006785bc9ee0b95e706557ad98fe" },
                { "mk", "054e61ad372859d191eeca7aad5069d7a33ac39c6fe879f1b51f8efe8b11e3f50c86c504f8c8b335d169aafc383e3b062639911c920dc42767d124374fc3c3ea" },
                { "mr", "115a808cb22c5ba60e478f0b8fd0c48fc5eb1c76ec33bf88c7f71d7695f4203ffa147ed41be992fb5cda34f6caf4da28fbc671a97f009d4a0bf22c04e1181247" },
                { "ms", "db936791fe5276894774c3b0e9eab891cf6827669d9bb70078076ab2bd99af66552962067ccb5401dbc9b8169ce483a6fb3058c1492151f41e9d271240ca8623" },
                { "my", "b78ed595ffb9e522436ba2b6907667b8ccb9c84d2dcbeb6c2012f76c28679e8bbabc7a78ce4654298b7160a61d3c8a807126cb333e6654024bedd8b89f79512f" },
                { "nb-NO", "76acd35ff36cc5f18fcaae24a5c12afbe34db80d7601e06355844f4e6bb2ed03b4ce1cedbe2f3f3ab58dd3beada29d8f6d8df4fd341fd6a834042f61d9d338ce" },
                { "ne-NP", "56deba448477661211603b25298aa6ba5028ac2896761076a0ab56aeff3e79b3d6c25ce1de22a11851daa8c02f5c906622e9d0de34e2206307b6064fb343e5a3" },
                { "nl", "0a66cb084ad1df4a31dc03036806b8eb9d7892f66a22911c5a7ff3cbb5a65492f4c47fcc05096687f88723932a60826a55afbde7ebbe8fa1e115ad16bd73dacb" },
                { "nn-NO", "fe5f57a41dd7bcb053a4246008ad0f21eda0b26b94b10742e258db57c92f57c3734068ff70251e775fafc39b7b104a87b552cf1fa20b3f1edb4d0baa8e5828ca" },
                { "oc", "6634e13763ab5de7f7e6c6ca1ab1f38efb6ce2baabdbcee5fd94a30234af712d0479556a75e42a6504d376746f81ae4fb2d55b8cb2e0671372d54f63fd17cd72" },
                { "pa-IN", "6c12c090499d26c907a203aa6b74077034d235d099bc571e122769b69236681e686994213d190c8dcf61950ab2dea6aff1432b3a5504fd8510c70756f35ed527" },
                { "pl", "43aa8b4f082c294895703800dfe19b29474f018b7c54155f64f44d69428c99014c18d3775c5f8b20446e609d697c67eb5c93aa6e1314aa4871ad722b2bf37c5e" },
                { "pt-BR", "f0e8bd0e22b3b7cf6689d579c5462786763b4eaf2a5d3a422f28765cfabaf8c0a9a8df5b907b9779f9dd442114ac281fa36302cb185b417614080303ea9caa18" },
                { "pt-PT", "ffe44cc4ab9d054f77abeb9444abe0c03fa57150767b91b3be76e0a585329fe7d3b639ea3cbd386118a7a71803e2ecf0f74dd530dde6216b77b4b1d3aa109249" },
                { "rm", "53718c2e61940a9e6c16c4b7a1165db13e45ac7262e1f2c0072771b7c3db8329f44c1a5ac7ebf0fa64b8272b7f453929fe6a7a9af85e00ecfb04e5671637429b" },
                { "ro", "7a122af7f66c2e713d4f5a88052f195bd0c3fb06681cde61c50f3cf258a3a6798badb4e64af10f1ce18cd5a8c898ede7d001c029de905d00c6f1e47efbb41cf0" },
                { "ru", "a6e8dbf251af8d2e0e82b8458a707b79ffb072a29f3b76d11641659a9a6159f242742460a6a18867123cfc3267bd68bda3349b2526a398f4f58afcf012229458" },
                { "sat", "540ddf1dbf00beee62fe1b2c04411fb5cbb012e4a0ab60bcd1a4b4f3f0f7fd0db9439821d3cfb8fd8babcab306129e4dcfff630cde1a5c040dd32e0d20898ceb" },
                { "sc", "8423d57e7efe6929df852f21aa9c2348651ae8bf9f1eb0c644ef9e0fa73c64401dbe853c308b380c4ad31bc1845a5e7a3089bc667d778751bc9589b5ba42a224" },
                { "sco", "8b34ce2b6bf2ceb7209112033023f4f1bbf1054f1cc17b77c466eb6b6c9fd10232aca5bf8d8e9524f247242f25fed648cdff8b26de5904f59b7faa5e02a33ae7" },
                { "si", "418112705fca7efe06ba0016fd409b93ba17e9ce4637acbf40289392a6116b540354b7c682f1e9533403ea41d3215495290b84117d662ac50aa6b9fc019f747a" },
                { "sk", "3fa369572ed60ac02eaf8815f73695c717597e884b7b73c91792539e4338bab25be91f0350cbf63c013e8cd403fcd8a3f6a39059bf7bc4cf46a444f59ffa96fc" },
                { "skr", "66042525dc7e647de390c25ec873d8d7647bd0b6ad60d14d89b3ea0331e44fde3771aa6743db2f6404e18f46ec2199f5b7245de08c3f270e53d1d3383595e243" },
                { "sl", "1e8d1cc82ce59573877adf6420e90d8dada9ada268fa010780b089056388aabfec94dd94d241509d1ee3c69a79b6b6ecb5890113a25f0e89e6ee7caf55ff21bc" },
                { "son", "5903a5993cc4556455b8d39c9d48172a1831ddbd3af83ac35552e48a4a56145114721972785367d951007c7fd9ac48f83488f7604d3e6b9ef4273037f81c35cb" },
                { "sq", "c6f5766a1d91b559d417ac99767f1533c944476f9183e07f88950346eb5ebd42d867fa15771d85785db972e849e6678fe11f75e2dc172442457a44be5f7a44c5" },
                { "sr", "565a16f814b1bb3d9a93467a38c1490a068128ce849d08fd78c06ca2fd2b3de754fbeeab6d861b3d8e9b47c946814562475d7e58b9ec23875e096223bb85042e" },
                { "sv-SE", "79ef761795ee0d14605279ee31a3d5b61afc40d7452a5f382cd4d8c5277fc5dc0f5a462fd505d7874d72579a9dcce038d780c346328c3a3ead00ab98cbc0a32e" },
                { "szl", "ff71a08221e7881e42042d8e662a0bdfa9194cad6da1d31409ef3c0a31db7f9509d035755533e63b03930c51d94791e128848694468d021d22662ad303d51055" },
                { "ta", "a9bd4c2f522bc9cedb6070e4542c38470995f51ca4869169dc95ae3ceae992f62d9a3254277b7b1c0576864981d63b4b574a5724ace156208fd8bbe9d158d8da" },
                { "te", "722cb7cb1be357ff1d89b589edeb2086616a02959117935aa8e5d8db20c1b5fc04d3c01346c72fe892614a0066d2fa3ed533cefc646e512c65f8350f3d287ba3" },
                { "tg", "ad8f635447ac15c9b51e973b2da6ff038a177856c681b5c1c984b5388d1c32a152aab8f80d5047a7721b34bcba1da3bdbb054c3b8e629e33458bf0b653864093" },
                { "th", "1ad0aadefd501adc43fc929ab7104ab64815e57dba01487b905e97f2b09d414be9a1e3b685061f4f978978858b1717a829417c3e88bb34e671f572e1a73507d5" },
                { "tl", "a426bfde39b8f2e9ca8fe48c3e1c742a5a9f4e3b86e5709fb2d940e74ea810730632094873a18d860aa77998efa9de6f9ee1364c2420ae64c2e676bc2b3b89ce" },
                { "tr", "b19d112208ef9fd4becac367135a7231d640f787241b5f90a861a7567dc3f55cc85fd065d88e59ca07d24229792354e47047db219d6539c94450e572892a9767" },
                { "trs", "bf7d9eea1d6f94e38c4688590a25a977757e5ecb310b9c8ec2333545f8d6851b789b2dd3c3a96b90cb66dea402bf0106e4cbd8ceec31b27d298d09fad29fc463" },
                { "uk", "bab0cc8edd2aecbdbc9b63d58ac1617d5c288e0085264a9cd040538730a1d12e202e5fa5df3fa4684b4d77b839acfcb3bab401cb7c4920cd91d5f7083b534ff1" },
                { "ur", "3a3b9ddccf41f5274847f215e210e76bbbf0851b2428ddaeb86e402d94d35356c0f5f791d67ff1fa92b266069d03f9f505879114eb23f2b18da2223ec41a064e" },
                { "uz", "5627777e513aae88e8c6cb63f9e5beb605b6f8991db03918e588134ed2dbe1cd16a7d1edac14f500adabe0c35bcc2d56220dcee9f9ada1b98e48850b3f626155" },
                { "vi", "652807bba8c1e4f986b6d75ecd84d461cbd62d31c2d85754a4b0997b17d98e09f4e85ca8354d696ca6b5cb755766483627247f259bf4b5bec6a3b57b830fc5db" },
                { "xh", "cf2b47e71d3028d5444b1e413ac77428e9c38e17cf6a168279c734007e7c3b32202ae0ec4104ac6fd4c9e02ae6ff127788a3e4586ee88d4f31b0d7f5ffc2693a" },
                { "zh-CN", "79fab3719653103f4a3f72d58ac4124a4143aee30cce2db273b16a6ff3892c937f6b16861e81a73bef00dd1077d4940f5e28727c6a1458a495b6c55f6f7145fd" },
                { "zh-TW", "16afe8fff14166a74bdb60ebadf069c99efaf3c7d6cfee042dd3d2c59e95e860242ce7d3443266c99dab8260dfe84f514adcb519baacf4be65debec747278dc3" }
            };
        }


        /// <summary>
        /// Gets a dictionary with the known checksums for the installers (key: language, value: checksum).
        /// </summary>
        /// <returns>Returns a dictionary where keys are the language codes and values are the associated checksums.</returns>
        private static Dictionary<string, string> knownChecksums64Bit()
        {
            // These are the checksums for Windows 64-bit installers from
            // https://ftp.mozilla.org/pub/devedition/releases/163.0b6/SHA512SUMS
            return new Dictionary<string, string>(102)
            {
                { "ach", "9887ba1828d4b475a17d8dbf7eb5b47d34e2a004b99227844ef2e13339fece3592d398a9840200d8eca4088e0c785cbbf2d53d1c06211f92f5ab79d59572ba9e" },
                { "af", "d8a3e929c414e773092e01f2e8cd8dfa00a3cbb67c3135ccb6b7622024110623fd794da71ba08a6892ddedda5caaf75f54545f61c5b9bacb1a78e2209f121449" },
                { "an", "c6b0878b2004a3ef8b183adb2227849754507066d4aa999ae90c96d88e8fdb8f1b1f069ac7ad295910a321bd3ef2abb0e58253bde1f10018a0e4004370708427" },
                { "ar", "577d9e2b8c1ec15578381790f2199ccaf5bf3c9a06b806f0b70d88bc18f257a15bf7b847c9b97a6dd13a447dce4975ecc8fa33a1aecbd608be9fca90d4e77af0" },
                { "ast", "34271e959a65f53a0815f08965284bacfc8223ea599d28f77ae4a7474c62eaedff2d31ac114f451aa8cfae2cfd1ded68b0ea3fe5d6f2b050167262a2c42839eb" },
                { "az", "90bf876bb6777965febe2cf33e541d132b0e797131c122f6587537393e9e29f867587c5ff9b42e53e4933b184a8e28bbf26cbd63c46b09e6bb0115ce0bb0796f" },
                { "be", "428a01836754e82f06a83406d668afb46ca23546c1c5df2138a9bf44fff86ef073fe63faba81b0cb265c7cb62c62a15e6cb3ce9a0f410901d582d92d318d6014" },
                { "bg", "fb697a2aae7dd2cbf53eadf691a771cedf5d23f296fc77b1d1795d5ca22d9dcac73610c5c2df1c0ccd843d1cc323b99510ec6e0b6e9cc25c590a4a968a86c4f9" },
                { "bn", "475c9242879bac1fc14eb65b0783369d9e68efa94b102af569a7625df23ef7618a31df391aa876b208f5174f874b41febd01bc9455bc39510b6c56feca4a186f" },
                { "br", "44dacee6b02d7223c0627b3fe67244d370b6724c2b6a3ba7438fff4a7505d0dd6b7e5419981e2abe692916129f9f7c651a971aa6be88403f1a1bc37f0cf462cd" },
                { "bs", "c1642bc8963fdc332484757cb4777550b57e7e34f15ff57456804e9045bded017d30860d018cea885bbd73930348f82340cee2f9d4e2615203dfae64d36edf22" },
                { "ca", "888f982336d1f6798d9d69f32ceb5b65ec7ffe9c51525e4450d848e9ae26a68a873c0dcc5845f294abe353d9701f864f82fb15362df6fa443a77f7b1365ddf40" },
                { "cak", "4290f48090359b2c1c3cad71e7aefbe7cb1bfeda95866b7c712a5214a53cb92496d5f33dc81d8fe66ba0d13bf3e27913b8168cd8a7200d1761882d9d8c338d2e" },
                { "cs", "0bfe9566d1ed03c0e4863f6b143d3ff91a6dd89fd9236c819454d53529b758d2446561c4566ff51fb4a8de977f8698f2f496e797d318944d2377e17a3586e07f" },
                { "cy", "86908fd3495fcac2061d32d8478219004e6af5b780235e562fe5d4beea4770600dd196c5f59a37aa5f9afa1cc1fff7103282bc32821a250625c5d99ca3fdf923" },
                { "da", "f77c1a0e4789731e9ee8103e400bce4738488b19f8f9334e0f0004c2946521baca3dc6e2173452bdc9523c650bc01d24df9c18b6834a3e304625aafeb63b383e" },
                { "de", "083b79bccff6bfddbadf941ff58acee3396ba44e9717f5bc98777e921a443e637b6de77ee6ede9b4a1a612691108b16ecd06be7c237cfef41010bd05158fd6c6" },
                { "dsb", "f70961d590853f9d4aa467f1b1fa4d2177f9bf7e5447c43b1266699649b0e34c6f4cc69435f091f9f2d998cc3a41da816a1ca391118fd8ef5228ac9b87be6314" },
                { "el", "4f407b9549966f66b6d78ba64a7314fefd7e27220ee5c826f82de47027d992fcbf9928ba4ee4d9d72890a02d759d9f593e309f2890167b03f0dd050e8e820c41" },
                { "en-CA", "b5cf3f8845417e42b9e91f25fa61c72f20724318c50e5bafab0ba6e86992c592a9f19ac0eb016f2e4ef99aa19bede1b680bd00253736f2a845f45133c8b28b28" },
                { "en-GB", "abc53beecc2225f26aab4357c26eb62ce056d79701a4bebf6d45549840a7e6ab40055e15eef201974e8bd398af4e3c9b2e9eca729f566d242efd97b4cc082a13" },
                { "en-US", "d826d2b3649cde7ff01bbe6681dd9c125ebdd471a2f840d4eb2a494555e4e3b0b24207f74b1f6f7030eafbe67a13a5347297bcfa7aa0926516e09c752476ddf2" },
                { "eo", "325fe9e2c52cc085002e2c983abe2e026e73415f39346d456b0544c400e4b17b584adfd5a9c9994d33d91e6660dab93c000e01a840d2975941946273e46b94dc" },
                { "es-AR", "b58b86eb2225695951c3daefc08cd453be8bd2853fea77d77c2b17dbfab2552f41aa51dfaa1f5b48fb0f728451216498b47ea89c250693136a806288e8b40ec4" },
                { "es-CL", "7531754160d3e3c8906421af694b5ddf95bc49885af690ab5f48ed338ba48c74efd5a2e5a3b02453aea6a6e639e7ef6a8a203c3acf89c17d3db46e7ce00658b8" },
                { "es-ES", "bfb885cbada6dfeb2a15cae5e80506fcbb01c3b903d2b87634ec41fd4971f304eb3b82610ccaf3b5c20ba4186a9b0ac47a57c93ac1ef2bcb03117f75e9e7b1aa" },
                { "es-MX", "b6f660a72cf17e41c1249ea3de7ec24757ac67c3c0cbd8cc3793c65910ce6eb910935490492da9c3cdcd96856d82413d044028597cff8265f6f9d6d144d8f764" },
                { "et", "9f6c794f8c7cd4246a736cd8625ec30fe80c56f42069367a9bfb82e3d7c6749e9ca2cf65b2527e3f63b588f717aa37ec40c38956a13c28501f9d0099979431ee" },
                { "eu", "32e0e03d4471dfad2b8520351822cb3e1d4b89031731abab6b7382aa605f87e2f21cc81873d35c2b061700c71da2905089bb8dce819710723b168823fbfb0865" },
                { "fa", "67e600317484003cc36394ccbfb87c75a59e3155c4ef50116fe22304077242126a89b83dc75f8cd8211144eaae8fcabdd75bc38dfd9e22c6a2ce2359b01afb7f" },
                { "ff", "2603202819f40184c5fa9190c604ae42b17bb908d00c61a93a44e47196c53ba9dee2e27f6636dd74e5b10496c95c0a7e391053061b2523e3aec914e59b923cfd" },
                { "fi", "765265e9d85410080b7cb4ee0ab2ce13797af53d451b125ea138834222ee238dc217f4421c4c780eba20fd258a93467bab18a1aa16cf2076e597259f9660f82d" },
                { "fr", "1a2d7bd93b34dd84b5be6978227677e3743ef5deb19b25921b350bba2462aa8f39b499fad0529339064c1186c64f05c21ab9f66d477286dac451e423d13109ed" },
                { "fur", "9bed20a4ed9a46ef24e87508d9c2f952a1bdbfe4a59db0a8ae0398aa252fc98b5c110eeee7448c7b32cc8012359a9248356930714659f2660550f1675e2497f3" },
                { "fy-NL", "177180501d8805062ebf2441a87aa6d29c60febce087c64fdc10b8ab9ca34e1f2348185c3d71675c10f9b474a04baf2be6732ac843a898128d022fe715fae44d" },
                { "ga-IE", "3a27e7afdf57594e8f76eab9d4db8b450a511c18f13959a8e7d81f7c440cf3c806c5e6b0500409fcb0056bfc3b63fb10ac2feb5081741d93f0f43477c7a03881" },
                { "gd", "2a3d334207f57772dde09d55a9f6c06cfe98e10e33f31f61ed574ca40b9e5663319b77e66016586606c8061093b996074548ad705199a406ebcbf3f5d12bade2" },
                { "gl", "b2d9c1ce30d72b19684feef4ee63da8e66452b95d8d0ddb9b637c9a4e9cd0973ca3aa3cfbf4c123f3fa341d2a532bbf22e73ae9f021c6e1f3726ad1031412fb7" },
                { "gn", "b9800e1a970676cc463dc146f561e52ae9f3c76763f5eb3e5db98cea47552e85145caebe17e75532f5959cd29d20bdaf87e180be527571eabc62b70415375efd" },
                { "gu-IN", "40ba65e4537644e410835ab0c60d13425d43f7447ab47cae665ef037836cde315dc6fb43bd3ddbbbe0bb1ed5e75279ab57a26e13485d72a5673516950760afd3" },
                { "he", "df981c7da400a35d87b7d7e0b5dde5adc3aea9e00e12c8abecf8f1ec08a94559f69845463e9adf7837fce3cbe485ab1dfb08f76b5596cb64ab56e2d68dfe2db9" },
                { "hi-IN", "e27d554b228fd5b44c811aa609c33b9a840a860ff908f3e0eb850ec77c3193681f8b46f56367d0d5ff34523e48100a4626e15db1c181ed893f16e250dd3fb08a" },
                { "hr", "f497c4650b35b605295bae82e1bcaaedacd6889a470e259364999d92188f1a0ed160a5f219b81d344293bc76e85fc99058d2207fb348a13b2fe214b2f714b20c" },
                { "hsb", "c28583091611b4e1217b3f1bfee8b145b63c34a5720a99dfc1267ec4253e9d16c0bdc3131d151ecd2b86fd7fa29585899080899b6c5e8a022286c4070ee5bd2e" },
                { "hu", "bf7b5356275f299ba9a596380370cf59404b2aaf142fad68af78e3d3145a094a4c5ff721fbb495ddc86e2ff177ca387615d692295f7837b15ec38968aa351c19" },
                { "hy-AM", "be3cefc16c92610421b160808f3df4611cf887af335a1ede7d0885f652aea88fe8aa368826b6d865b8fcb00a749b310194403dc4e86c7073a0ad68e5b3cfc1d7" },
                { "ia", "6c5535eacb29d2822d085c683d83c6f5d7785c0990a0d2419f8a7329b3ddd82d3605b792d9f6d7f60913d52d64fdea800216f8e281940a762f42f3907fd7f9d0" },
                { "id", "796d0efc1cc6c63dd6bf7e87912f1d9a0ba7c0496dbff8d24a85cdb463d8288e8879b3cdaefe32128b5849a4ad5af368393f6e94d1f918a426826133e9764352" },
                { "is", "535bf3586fd1fa984a98d515a60679efeabcf75fbf05b22d72ac5d6388b49a6493f7fc7211512849bfa126b8b79cc0402096e610bdf356126162543624b9560e" },
                { "it", "b93c8d3a04e5e7f74242220ce59ff377f5ab23c9bb61a68a86b924324aeba7927806fcfcaf254df79563b9907ed0daaacdd55937fc6b0b4cb8cc9c4a3e131f0d" },
                { "ja", "bd2dd8c49a9e667554ad734d68efbdee4d4d562eeb818902ab0bb2430a56783f6b521cf8f183db72240830c5f25dd0c93497884fa5080b47efba5dae861492e3" },
                { "ka", "87b1f693e192f66f7a65cb8d8925459adc54437273206c4bd0ac589eeaf59d9c6b4dd88bcf27db0d82ad1e57904ec2153ea2c9f41f6ee52979d02de6b930fc29" },
                { "kab", "b49a15fe3766f45cb5ef1d150f8f3297e6a037c2deb1a4e603198e4bf4697c7a4de91f67ec471d8de57d956d29f7db13f7630a3e38405b0bc3ec241bca8d0ea1" },
                { "kk", "2c85daa99773dd5dfeef5c3469c3938d10926da949a04c488e7f1892dd664def2fc7062ed8f3ec37d4f8ca734dc6310b3030944e115f0782078e20def07ce829" },
                { "km", "c9d291b643c719986624be375501e1621639f50774b036a2fb988a33c889d6961cc498d36ffd72a00c12e6d16cc3fa97ff158211714063c4ffa98ce00f2ab776" },
                { "kn", "4d15149965cf914593a5995dfdaf9d3a348aa9d7efa0e706f3615d2b5d03c9b8e334750fbf1d4447ffbbf2e703327b1c8f20a012c394e7e8cb6b467d0b25219a" },
                { "ko", "051eedd90c56a97d1ae42a5629a4475e9e8a27ea3afa97c8d747bf984224227029fbc7a24b117236112e7ae4ed7e3839d72a2a950effdb2441f378fd1df9920f" },
                { "lij", "a4b6c031e48c5ab1552699aa2365f874cd2c547e47eb11b018a862d6ffe3c9f35bce6cbd347c9b9858d1b77cab024ff42ab55e4d62af41553943beaaa55bc6f3" },
                { "lt", "c749566cd541de738649c9b18edbaa13a142d1e83177ef0dc1923024b376a0d04080cc369f6de59a08ec66bb35e37ec1e1753632ff0fb60a59e4bc76916fcae1" },
                { "lv", "fbfb5a5c68f898bf3edb5bee01ac8fbe478481f76b3d49451600d4eefaaa03bf7ad4e22b15922cbb62c53e63db9de4e8d7d9d571e3856adedba69d5ab5781619" },
                { "mk", "02ad3a3b6a3966703cb1535c0b1e11436b19a3c77360e22a685ed3430ab84f07abae512e10238e0334c4e9a8dc141158231f3e686b0e7c8d8d1e1c50a6d7c77d" },
                { "mr", "e0848660806558ce37e1d671853590eb16fac9c86f1f0a0ab90ffd0452119022bb45aa1ca0a9daae31a7bd97e6d44f228f8448c0b1a50e7fefc9caf88673a38b" },
                { "ms", "b3d33766c18fec36f22cd3cf6508b8e4fd3fab89a0ccb4143865341fd4df8b1b76c38ac2a844b1246ee389652827e371bd95ab0e8a0d3e5b9ca450cbd1b5ec64" },
                { "my", "9ff181308f2e2e982fee650acc2a92c0d05be94b9942c0f8ba7674d9f15dbbad2f795fdf05861f53dff0c8c021707ef69c16eef4435049031cee3c045424b93a" },
                { "nb-NO", "b97d363495e71849cce0b6f4fcb0283d3e57ee1cf1975ab064183ae6a54054346ebca2306edf62fbe28a7f257be48344ac97f89000e2398a4ceb4c3fe5c40f48" },
                { "ne-NP", "65db613c6956d8ba6cc8e98c85d68172bff7796e53ca375e6cac004067b1bd97d5e7c7e404ac3adcc39ebc23ad6184c52c4a3e98dc9a2eab8542a69406f0831f" },
                { "nl", "6a67f7ad1f417aafdf80c9a39786bf69cd08a5909fdcbaff37010e8a34f212068b45ccf397880a18bb7e3a1584261819d0cd7ec572486075ac180d954853bad1" },
                { "nn-NO", "0dc0c02055af1ff86bfd8e1412ef8691464a80790c313af092f032c6eccfbc415cd3c01cc5952a0bb3f997e459f2c6a9791e2d8b442708a2a7c09f7529754a55" },
                { "oc", "759e2368e636eb746e817f788172b63ae1383e1cbec6cb1ce39d94348c297fd601cf19c63ccca1f4fec24f2c910c82dbf78120cf61bf92bf37a6d4c91923bbf5" },
                { "pa-IN", "9cbbc6386f616142b7d01816d45af5f240182d55e9deae1fb3c088342f383640b2132515b7f3547d5b1365365bc8399e2be320e0e2355160a15f728bd524cdbe" },
                { "pl", "a770a821c18fb1619e27e176b87e638a6c24a92d1799ae78cb41d1d898457e322459cac6cad3c8f14df79462d5687598632115ed9e49a8429565a81f120727c7" },
                { "pt-BR", "012d26dc01693988d9541f03fd20564c4fa5586a9f43561e17f2c26d60c3078071a7a5fb90004e91adeda61840c66e06455eec1cb1904e1ceb3bf1d84d0456a6" },
                { "pt-PT", "774c9bf0c3af2829fed11c9f40146f1753354c9f8a036ba0316ceee33993a2136757faf3c74e7c7e971ac06d503d3ce82cee46ecb24f2315451369cccbdbe6fd" },
                { "rm", "05d444a88eef7bd1f9ac2f3d63ecbc1d7e6dcb03f71e5ea7e51e25bf8e21e692502de190d25aa817a8668215649f53a16ac706257da214aa903c31db889c3e85" },
                { "ro", "762a004bf840a877ea8d933366846d99d60973e06b943d449b9a5cf8f53c3cc6d109efca3456555f457efea4330b1fb1a4701922b8a8f45fba6dec1f18b471e5" },
                { "ru", "b00789f2eb745e81ca8f0189f588735b6d44b85b4dd66dbb1f5f7f631a4ba5f02f7e938c1873b3d1a78e724c930ce401bf48e030a42bf43caedd90d511fd9382" },
                { "sat", "420a7bc6a82d6aac7556160ef9844744314f6f79a8ed4cca9eaf2a5fa96e44fa815500b0b8f46cca485ee17ed54973e2899520dc130ca5a4d81dffc7324cd960" },
                { "sc", "d18fbd9e8809d661a19730569109bab9843a369461b64d543d98f4898bf2c252ae65c6b98b1f892598ab8bc01ffb7fe65d40045f57680ce8fbcbd311dacfde2f" },
                { "sco", "6a93ee1d75c7977f3455cad8171f898c91b1ae7a2000df9a249378c17c1668abab8e4a282cca6463b4b778851f62bee0c2c41c8c9a1155bf30ae9c62d8421e7a" },
                { "si", "f20927bc94e688bf12a862d741aa85ca9cdf569f44b506b98950a05ac367b43fc9dae5f663ca6b2a184ca3da5cebc05ac298a843e075723c9a218cb42812a832" },
                { "sk", "8509b73ed9de1fd23d34bc87763e8f3856016afca1f8a905600d93832eabe48b7df4fff5ec7a1dcbb1ce17dd1866b38c24fe14941bf6e9cf6fdac59f47963ca1" },
                { "skr", "42615bdcf02b0df78634bc7b4b9b7022f2b2deb3e1c5c95137ccfacd9e43066419a44c747b48dfd377dd8edf38d02842b2c8b18bb0ad1af35a2923c467564c8d" },
                { "sl", "42953208381a58e1925d2499bc2e23535acaac494a161741ade56500e0c71509578b1496ef4c20515ed1476183a36adf9059c5060ec2e7f4aa5f16d9c9b90b9c" },
                { "son", "7ec4464db00f63c2b46644f5f9044b9c9a2ba43ffd1d075f4dc03e2ff41e640ac4c2a73189aabbc4c99d050ecb63fb845b38dad0ac0ad2c97d2c90f9c2c7f10d" },
                { "sq", "564be6ae019df461d2d476c0069e37eed01c0b0c24820c671ceebaf150d03bc5204024d385549d0f119e0f42ba236269703d2f171e1055e340b59663dc0b0843" },
                { "sr", "eafad8f0248ec3be6acb31f48506896ed8e8edeab154f0d26eff868e59afc66bc0d7a2bdba838e5563ba008996f1d68123df6000c6759d219b8b2a6d58764d3f" },
                { "sv-SE", "87d796cd6375ccad7bad855b703ea23fc8ed06fe827548708ee5257598212f6c61eb8c5b545190e2f6553dca3a6eca1f83aa3ad6637dd479364d912849cafd82" },
                { "szl", "b755cac3bc9ba38fa5dd25656130ffd16761f1de177eac661167201bc955723b6e2517ed8d4c001674a7fe2749c19cc55b3a9fcc19965f53795c360fe6fd7448" },
                { "ta", "e79c6f5c86f7add255859e33b3fbcb06c0e7b5c79423ff155082fc137c630ea540dc81faeece3058e83f89279fb1e570ace86b4465855b763e2ea1301821c5c2" },
                { "te", "75aa5b396dc2d5f5c612383be34625af8001e35ce9683e74a1a675fd6a57b1519862db1d58d56bd79f7485a2e874a7ac8a93f487821f39e7d804604734c42a84" },
                { "tg", "b681c278983a955b958d92479137e754811de46fc69056a072b81fa1febffcdabd88d8f7bc4118032546a9d04956c279ae6a62051efd8d9cc1f8a31b119eb764" },
                { "th", "b559a343004ee8f1fc7c412569eecc261f5ecebabc99ea8e85087081c2e20175bd1393d260ced291c7595e3501a5e40edc8b0149267fc0fe623ed0befc2385f5" },
                { "tl", "8509c34642054124f426fa813437cafc8e27d2b11158d19632ea3325ab60ae61308e0db632923d1ae1eae7041b9865b554b8eaf15d827703fe6178610c5a89f7" },
                { "tr", "3c0980846689cef4c976a61234e311d36116eff00e0c58114eb8f3ff54c32039949c6a09411e1a5d191c17e9076fefee63c2898378ad4b2b37c22716f663ad58" },
                { "trs", "18795a8cfd0c5dfd7f11f773676f086fac2312b58acb611fc276fcce02871ba928daafebae874fcebb0f243c139c561f49cd96ac9bf22804e4a8486ea7dee0a1" },
                { "uk", "56171b26f7a7293f7f77e3d1f7c009749ce78403739d4916f4e8224cf3efd57e543f29912a4db9cd801b57f17e21b4e8a307e96508b8d87f0a7182778a212fea" },
                { "ur", "e82fbd5dfdaf55ef2591c1a853f471a184645beaf2d4a664d965c4b2b856f3ad85d7c820d683f95d7c24fe9ab271788926fbc6489be8099998398a8cee3eef43" },
                { "uz", "0cb54b5f1b8f472259a462bcbec7cdb354c97ba2a597f890bdde3e7f7baa0738a95091891e509075adc44dfdfd15e468a35399c174200d6bb9768068be839993" },
                { "vi", "3e217bed8ad0c97afce4158d35a72ebfca8d61976de73bba74e0fcefc478978f8ee38d6e75f4056c42d2910874ef4403daf6a659573a82d75e30f44d8df0ed5d" },
                { "xh", "223f2af585edfe037e7fc18ffe2d21e968f933dacb0f137e14b280ae1486adab139132978a0317ac43955e5a7e037fbcc53732d131ceb6aa7b95e4ab028e5af8" },
                { "zh-CN", "f84aa2131c5328056064f903ac7e127378e0fc56dd585f19ccb5f3c22ea932243cd408a5c546f837d21e262f8de75c2d1f1c5d13a142e1f20aff008be2d2601a" },
                { "zh-TW", "1e9a91a00a08dd79d2a17b9c9eca4df26046ed702fd8e40c46e6f2e1cce4dabe475992fae45e0ec7c04cf2135d4216c3d76bbc3fb86e5885aff5e2597cf268da" }
            };
        }


        /// <summary>
        /// Gets an enumerable collection of valid language codes.
        /// </summary>
        /// <returns>Returns an enumerable collection of valid language codes.</returns>
        public static IEnumerable<string> validLanguageCodes()
        {
            return knownChecksums32Bit().Keys;
        }


        /// <summary>
        /// Gets the currently known information about the software.
        /// </summary>
        /// <returns>Returns an AvailableSoftware instance with the known
        /// details about the software.</returns>
        public override AvailableSoftware knownInfo()
        {
            var signature = new Signature(publisherX509, certificateExpiration);
            return new AvailableSoftware("Firefox Developer Edition (" + languageCode + ")",
                currentVersion,
                "^Firefox Developer Edition( [0-9]{2}\\.[0-9]([a-z][0-9])?)? \\(x86 " + Regex.Escape(languageCode) + "\\)$",
                "^Firefox Developer Edition( [0-9]{2}\\.[0-9]([a-z][0-9])?)? \\(x64 " + Regex.Escape(languageCode) + "\\)$",
                // 32-bit installer
                new InstallInfoExe(
                    // URL is formed like "https://ftp.mozilla.org/pub/devedition/releases/60.0b9/win32/en-GB/Firefox%20Setup%2060.0b9.exe".
                    "https://ftp.mozilla.org/pub/devedition/releases/" + currentVersion + "/win32/" + languageCode + "/Firefox%20Setup%20" + currentVersion + ".exe",
                    HashAlgorithm.SHA512,
                    checksum32Bit,
                    signature,
                    "-ms -ma"),
                // 64-bit installer
                new InstallInfoExe(
                    // URL is formed like "https://ftp.mozilla.org/pub/devedition/releases/60.0b9/win64/en-GB/Firefox%20Setup%2060.0b9.exe".
                    "https://ftp.mozilla.org/pub/devedition/releases/" + currentVersion + "/win64/" + languageCode + "/Firefox%20Setup%20" + currentVersion + ".exe",
                    HashAlgorithm.SHA512,
                    checksum64Bit,
                    signature,
                    "-ms -ma")
                );
        }


        /// <summary>
        /// Gets a list of IDs to identify the software.
        /// </summary>
        /// <returns>Returns a non-empty array of IDs, where at least one entry is unique to the software.</returns>
        public override string[] id()
        {
            return ["firefox-aurora", "firefox-aurora-" + languageCode.ToLower()];
        }


        /// <summary>
        /// Tries to find the newest version number of Firefox Developer Edition.
        /// </summary>
        /// <returns>Returns a string containing the newest version number on success.
        /// Returns null, if an error occurred.</returns>
        public static string determineNewestVersion()
        {
            string url = "https://ftp.mozilla.org/pub/devedition/releases/";

            string htmlContent;
            var client = HttpClientProvider.Provide();
            try
            {
                var task = client.GetStringAsync(url);
                task.Wait();
                htmlContent = task.Result;
            }
            catch (Exception ex)
            {
                logger.Warn("Error while looking for newer Firefox Developer Edition version: " + ex.Message);
                return null;
            }

            // HTML source contains something like "<a href="/pub/devedition/releases/54.0b11/">54.0b11/</a>"
            // for every version. We just collect them all and look for the newest version.
            var versions = new List<QuartetAurora>();
            var regEx = new Regex("<a href=\"/pub/devedition/releases/([0-9]+\\.[0-9]+[a-z][0-9]+)/\">([0-9]+\\.[0-9]+[a-z][0-9]+)/</a>");
            MatchCollection matches = regEx.Matches(htmlContent);
            foreach (Match match in matches)
            {
                if (match.Success)
                {
                    versions.Add(new QuartetAurora(match.Groups[1].Value));
                }
            } // foreach
            versions.Sort();
            if (versions.Count > 0)
            {
                return versions[^1].full();
            }
            else
                return null;
        }


        /// <summary>
        /// Tries to get the checksums of the newer version.
        /// </summary>
        /// <returns>Returns a string array containing the checksums for 32-bit and 64-bit (in that order), if successful.
        /// Returns null, if an error occurred.</returns>
        private string[] determineNewestChecksums(string newerVersion)
        {
            if (string.IsNullOrWhiteSpace(newerVersion))
                return null;
            /* Checksums are found in a file like
             * https://ftp.mozilla.org/pub/devedition/releases/60.0b9/SHA512SUMS
             * Common lines look like
             * "7d2caf5e18....2aa76f2  win64/en-GB/Firefox Setup 60.0b9.exe"
             */

            logger.Debug("Determining newest checksums of Firefox Developer Edition (" + languageCode + ")...");
            string sha512SumsContent;
            if (!string.IsNullOrWhiteSpace(checksumsText) && (newerVersion == currentVersion))
            {
                // Use text from earlier request.
                sha512SumsContent = checksumsText;
            }
            else
            {
                // Get file content from Mozilla server.
                string url = "https://ftp.mozilla.org/pub/devedition/releases/" + newerVersion + "/SHA512SUMS";
                var client = HttpClientProvider.Provide();
                try
                {
                    var task = client.GetStringAsync(url);
                    task.Wait();
                    sha512SumsContent = task.Result;
                    if (newerVersion == currentVersion)
                    {
                        checksumsText = sha512SumsContent;
                    }
                }
                catch (Exception ex)
                {
                    logger.Warn("Exception occurred while checking for newer"
                        + " version of Firefox Developer Edition (" + languageCode + "): " + ex.Message);
                    return null;
                }
            } // else
            if (newerVersion == currentVersion)
            {
                if (cs64 == null || cs32 == null)
                {
                    fillChecksumDictionaries();
                }
                if (cs64 != null && cs32 != null
                    && cs32.TryGetValue(languageCode, out string hash32)
                    && cs64.TryGetValue(languageCode, out string hash64))
                {
                    return [hash32, hash64];
                }
            }
            var sums = new List<string>(2);
            foreach (var bits in new string[] { "32", "64" })
            {
                // look for line with the correct data
                var reChecksum = new Regex("[0-9a-f]{128}  win" + bits + "/" + languageCode.Replace("-", "\\-")
                    + "/Firefox Setup " + Regex.Escape(newerVersion) + "\\.exe");
                Match matchChecksum = reChecksum.Match(sha512SumsContent);
                if (!matchChecksum.Success)
                    return null;
                // checksum is the first 128 characters of the match
                sums.Add(matchChecksum.Value[..128]);
            } // foreach
            // return list as array
            return [.. sums];
        }


        /// <summary>
        /// Takes the plain text from the checksum file (if already present) and extracts checksums from that file into a dictionary.
        /// </summary>
        private static void fillChecksumDictionaries()
        {
            if (!string.IsNullOrWhiteSpace(checksumsText))
            {
                if ((null == cs32) || (cs32.Count == 0))
                {
                    // look for lines with language code and version for 32-bit
                    var reChecksum32Bit = new Regex("[0-9a-f]{128}  win32/[a-z]{2,3}(\\-[A-Z]+)?/Firefox Setup " + Regex.Escape(currentVersion) + "\\.exe");
                    cs32 = [];
                    MatchCollection matches = reChecksum32Bit.Matches(checksumsText);
                    for (int i = 0; i < matches.Count; i++)
                    {
                        string language = matches[i].Value[136..].Replace("/Firefox Setup " + currentVersion + ".exe", "");
                        cs32.Add(language, matches[i].Value[..128]);
                    }
                }

                if ((null == cs64) || (cs64.Count == 0))
                {
                    // look for line with the correct language code and version for 64-bit
                    var reChecksum64Bit = new Regex("[0-9a-f]{128}  win64/[a-z]{2,3}(\\-[A-Z]+)?/Firefox Setup " + Regex.Escape(currentVersion) + "\\.exe");
                    cs64 = [];
                    MatchCollection matches = reChecksum64Bit.Matches(checksumsText);
                    for (int i = 0; i < matches.Count; i++)
                    {
                        string language = matches[i].Value[136..].Replace("/Firefox Setup " + currentVersion + ".exe", "");
                        cs64.Add(language, matches[i].Value[..128]);
                    }
                }
            }
        }


        /// <summary>
        /// Determines whether the method searchForNewer() is implemented.
        /// </summary>
        /// <returns>Returns true, if searchForNewer() is implemented for that
        /// class. Returns false, if not. Calling searchForNewer() may throw an
        /// exception in the later case.</returns>
        public override bool implementsSearchForNewer()
        {
            return true;
        }


        /// <summary>
        /// Looks for newer versions of the software than the currently known version.
        /// </summary>
        /// <returns>Returns an AvailableSoftware instance with the information
        /// that was retrieved from the net.</returns>
        public override AvailableSoftware searchForNewer()
        {
            logger.Info("Searching for newer version of Firefox Developer Edition (" + languageCode + ")...");
            string newerVersion = determineNewestVersion();
            if (string.IsNullOrWhiteSpace(newerVersion))
                return null;
            // If versions match, we can return the current information.
            var currentInfo = knownInfo();
            if (newerVersion == currentInfo.newestVersion)
                // fallback to known information
                return currentInfo;
            string[] newerChecksums = determineNewestChecksums(newerVersion);
            if ((null == newerChecksums) || (newerChecksums.Length != 2)
                || string.IsNullOrWhiteSpace(newerChecksums[0])
                || string.IsNullOrWhiteSpace(newerChecksums[1]))
                // fallback to known information
                return null;
            // replace all stuff
            string oldVersion = currentInfo.newestVersion;
            currentInfo.newestVersion = newerVersion;
            currentInfo.install32Bit.downloadUrl = currentInfo.install32Bit.downloadUrl.Replace(oldVersion, newerVersion);
            currentInfo.install32Bit.checksum = newerChecksums[0];
            currentInfo.install64Bit.downloadUrl = currentInfo.install64Bit.downloadUrl.Replace(oldVersion, newerVersion);
            currentInfo.install64Bit.checksum = newerChecksums[1];
            return currentInfo;
        }


        /// <summary>
        /// Lists names of processes that might block an update, e.g. because
        /// the application cannot be updated while it is running.
        /// </summary>
        /// <param name="detected">currently installed / detected software version</param>
        /// <returns>Returns a list of process names that block the upgrade.</returns>
        public override List<string> blockerProcesses(DetectedSoftware detected)
        {
            return [];
        }


        /// <summary>
        /// language code for the Firefox Developer Edition version
        /// </summary>
        private readonly string languageCode;


        /// <summary>
        /// checksum for the 32-bit installer
        /// </summary>
        private readonly string checksum32Bit;


        /// <summary>
        /// checksum for the 64-bit installer
        /// </summary>
        private readonly string checksum64Bit;


        /// <summary>
        /// static variable that contains the text from the checksums file
        /// </summary>
        private static string checksumsText = null;

        /// <summary>
        /// dictionary of known checksums for 32-bit versions (key: language code; value: checksum)
        /// </summary>
        private static SortedDictionary<string, string> cs32 = null;

        /// <summary>
        /// dictionary of known checksums for 64-bit version (key: language code; value: checksum)
        /// </summary>
        private static SortedDictionary<string, string> cs64 = null;
    } // class
} // namespace
