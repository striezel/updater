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
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text.RegularExpressions;
using updater.data;
using updater.versions;

namespace updater.software
{
    /// <summary>
    /// Manages updates for Thunderbird.
    /// </summary>
    public class Thunderbird : AbstractSoftware
    {
        /// <summary>
        /// NLog.Logger for Thunderbird class
        /// </summary>
        private static readonly NLog.Logger logger = NLog.LogManager.GetLogger(typeof(Thunderbird).FullName);


        /// <summary>
        /// publisher of the signed binaries
        /// </summary>
        private const string publisherX509 = "CN=Mozilla Corporation, OU=Firefox Engineering Operations, O=Mozilla Corporation, L=San Francisco, S=California, C=US";


        /// <summary>
        /// certificate expiration date
        /// </summary>
        private static readonly DateTime certificateExpiration = new(2027, 6, 18, 23, 59, 59, DateTimeKind.Utc);


        /// <summary>
        /// currently known newest version
        /// </summary>
        private const string knownVersion = "153.9.0";


        /// <summary>
        /// constructor with language code
        /// </summary>
        /// <param name="langCode">the language code for the Thunderbird software,
        /// e.g. "de" for German, "en-GB" for British English, "fr" for French, etc.</param>
        /// <param name="autoGetNewer">whether to automatically get
        /// newer information about the software when calling the info() method</param>
        public Thunderbird(string langCode, bool autoGetNewer)
            : base(autoGetNewer)
        {
            if (string.IsNullOrWhiteSpace(langCode))
            {
                logger.Error("The language code must not be null, empty or whitespace!");
                throw new ArgumentNullException(nameof(langCode), "The language code must not be null, empty or whitespace!");
            }
            languageCode = langCode.Trim();
            var d32 = knownChecksums32Bit();
            var d64 = knownChecksums64Bit();
            if (!d32.TryGetValue(languageCode, out checksum32Bit) || !d64.TryGetValue(languageCode, out checksum64Bit))
            {
                logger.Error("The string '" + langCode + "' does not represent a valid language code!");
                throw new ArgumentOutOfRangeException(nameof(langCode), "The string '" + langCode + "' does not represent a valid language code!");
            }
        }


        /// <summary>
        /// Gets a dictionary with the known checksums for the 32-bit installers (key: language, value: checksum).
        /// </summary>
        /// <returns>Returns a dictionary where keys are the language codes and values are the associated checksums.</returns>
        private static Dictionary<string, string> knownChecksums32Bit()
        {
            // These are the checksums for Windows 32-bit installers from
            // https://ftp.mozilla.org/pub/thunderbird/releases/153.9.0esr/SHA512SUMS
            return new Dictionary<string, string>(66)
            {
                { "af", "f6a2152621c4e498929c160a775cf1577fd2967c2f34141bf7fa5af30bd79bc80f98dde71b517b94fdffb6987857b243757854e26b3a463c7434bb8aec8aba0b" },
                { "ar", "b390c0043ff437834c06d667bc7cb5088051f0946e3da866ffad266ae0aaddd315af37781947ed2f866cb4966363678c64d7fc6f5631edf96af5483af6fc8db8" },
                { "ast", "caa178a580772b0ed304325e2fbb9043f8a553082f5460a9681243162d38078b5693026061396bca1177d582628f575f0d19f0ab53e7b78fb8f8432ce27cf5d1" },
                { "be", "f36e9bcc8df99d4a7f3f5bf5fd3fe4bb15a3725ea4e25a261869160aa0be7a1e37e7ec3e1d1d5571f94c5e9973ddecc3ba4973477d7f62d54b08b634963e211f" },
                { "bg", "ad8fea3a0701294de8de2c5eb77a6f0d9f0eb378c5ed34663e9dfb13f3dfa14c3339bea5b63a076244a104c26fbc434eee5838f970a2a72ee46fa5755604af60" },
                { "br", "a3257232ca53f01b406645d19828de2cb8aa4afb917a53336c27a6e6ff013c2823bcffeb8235565a4433c447d2a76cd537f46eff900365f5337237dc73fa2b09" },
                { "ca", "dda8fc09493ff39f0f3fcc2e2974cafeba00da346a1e8613dddf5d9d3163dbef782d8fb9414ce0cf20dcb0a216474eb2f9b04c3cf2e23eedfdb4754870942ff9" },
                { "cak", "5e50a96486acc6707a0522692ee64a88571bcfca665dee4b9f7367335cea4f25256e87c366182cbf8d382fb048e6edb0a3736793a4c4a2651465ffc0a59668d7" },
                { "cs", "83d1b4e284096b7fa41ca6f34de53851b37898efe879b812dc7b227978f7d65c10f86daa3e2e757d9b301c01ee5b4bc141b10f093b0ffc49941986b8f73a3a40" },
                { "cy", "2d9ae77d30357eeb7705c6cbe7f386e9bd5293d8a7e019f309b96762ef136c0e8ec36b74a95fa477f42ddaa7469c7e9aab64ebbd8e136ad8670243cf2df9e98f" },
                { "da", "0e1770ecbd85406ba70838a3b1acf22637502cf0afe2a1a4eec1843c8dc2bc17f10c02378e8a58b5c32d079067678117894ea36a0a8a25a100fc3eab653e53b9" },
                { "de", "24e3f9c1a6022b58785e4f7859ef5289c6b11e82646bac7e7827f2d4366d154ca7c2697cc2b2fd74ba2acb04dd4274141a6ff32f1bed0c29de612288cc576736" },
                { "dsb", "b0dd1af26f3555b2b60a87b1339545cd5cdaa04ba862194fc3cad31dd20f10190e67b46b280ba059dc2fd4ed78f62ec93576243ef82f9b686a015a3666b52eb2" },
                { "el", "ad69ed05d5584352b31be9f4d237218c3ddb9059ba3c348c7876bc46748617eb55c34c341457f6e7e64b1e77fe0a17d83c575c9174c960d88ea18c603eaae2fd" },
                { "en-CA", "ae67bf6a64cd12f5de91887b7902226a0041f633071862d66385ac104da1c0541ba1cd3e26b6d5d3a1b177586cad2eca15ac51a859683b842f0880c7af8f76a8" },
                { "en-GB", "893799e5e9d2284f7925b3392d1af84be6a194015d700f6454bf7da75335d3d3f6162693cfdfabd89f0a97594d4ddfd1ddbf2721ed167d370b243cce0b423cea" },
                { "en-US", "cb9c50fe23d9498106d790e8d991a39a16e0d760b8efe12813ce8ea97fd585fc037d080be72ca7c10421f5403b503dc8258dcc018d640f5b192349773fdc675f" },
                { "es-AR", "0b96f0fd6bd36aae6184b82f7b4d4a879d4d44ca7a7276534ea32f0c3ab48b95bacb7dc477023a79447fe44354f0ebfb2f2e3af92b53f32adafb82ba1646ff37" },
                { "es-ES", "873e008ed0fc199c0399b22dc4ec338d6307baafa945d84742b7b073b47644320d413d11a5d030ee7b718a56db4f0aabe600a67fbb497b4491566f26cf83e82e" },
                { "es-MX", "33b6b48c5e017297e6ddfcdd75a40d7de0f28781cea585aea9dc5c8307bae4aa87d1d4ce424192f7b7909a9cac7468c7c8910d9bb84a340b072062214f3307b9" },
                { "et", "7ad2cf3f37a495c8676f54c6a698a7a38c81e90e2172803f27f9f337bc62b8fe4e09e49dffcc5e030a0cb874ffaebb1d35d1b9f8a6db20d8609e31de18351ffb" },
                { "eu", "9ce81d0958a514a2bf55cec118ce01266fae0e0f087ce9ba8622554e320714a93334d611793a9ca6e4ee83e5133e96226689938025a3d204c8243c2c11dd6385" },
                { "fi", "8192213e2728b60d2db8c8b9d61480fa8688d6e45e7125cff039583c4c634e0dde94143d23af434a873aa994202937679fde85541974fb2499dac15c66c31918" },
                { "fr", "0c8c801dc032f81753d4c0ba0ed72be52a391fd613d87cc6cd01e15edfd99a42d112e6a5bd21ef3ea79ad9ff36cf0c78b8cf926590640b5d07e738eef92ca39b" },
                { "fy-NL", "440434ed12bb526e08ff7bc77df77c6e8904d7f54f3808f1798b23d377ff0b6f8b64f171b4222954d5f1f1c0de0b03401c95fc5d4483e4004d3ff604492d0598" },
                { "ga-IE", "c4e346754a246397f3fbb124b46a3e5aaefdfb0b6acfcb5e7d80308538c41d12603aa05f059422b3c54ca0a2349a46fbaf06e3a47a5eb6ac372a31b9dc1890f7" },
                { "gd", "2292d12f4b5e372b4210a5d7abb093d96fc2c9ad78c5d431752c0f96678d927af392da85cf942e73b18f84069b8872fcccc209b73ff4a635a8e57e26fb332de4" },
                { "gl", "2116fb47b47473f9ec05fe5014904df0cc47fcb1fe59ca4aa0c4903744dd11e28cdaa4c8750dc7ba13627898cbd153b388fb83ec13784d775e2050ab17dff456" },
                { "he", "b09da8906fdc54e2f0308e239937d71f4131af6f31789383f667f57c1be1a038049ec3bbe0aa260281016d661416fc9bb2a275f4ec85b90f779dba830deb7145" },
                { "hr", "c2f21cb298235e24403cb2de25155aa3c757024f7c045d1c75d7b83f164dc825b87e00c515aaf78b098b83c853c53cdad54dadba34aeaaaf4984af86532ba74c" },
                { "hsb", "bde3b83a8e8e0eb6d8e8d3c7e4121e88d4b9a337366f13fb96e02ebf526fa6eb22e726c35de2eddcff1ea168f820be72cbb533d9879f444a19340351ddcfea80" },
                { "hu", "3a0bd40db47bb8e46a1e497c31bd7d33f24f73028aadc9e2ce015d2c2d22c8d1e5710f26cce3eabd7e14b28ad2fac4cfdf432de06818407432762790e02f17eb" },
                { "hy-AM", "28a86674a7b87f5af14127e894684e3852c6e4b73e4ad8192558b169815a6043b5247b4be20f8f6f757301f5f1fef4bdfe29b7f404f4d217eeb93c1e26516f41" },
                { "id", "e498877d2bd63605fb3768d41299e6bcfef3c52d7460225af82265e4aa4b34967823fb6dbfdc4afd8f6ce269069821d2770c9054111c789aef14337a90ffa878" },
                { "is", "ed13cdd2fc1fa1638389501ebec845558a2eb2353fc580b8cbf313b1bc819b957bc36641f10c9cac56e79879deb4c3a8547e811da5cd9b3316ca1f5b3f77525b" },
                { "it", "aa8222e71f037c4255e08057d48958537332f5d1ce7b446a853fb802c71bb76ba9c019bcaa307515dcbf484f4430bb1fdd7feb4d841d8f6bb753f8de69658698" },
                { "ja", "ea33f725249db28b335224d2de965512bed778b30885495f45c038bc8891d326313c93e4551306aef13a6cb975545bb2d64f16360c1c2e515c9d42c22057be15" },
                { "ka", "6de1a43c78da3fb8790051da375489bc587e8e8493df2eb8e1b3136f280b3d4e89a6fc6a440c7054278f3c4d4c9d264079f441972b52e32258885a739b230ec3" },
                { "kab", "97ddf0f791817a696234f20cddbf9e2ea27ef781701ef3ce2cc35dbcf73887980b1c9641a981fcda65f644aed3d5d3c7bae95712656b9d391c1c76e362efb412" },
                { "kk", "c4af9ba0494c4584f699c4374540fdf04c7235683072e0e80e36350092e072627610f870b6bc7b1f8b1555ad5b779a581057ca079f8e6da44e106503ef63511b" },
                { "ko", "5ecc89f0773d55d5cf1e2370a8aa6daa26d8975bfaf3a001562902c78b1ca0e9a352804a0ad69018fe40316a3b7a99e288d752ee78dd4c43952dfd0f2beb949c" },
                { "lt", "006ee52584b62996e7385636666bff668890c889a2d0a0be782ace9c28f8430720a565ddb79d4d7e48cfabe75dcd133837841f05e9f09828de4aaf69ca2d5275" },
                { "lv", "341fc07adb9a6f65fd5b2a273942badd6b8137d5e83fab0ad6f18e8307a34c041156200c7f3d82dcd4e65cdef7205feddab41a241baae50cc8636d09e38541be" },
                { "ms", "7d9e134cabbbf64b46ed4bd3f8b71464a3a472b4ac7106de11114b635811ba8abf20a3e27ed22b05c773c8b2d8e348ea8a2d50102dd9edd1bfa6ad4c03473dce" },
                { "nb-NO", "1a6262931d6a1cd424f406fcac6f7758a5b0d207a175bfbfacb1bf432165f37d12a003cdc0c0c18c501b6c2bc21f9e4beb80ad30354473ab27690a890ef9cc00" },
                { "nl", "a2725e43356d5e978743cb03b72ff2422a7e6a714a15d1c773d0dc4abd25f1579bdc81adb965a2047e46715c7dd1b306051b2dc95b59db960ac2860a217deabe" },
                { "nn-NO", "f5a5eba28df0f2c1c722f0919adc54245a83edc4584838e53595eb85bc0fc748b4f4364427303938d9650a5cc6b2a15ca1bef3a84f8d6a01475f256086a74bc6" },
                { "pa-IN", "24c10c44eb322c90d33625093d6f8482ce521a41966930c2b1f137e59a74d1e2c7b2f5d72e6c4f3a5edd73126fc3bc0388d14d7fda88ec5ace8d61e83036171c" },
                { "pl", "1bd364301989c25af230762d7764e439a945602f8f4fcee4cccd9dc21e9e91b04a5c162e7d6a294f95de641c7a7852fc695e955a4a3e16eba900e7250abe7e3f" },
                { "pt-BR", "f0b482ab1f5f8a99ac016800949cfea2e76f5012fd75fc5821b9aa48c8887c52411fa847fe514a7eb7fc11ec88a256ea4d72d140ec52e710c26efb4321c221e0" },
                { "pt-PT", "2de6253e3142a1cb9250c48127933040cb0106c142ba0ec964eaed8134e2156689e49e99549647c3c39c9ae69a6f7c3657a6e2a58d9ed61c19f907eb789298a1" },
                { "rm", "c15212fb2824272073eba723ca396c53523a80b89ea223caba9f9efd9032f4eeb73072ccc729e873451abe5dda7293508f7cc3613b4a380e0117ff0ed22f3b58" },
                { "ro", "14888efe2d6e8ad8a51e41cf8ca2dc84066f713684491fe8458ec49de39fcd6f2b9401fac4db44dc672bf43b3c6c9b920a897d51165f5152869afdb0e9e86671" },
                { "ru", "99cb9d0ee09026080b5b884367540cb62c4272eb94efb0f99ed481e37b78e90a1bc80ee13f787ffb17062b47c3bc4c33fa2862136c188269402dee85b6cd369f" },
                { "sk", "29d5fc893a62bcdf4fbecd1ee55f54f030c04221304da0e6b7f48d5593ad1b5560de1335b3fc95f87e015b42a50216a6d81e8a74eaaeb8fae8174f376c681e6c" },
                { "sl", "d1b7d71dbec20f51b94715f79fb76faf1cb25edbf24e7aeeb0262166add437aaa2b52e3a4d6d986e6011d66822e5c1f2bc9ccc224c4c2f507ad59ffe7b9dfae9" },
                { "sq", "6f4790168dd188d71f8713a1e77c72de142057843dc24ce2eb9ad1753d5606c959bc895dd4dd66ea7d8d3115c1cba3877263449f93f056b94d987d6d778244e6" },
                { "sr", "efd9f40f7d872d61a0f7df754da9d9a30bcae65215bfcc9d7714ab31e1177d2775448842826bf47d9cab0cee5663142b481437b32c41c8a428b4c46f024d285d" },
                { "sv-SE", "f9b045e2f24d3596feed2aadedfaf3dd97113a1f88b9b529dcd4c6e7770817ec8ceddc5a5601c32b3b987753b64c80835df70fe722af7102ee6f1310b0452a4d" },
                { "th", "949ac65da550cd30d6a364fe19b83b9a79efd1fa8c1de0959b9c60f4b5078cb213817f648e21572915f9542af5f27ac85dfa578d442f6f2b37fd0719c704bfda" },
                { "tr", "d86c068e9bf9cddf658c3c76ed00f4a214af9937bf1d3a641e0357de0ebc7a78eee511c6eaa034ee9758579a6f9f1e99f345b06366e3ef259ed3f2e91c3a2a04" },
                { "uk", "16c249e68bd3446b56d762e07bb9076fdebc5404d65c6bf2df065a6e4469bc5560ddfc7e52f886c2cec25e6e8aa21f6cdbc31f60bc2dffa3444c019acf7f11cb" },
                { "uz", "113f3001f2871937fe35d5003757d98ebf4dd3ba64724cd130ca1af2ddd04ebd86ef118be17876212dfa51969afc1fc6a99af3b2db9f0492e9abf81e7c8f2274" },
                { "vi", "81a617518d7cb1917e7e95dfdc8e525f9b22883314305552d7c0d05c9dabc44e2ec9b82b54c99a24d7dfcedf84145168e497bd779bf8414f9db850f8c888f3cf" },
                { "zh-CN", "2d5fc8111a8d7b68ccdb403903cf2b16400b17e6b3e1e3474bf5fc0c717ec013d2d25d96d6b3e3c45f766020126b1e4469bb99e97ac295101f5342ed02208dc5" },
                { "zh-TW", "4fe18161b946eaa59afd245c0bcc765bde4f2e6393e746ae01ff9eb0b0b32a230d8144ce79d995b1c71fe102e91a8f666249213012c4bdaa0ad263baff6679fd" }
            };
        }


        /// <summary>
        /// Gets a dictionary with the known checksums for the 64-bit installers (key: language, value: checksum).
        /// </summary>
        /// <returns>Returns a dictionary where keys are the language codes and values are the associated checksums.</returns>
        private static Dictionary<string, string> knownChecksums64Bit()
        {
            // These are the checksums for Windows 64-bit installers from
            // https://ftp.mozilla.org/pub/thunderbird/releases/153.9.0esr/SHA512SUM
            return new Dictionary<string, string>(66)
            {
                { "af", "3a330921988a56eed590cc4f2744b857f2d1f98fc58f7ca36747b91e103abb8caa975f94a7e4a0868a8582d2f7b5ce1e9b482ac980bdcb2b55973db3ad6f0b57" },
                { "ar", "6bae80fee40a71f546e39c4c84ca278a324b6d46331a6c6bdc98c84ba28405cf1c91dbccddb95858b86cf83f477505816e5a4c3fd51613b1f3de29884750a84c" },
                { "ast", "0e8394abb1dc237bcd57098f4212e8ffd43a43860fb19f8c5b83ca8c8b40082be3f4eb6a8b7add5ce6042972d793936a0b9483722f1f7dcebdd7953910687b5d" },
                { "be", "fe002762f1cd077e867bcdc162bc1df32c34196bb7e34fc729fca6f5329bad1a27da7d7795dd4d6cc1ee8cc251effafd553b3a0ab40976d7037b64d3bf349c07" },
                { "bg", "177c71004f5a44e9f31428dbc347cf32f3cd595ebbf17e5f8d0fbde20d80fbe49016cdc880abbf2c45f94d9ed5bb6266e8097dd29e72b992564439837be38b4d" },
                { "br", "cefa5d1b39c519d343aaf74c08b7e985c5a74974b30af7767cb5fa51083d9abb21398c6ebbe8d91f16bca0514fe38f7583a8ab746a0f438b57a6dfda90f5d796" },
                { "ca", "0b4cfa93f6904813d97aa0cc823d4ca1a9057e1b7303fb57ee5fe7defa336ad3f784d2ab93fb6a10325dab0038b4c5a87cb56eacbf0f438a5c4fae0887c63743" },
                { "cak", "857df8c5939b1416eaf45f66e5e517d0108bc53388bfcda0bace66e4673f0c23a17928f9ab2565103587c51498d5f06cf809fb02393bb979dc82f20967c55366" },
                { "cs", "db656971343e599183d8f9d843ac40c5b2c1d533e9a0b91ecabf169730be7bbcfe677ae2ae95068f8a6be023a5ae2b89e72ee5cbc1371fbb082add1227f7f810" },
                { "cy", "20f6823c566cc3c0f6ff27522a0823320f2bd100eed4502d86e88ef43e00215d67f6c0473bf0dab8d37a8928607286f943f6e10402d98a2cf124ae03bc17e6e6" },
                { "da", "147008ff93d36e1aee2d160087dc784d1602bc7110310a2a71f5346769a1490cb2dde3c6a7dbad864163550a777cef6576195e045b339a575d97e3909f4eb0a1" },
                { "de", "893034a815183007cfee5098bb0631bcd1b290ca413cd2b098a8e4e1434aad7da7b2e9917f47cddde14758888d8b0da36a42d89c0f381f9c0d6e86882375c8f6" },
                { "dsb", "e27ed2015dd4f5f14a034dba50c46c76446c1ae38ec00be5abfb10da4111606cb97294a2a6fbe90ff1c177c5f5034f6cafaee01ca3510264bae28549bc7f274a" },
                { "el", "f0ac53ebad1203870893d30d8cf066b644c4e0bf289db91dae0007a894f78ac90cca815743dfff6a34659252fbbbeb635c4f1df3405d01382be3a02ccd1500eb" },
                { "en-CA", "47a8f9b57e50aff28614c26a52fb59bdae8f52c2038a05398ca09f30b0e2ac428fccc0ddbea7f6ea948b5568b1e5b5bf0b04957ff2afdc6de14f998d7548332f" },
                { "en-GB", "d279a6c0ab2c8a88ab46b697725744cea039a97ac8e007a42ca9d231787e4622279291d86146e15983425da0cb5ccbad4c7c678fc96303c31867e09face918bf" },
                { "en-US", "94b19ac36ff3355253991be616fff9b6741a669639e7c81284f7cf4dfe1be624a39c1cef15f2006894c9c79580c92401ba2e94bad7c3e44425bd37de41d2889d" },
                { "es-AR", "c5265ca7a35e9607af7ad2e50989dc5329e0618898cd9781caede336961c6e4d57c38593643c3dcb19a6e972b28d67321a4cdb125ac7b8ce973810a7a13fe431" },
                { "es-ES", "686aa558185267ff2d2ae902fde3b84572406f7f5ae31efb39328a3da15b6ec078565691c3ee27a46a29a7aa2b5328965fb4d7c9a62955fc86d46d651863e6d7" },
                { "es-MX", "a123f5621a40f6d1c9e834413843f7806bdccffc7c89a9eaaa6018f799c791a03b64bef7eb56a16b12e69e1baa044734455e4094b1d0f8af6ed2bcd669ac6ac5" },
                { "et", "79550dbf5a3d4ca748a572eced7999b84be9d870b692f18f488ca3668212ff994874672a9da07e011e2ac109b1dbd1e1652202474d65e7a73bc2804162f9d801" },
                { "eu", "0bc16b4d942741d29b7cda1c481f700dfacca1d70a6985b30f63a2c9283bf5354d9974977e2941356205f53b4ddbcf0f34852474474c14c92f49b8618daf9e7f" },
                { "fi", "3e3d9f3aaf55567d2239fd3f033e7cd3a9da6b5f61674c92b03c0e2bdfbb9009f2bf02c0b86be547708a48099a5654ac56a23bce7d624189fb5efa6626fdb97f" },
                { "fr", "fe848d60aed8a0790036c8e184057640fb9fd58b0787a489cf05f0f611775b0c808880cda4a3d3fbf8d384ccba8b67c7247da80934d1ea4c770ec10529ec757b" },
                { "fy-NL", "5622ad960b40f089c859660538156a4a192f415328d7b56b2c59ceeed5229c0f5210accdbff64bc94a00893149f729b5995cb6042a18b5d6c52f31874229d34c" },
                { "ga-IE", "04fb8bebdf0ade1229fc71bd82c7d87bd4f929514cec02080e075f3b3be53b23076fbc3dc1133d65a07f22f5dc3fa1e209e58b40776ab53928b0d676069a14bd" },
                { "gd", "fdb237239bb5be212956f6fb2c886b2a4f20a2d338bfd90789ef3f4dfdf6c3c0c1222e7c65ad372d8f6e40c7c774ccc9b08db6ce4e2fb95a73b7b047ab9eedb9" },
                { "gl", "2fb4782f9636c3ce09ff286cd4a811d22ffd733cdc165c721bfda01107a5f24b7fecfc5d2616f4b16f2ad9b56adc09f7dc9f9952fe8ad57edf652c2a9cb1d750" },
                { "he", "85baa079706509690f61fc2a938cb7ca8b6c1e306b49834f1ebf8a4526c77f5ac0be3ebec495a0cc1be94729e2d0468ea0af29b9f00d5cc662599b58284265c0" },
                { "hr", "e744ac3fe62fc33df430c16d2e67b692ad31f6fd90fad7c3f551489cae47a3d00392ab3420525a8c149d2090e44b06b1494f22db5f63005d9ba17b572ba0e2dc" },
                { "hsb", "cc5ab1c54184cc294de1f27dbf29dc2a1057c5a7c51fc2392fb39b37b2e9dff78fce9b8328d7c85116dfbd3e32f8884d7d40c8d933c6470831cd3744843f53d2" },
                { "hu", "95e40ead9bc6947523d8ce4146e9e21e239da619163f31e04a2fca841899cae74cc7ef06bdc4dae6e54a31b4530d1c44fd93547bb23d34ed2dc2c2c6c7fa853c" },
                { "hy-AM", "ead356233a51b7e975877d30f53574e9634eacf3d9ac9881a2f4e080d9f7a32d452bd0f96417ba15dabb3e6c20497bc3663f1704f009c0a65071fd8d7e559d0c" },
                { "id", "3944cdf102708e5549fc1a90a1b87120ceefa44e6cf259b68c1ccf4a4f28ff6347b297b2fdd80457ce6c06c6a70809f0095f093a36faa1c95154b068b4169001" },
                { "is", "ce95fe19498437da306edf0d576c5ef9b84bc4db7496a6046b4230de7cb9576075c3c3ed271da9d75e941e3fe7d3628d0d03a7c1543bf7c0a90d6ac8a2d5749b" },
                { "it", "7232bc2223d819aadbef019ec010230c8fec010b59f9601fc335346a10767b42207f0fb836429ea42aa1080564b494b77790255a9d44314cfce87418646a454c" },
                { "ja", "2ecd22e2546df05992f60ee839d832acbeef8b62488d3f5732ed7ab96ebb4de901467a21f57b56b1106fe5b52ced9ee2363efd538749f3bcd25acee627baf11f" },
                { "ka", "d98f87b04582136f9f7d1a0dab535f9807839c08de4f57ea35e37ab636d7a461f34e2ae1556e3cee7ea32efc70ab191baa18982be4405d5d1e3bba0af31b659d" },
                { "kab", "8dba3bccd6f02e688179be97bd74d000556a336acc026b8a67c48c38ac7cd72d6f8c44569313858b5fc3add2c617ad133da90b565fd57e24d396e3be00fd8f0c" },
                { "kk", "7da109695730bf18dcb5573ac0aee6ff765449fb6e49a22ba8376ee1398cbfa575ec7cc4c32d901b2f4a5f3a3fef7d0ed8fe46957d09bfee79d598f12796f41b" },
                { "ko", "a03d49d2453c3f5ecc2d3ccdfc361fd0ba0de9000bdcf1d3fc2a4d6f7e7a554e3d256dc655b85c9f9ac59877a60bde6c91f0dc2dfea7fbbe5c9270c3df32675a" },
                { "lt", "e51ddd2ff6edaed37a77ef221241781d878e0ce93c2e68eba36cd89969ed9c4409b18916aac7c28a2dfc9ee88065fdc3b07f34e5de6b258554d96b5740ade200" },
                { "lv", "6857f8d3cb20f8bc27a22e8d369826eec24968a9c50c6268ea5898b50508e618faa708699aaac8e4ad0ff80bd4956d477575b40a88ca0b5eeebcd09166c18988" },
                { "ms", "c78c7ee8dd8a998a689a009c7b3debea4e263aec82fb496c5f46e6f6a8e54bd868d6e2f4dbd07e9270c2079dad653f665ff5715746c38c2333107d7c61007408" },
                { "nb-NO", "94bcc07dcb69818c6372cba9cf9139f091db2d47a345cf8d5ce46ae457736496970144a1e07b9eed6651495ff5aed44b6f3619a491b53b9c36cc0f503cf37bea" },
                { "nl", "5f34a8bf5dd3892da7b891842d384e19dd68792f2a10e01fe5e01d2fd21a2d52bec95e5f94dd12a263da9bbc5c5d4eb802be46e5a1ffd6770130715777396372" },
                { "nn-NO", "ad3806c09fe65d1cbfae0ade51d829bed648b4b891366afb6b291320bea7ed5d5c3af1c149ce0fc46a816048aaeb37137add642f6d5adde0a97568751e344111" },
                { "pa-IN", "14aba619e9f8da1d3bace160969c713f1f758d29cc405430ba2613c333dc1b5fa49e4eaec8eb5c50cfd9c22cbf1edd191d82d0205d54e50a9e9dc1d85b650034" },
                { "pl", "e28357a8dd9d582184bb59608e7f75bc7861a6a6f0014d642cc8f134a2776bc1d2c120ee4ebe45de8ffb645b9a4b9611a79e3110703c30226043c8416b5f5bbe" },
                { "pt-BR", "1748dc1194093c4f22bdd45d91c1cac5ca5a0b5bcb26c9303d7b79cf587d08f0726893e10ff00b493bea271df90397bcc3e23726082aaf773345b5c0cd9b648c" },
                { "pt-PT", "69f5b53fe344f14e8a4ee47b60d943cf428f6dfe0ee29c29271822dc81bdf54a5d44e293c64cc93c1dc338cbfc2dadc178598da67419918d93e8ec828f7c1ecf" },
                { "rm", "6cfdaea1fb4f45ec3753ac3a84376f7cc94a8ffd335abec6202d6c52dbfef7e286eb3585beecc8c7aba9be6816858e97d3bae5d67a7f47a58ba037f890a77d73" },
                { "ro", "a139a2b49bcb1f97b82041c3c60d3b0e2eaa904603c9529880114b784efdb97accbb46342c2af7f1b8ef6257e942d964bc0a580588be76f40758b934a7c774bd" },
                { "ru", "a61648645d1d03f4302a44eef8dd3e8d8bd38f26e61be2ffe86aeb5e38f7c7ce797ea2d8e9bea97ce96358a639a58aa13b9866790cd9ab57112d24dba8261eda" },
                { "sk", "f4dff2005d368f50a5a8a020509591717f213d3d891b953a65e6d42095548fed990792e87d655e791b156e2e9d106b4a373d31e2996524e10b779f44e68f91c1" },
                { "sl", "7cfcf0bffe89fd84d8f5d8f8d5e2ff280aab3c13adc81a3f179dc7fa17fbd18696907ddfca63a135d2c847ef0cbf52e30ecf8349de8b2a0cc53479c2e720c23d" },
                { "sq", "12c5bab10f86016f664e4ef74f4b046779ff50c42f8cc969655d08d9404e6985d041b2f7c6cd3e32f83ad02919ac4160766b573d2fb16fee4520ba72a918f228" },
                { "sr", "974b1ab22e011fc045a5fd93a9bfd7bd0c0f1105cbab8025fb21620014e9c15460fae084052dc7b87693627c5e70932b6f83e764607cbef01c384630b454bf52" },
                { "sv-SE", "8b834ccf879da16730f96ef9587c5ebe109777bb32020e2489a939e0a450939378904b2f35770af5c94b0aac8edf35d5f42bf33ce4588c8e617092c4529f4d59" },
                { "th", "23ff8c8aa40698eb4311a15047331dd129b861e6c021a27356f5bddb09360a9c6855d9bfdefd0dd8f1873b6ed8344e5f15e634e3d9e0ec6c451ab9f73fa6a114" },
                { "tr", "830f15c38224a62fffe10c22fb4777a11da10b4c8709abe1c26fccd6469dc2813723c63b32fbf1a6ffa39dc7dfab757eaadab630c3263ed1b352c61f820b16a4" },
                { "uk", "f8db0292f1f3f9fc9f7b2ea2833771300f018cfe9881b81578c45103b9be900d4a4e814ad12d0baea65d1e367030d3969deff9c85724314bfb7d0aae50091dc1" },
                { "uz", "4f42a1a51c3e2d090848a340e97a22cd13e9821bb811e77b8d5688d0a5946b6ed4388c5bef41937c563b2f4a59fd6bd79742902ae044fa179bea594cd46eefcf" },
                { "vi", "3cbd1970ae9526f2c1aad712340379f8a3b73883cd224a0947db0369c87a473850b3e283d2236e3eb1cd3d28c505751d68271c03abe7becc69741ed8191ca1a3" },
                { "zh-CN", "39f24daef424359d8d02326234e59561498f831cbb87d0086fcce0382b6a1a62334b2865b6bb384bcd5746a5e393dcfa5c44c02bffe925b01040b2cd47466e5d" },
                { "zh-TW", "0e97267ceaba6ac3782f9ae99be8fef576a456b0873751e007c5632fca4184494e4000d36ef0546031092e53030fcea6b76fbc5d0a0751131e48e91ac78ebc16" }
            };
        }


        /// <summary>
        /// Gets an enumerable collection of valid language codes.
        /// </summary>
        /// <returns>Returns an enumerable collection of valid language codes.</returns>
        public static IEnumerable<string> validLanguageCodes()
        {
            var d = knownChecksums32Bit();
            return d.Keys;
        }


        /// <summary>
        /// Gets the currently known information about the software.
        /// </summary>
        /// <returns>Returns an AvailableSoftware instance with the known
        /// details about the software.</returns>
        public override AvailableSoftware knownInfo()
        {
            var signature = new Signature(publisherX509, certificateExpiration);
            return new AvailableSoftware("Mozilla Thunderbird (" + languageCode + ")",
                knownVersion,
                "^Mozilla Thunderbird ([0-9]+\\.[0-9]+(\\.[0-9]+)? )?(ESR )?\\(x86 " + Regex.Escape(languageCode) + "\\)$",
                "^Mozilla Thunderbird ([0-9]+\\.[0-9]+(\\.[0-9]+)? )?(ESR )?\\(x64 " + Regex.Escape(languageCode) + "\\)$",
                // 32-bit installer
                new InstallInfoExe(
                    "https://ftp.mozilla.org/pub/thunderbird/releases/" + knownVersion + "esr/win32/" + languageCode + "/Thunderbird%20Setup%20" + knownVersion + "esr.exe",
                    HashAlgorithm.SHA512,
                    checksum32Bit,
                    signature,
                    "-ms -ma"),
                // 64-bit installer
                new InstallInfoExe(
                    "https://ftp.mozilla.org/pub/thunderbird/releases/" + knownVersion + "esr/win64/" + languageCode + "/Thunderbird%20Setup%20" + knownVersion + "esr.exe",
                    HashAlgorithm.SHA512,
                    checksum64Bit,
                    signature,
                    "-ms -ma"));
        }


        /// <summary>
        /// Gets a list of IDs to identify the software.
        /// </summary>
        /// <returns>Returns a non-empty array of IDs, where at least one entry is unique to the software.</returns>
        public override string[] id()
        {
            return ["thunderbird-" + languageCode.ToLower(), "thunderbird"];
        }


        /// <summary>
        /// Tries to find the newest version number of Thunderbird.
        /// </summary>
        /// <returns>Returns a string containing the newest version number on success.
        /// Returns null, if an error occurred.</returns>
        public string determineNewestVersion()
        {
            string url = "https://download.mozilla.org/?product=thunderbird-esr-latest&os=win&lang=" + languageCode;
            var handler = new HttpClientHandler()
            {
                AllowAutoRedirect = false
            };
            var client = new HttpClient(handler)
            {
                Timeout = TimeSpan.FromSeconds(30)
            };
            try
            {
                var task = client.SendAsync(new HttpRequestMessage(HttpMethod.Head, url));
                task.Wait();
                var response = task.Result;
                if (response.StatusCode != HttpStatusCode.Found)
                    return null;
                string newLocation = (response.Headers.Location?.ToString()) ?? "";
                response = null;
                task = null;
                var reVersion = new Regex("[0-9]+\\.[0-9]+(\\.[0-9]+)?");
                Match matchVersion = reVersion.Match(newLocation);
                if (!matchVersion.Success)
                    return null;
                string currentVersion = matchVersion.Value;
                Triple current = new(currentVersion);
                Triple known = new(knownVersion);
                if (known > current)
                {
                    return knownVersion;
                }

                return currentVersion;
            }
            catch (Exception ex)
            {
                logger.Warn("Error while looking for newer Thunderbird version: " + ex.Message);
                return null;
            }
        }


        /// <summary>
        /// Tries to get the checksum of the newer version.
        /// </summary>
        /// <returns>Returns a string containing the checksum, if successful.
        /// Returns null, if an error occurred.</returns>
        private string[] determineNewestChecksums(string newerVersion)
        {
            if (string.IsNullOrWhiteSpace(newerVersion))
                return null;
            /* Checksums are found in a file like
             * https://ftp.mozilla.org/pub/thunderbird/releases/128.1.0esr/SHA512SUMS
             * Common lines look like
             * "3881bf28...e2ab  win32/en-GB/Thunderbird Setup 128.1.0esr.exe"
             * for the 32-bit installer, and like
             * "20fd118b...f4a2  win64/en-GB/Thunderbird Setup 128.1.0esr.exe"
             * for the 64-bit installer.
             */

            string url = "https://ftp.mozilla.org/pub/thunderbird/releases/" + newerVersion + "esr/SHA512SUMS";
            string sha512SumsContent;
            var client = HttpClientProvider.Provide();
            try
            {
                var task = client.GetStringAsync(url);
                task.Wait();
                sha512SumsContent = task.Result;
            }
            catch (Exception ex)
            {
                logger.Warn("Exception occurred while checking for newer version of Thunderbird: " + ex.Message);
                return null;
            }
            // look for line with the correct language code and version
            var reChecksum32Bit = new Regex("[0-9a-f]{128}  win32/" + languageCode.Replace("-", "\\-")
                + "/Thunderbird Setup " + Regex.Escape(newerVersion) + "esr\\.exe");
            Match matchChecksum32Bit = reChecksum32Bit.Match(sha512SumsContent);
            if (!matchChecksum32Bit.Success)
                return null;
            // look for line with the correct language code and version for 64-bit
            var reChecksum64Bit = new Regex("[0-9a-f]{128}  win64/" + languageCode.Replace("-", "\\-")
                + "/Thunderbird Setup " + Regex.Escape(newerVersion) + "esr\\.exe");
            Match matchChecksum64Bit = reChecksum64Bit.Match(sha512SumsContent);
            if (!matchChecksum64Bit.Success)
                return null;
            // Checksums are the first 128 characters of each match.
            return [
                matchChecksum32Bit.Value[..128],
                matchChecksum64Bit.Value[..128]
            ];
        }


        /// <summary>
        /// Indicates whether the method searchForNewer() is implemented.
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
            logger.Info("Searching for newer version of Thunderbird (" + languageCode + ")...");
            string newerVersion = determineNewestVersion();
            if (string.IsNullOrWhiteSpace(newerVersion))
                return null;
            var currentInfo = knownInfo();
            var newTriple = new versions.Triple(newerVersion);
            var currentTriple = new versions.Triple(currentInfo.newestVersion);
            if (newerVersion == currentInfo.newestVersion || newTriple < currentTriple)
                // fallback to known information
                return currentInfo;
            string[] newerChecksums = determineNewestChecksums(newerVersion);
            if (null == newerChecksums || newerChecksums.Length != 2
                || string.IsNullOrWhiteSpace(newerChecksums[0])
                || string.IsNullOrWhiteSpace(newerChecksums[1]))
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
            return ["thunderbird"];
        }


        /// <summary>
        /// Determines whether a separate process must be run before the update.
        /// </summary>
        /// <param name="detected">currently installed / detected software version</param>
        /// <returns>Returns true, if a separate process returned by
        /// preUpdateProcess() needs to run in preparation of the update.
        /// Returns false, if not. Calling preUpdateProcess() may throw an
        /// exception in the later case.</returns>
        public override bool needsPreUpdateProcess(DetectedSoftware detected)
        {
            return true;
        }


        /// <summary>
        /// Returns a process that must be run before the update.
        /// </summary>
        /// <param name="detected">currently installed / detected software version</param>
        /// <returns>Returns a Process ready to start that should be run before
        /// the update. May return null or may throw, if needsPreUpdateProcess()
        /// returned false.</returns>
        public override List<Process> preUpdateProcess(DetectedSoftware detected)
        {
            if (string.IsNullOrWhiteSpace(detected.installPath))
                return null;
            var processes = new List<Process>();
            // Uninstall previous version to avoid having two Thunderbird entries in control panel.
            var proc = new Process();
            proc.StartInfo.FileName = Path.Combine(detected.installPath, "uninstall", "helper.exe");
            proc.StartInfo.Arguments = "/SILENT";
            processes.Add(proc);
            return processes;
        }


        /// <summary>
        /// language code for the Thunderbird version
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
    } // class
} // namespace
