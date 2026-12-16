/*
    This file is part of the updater command line interface.
    Copyright (C) 2017, 2018, 2020 - 2026  Dirk Stolle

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
using System.Net;
using System.Net.Http;
using System.Text.RegularExpressions;
using updater.data;

namespace updater.software
{
    /// <summary>
    /// Firefox, release channel
    /// </summary>
    public class Firefox : NoPreUpdateProcessSoftware
    {
        /// <summary>
        /// NLog.Logger for Firefox class
        /// </summary>
        private static readonly NLog.Logger logger = NLog.LogManager.GetLogger(typeof(Firefox).FullName);


        /// <summary>
        /// publisher name for signed executables of Firefox ESR
        /// </summary>
        private const string publisherX509 = "CN=Mozilla Corporation, OU=Firefox Engineering Operations, O=Mozilla Corporation, L=San Francisco, S=California, C=US";


        /// <summary>
        /// expiration date of certificate
        /// </summary>
        private static readonly DateTime certificateExpiration = new(2027, 6, 18, 23, 59, 59, DateTimeKind.Utc);


        /// <summary>
        /// constructor with language code
        /// </summary>
        /// <param name="langCode">the language code for the Firefox software,
        /// e.g. "de" for German, "en-GB" for British English, "fr" for French, etc.</param>
        /// <param name="autoGetNewer">whether to automatically get
        /// newer information about the software when calling the info() method</param>
        public Firefox(string langCode, bool autoGetNewer)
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
            if (!d32.TryGetValue(languageCode, out checksum32Bit))
            {
                logger.Error("The string '" + langCode + "' does not represent a valid language code!");
                throw new ArgumentOutOfRangeException(nameof(langCode), "The string '" + langCode + "' does not represent a valid language code!");
            }
            if (!d64.TryGetValue(languageCode, out checksum64Bit))
            {
                logger.Error("The string '" + langCode + "' does not represent a valid language code!");
                throw new ArgumentOutOfRangeException(nameof(langCode), "The string '" + langCode + "' does not represent a valid language code!");
            }
        }


        /// <summary>
        /// Gets a dictionary with the known checksums for the installers (key: language, value: checksum).
        /// </summary>
        /// <returns>Returns a dictionary where keys are the language codes and values are the associated checksums.</returns>
        private static Dictionary<string, string> knownChecksums32Bit()
        {
            // These are the checksums for Windows 32-bit installers from
            // https://ftp.mozilla.org/pub/firefox/releases/162.0.1/SHA512SUMS
            return new Dictionary<string, string>(102)
            {
                { "ach", "187d0285fbd8c48fab7bf3b469137da804e6af02a49c17c7c1a699c5b63fa9c0d04b9a903dad3ee00c592072d551a1cec9f5a850daba75bace09135b4e716501" },
                { "af", "0c5717d2f27ff980a11b6023a6ed99b4daae1d328eddba2271e3fa17be1023e637b916454961bededb9aa9eacb331e8147e041bca31daf911564fd0fc35c372e" },
                { "an", "168082f935d96adb6b69f68f4181aa9233cc187af903461bfdc5312ebea16bc0ef372b52cc9ff97744bd5a755086bcb78dec9270878ffc0a509e2fa94f889ad4" },
                { "ar", "255b021976331dc2e109cae1767a06a7382cdb22c4f60c7c5beab2adef9e659ac25384171ec8f09594913cd37dc1985e729bdf5963b4e617f8bf44448f1646a0" },
                { "ast", "31e8ed3c38b62c677f960dedf0785fcdffff6d1e7bdbbd59e7ff40747bb598d170ad5ebba2e58e052c3c4850c9a3437a471be7b407882b07113cac9dbed9f0da" },
                { "az", "18ff06ad76df0481e7e1073190a04090677d2de19916789a8bc206081a22bf5311ea294a7e2dab30367ba97746009287c320d8006374f3f8eedc2468db71b952" },
                { "be", "bbf606eaf955849682f68c9389c12b348bec3cf5d0b8d895108e982f0a475f8542dd19b8f3a05efe647ae2ddbe3994191c961763e9bfce3206ebc85fc2b10766" },
                { "bg", "511e0be4f8efb82d40a20d60a3776156c82e11e16e2316f7bf131cb8af43529039bc3e09e4d25ae5875928d61548b1372578ee57a22f40d8c661733a264bbf68" },
                { "bn", "fad1124d35b8d0c3ddd1924095e10927c66fa91b4a334d90eab4155a8bfdae4fc32098f939ed4210634aa1f9b912d83438e5c6850d666efdbc62f3e8b074ae3f" },
                { "br", "6d59f5036c3181809238e08f233a8a4a976ff468ab4c6fde6c7b0bdc77dd5ac3a0e866c3986e36f4b59f2bf695a5fc98b7b316ef0ac83ee9f0df7b7d8fadb095" },
                { "bs", "be02871883f45e90e440a4bf9d273ca31705f4605b8c3070d43f1eca73b7ead7ff8ecbfbb127f3ed9810fc481379df93599cdb08d20f310ab4acc8619d32eb7b" },
                { "ca", "195a50d9c4d2f6b8887a030c74681f569fea553e739d7e029160bb0aa43922de0f0edc695eade9ee50036bd5deac87a4a1c7a094a1b2eb02c54531a65b0e9822" },
                { "cak", "b38f9610199c424469ba14831e6ecb094364b4fca613928e483cb05048dfdb5cdc37b953268ee25fad9d00e9a27da3c5c66310dd3b4f772bdd6d170df41409ad" },
                { "cs", "640f1d35d1c829bf444a1c31cbcacb7374972fee901ae97e17517f563473d11631d32c62301dadb2458b8957163562d685bbc2a8e67d0a88946e0a715fe34dc3" },
                { "cy", "4226a59952533c144970511cccc8638f565fca824ffc3523d87ce13d4491447a66fc5e26f7ee7b9fc68ba012e339d397baaaee2bd803f6c92fe135be6df00343" },
                { "da", "ffd8b9906bd145b306f78975113a38597e26ece96d231c71179a0edb23d689bd09433f0d98de2c871590b035357471b1694b295cd01dfd8b47e8df96141e172b" },
                { "de", "9999cfaf60b35fd6c13eaf8b755ded92a32b6138213e8e9965a3112fe95ee460194b714777d5d27e33d1da05637670af8e84eb7f31472ae6992a17ba2ed27d02" },
                { "dsb", "26be7661e519798ea06d2218acb0aee9bed6be00a699c5667eef73fd6274cb763570165517e6c966fec19f379f4554b266884b88ed5d20d057b2041db451a110" },
                { "el", "302b7ee0b2505cfbd1c0d82f2e1ebbd7a71283f1befa9fd3ee9c15888c6e03c53e36aa01b81524fa5d384d558459a627051242b3242c63b55f2c6e640bd6c158" },
                { "en-CA", "4c8105b8d1776c1c93b13016629f724b2f04c6e1c058a37daea21792884d3d946362c65cfd912d919ae804f4a1a14f610c64f8f8c36f3aa96ebcda320fc56800" },
                { "en-GB", "4529f779629c213eea9b3a7e30bfba4b6277560b245b959644433c35f3ed06a205b07f21549b82b2567b440bbe9104877e04969c194990367ba9835de00f3474" },
                { "en-US", "8d4932bec0d83b37ea2d428ed6799d17cf2d88cde1d5cabe2d26f8ccb181e3c3512afa901f5f635eceed83e17972e83607ac07d246d1176a6395812bde394a60" },
                { "eo", "2ba1d157d6f08dddc076a19e4ef023fa09ba2db4e1315d93b5b36840e10691a3c8a68a5398851bc050c9e08c00d8e3e2e9a05de6983eb58945f4d2fa10c22b76" },
                { "es-AR", "f4ad83b73c03505488564303a083b57543c04e49727860ca1a66f0d15197b6d2bc155d4bf3f1cdec4cc390c4f2ed96ba3709c8eaec82a2545b4f0099b43e0632" },
                { "es-CL", "76511e4a19ee61fc612863857442452a6ab535cea27ba4718fe9e33e088b1fe5f74b6c26ccd5dd00998f52a48bc5af4ebe2e9dedff9a8c93931dc4d958e85b1e" },
                { "es-ES", "d05bb913be79b22a26a2c0afb87349bb3c1c381db7606f0c143ce566fbfb03ff8aa2cf169b0ddf517eee34b783f7118c7eebb82cedd52c8546d7156a4f10d64e" },
                { "es-MX", "a4471045a57900ca988e7898e6b55d82b3db66dcde4a4c24ee4e19b9c7e50ef17c47a415918f9453bcd852287fbf4413f14f80470f5fab1a696fba8720028901" },
                { "et", "83fdec49df38f9b1cfd2c6ed4d118e58e48074c147e6121905be2132f895e260c49c00b25b47cb51f7ebd3b0f3d7164d0d861ba2d3d841bb40626a1f436bdd51" },
                { "eu", "65ba526bb120055aa1131e9101a1d353e4e6d7a8f52c63575a5f711d8653cf98199b87ad506de58a5d2e6f4e7e495cf233bae3b5318769469638e09c41135e09" },
                { "fa", "fff69efcbc1126b5cf32f0161973c5f1bc7d32262f044fb5cd55d8c0df87f3dc64ba7ebd81d539488a4b0784de6fd5ad56e5b1a335448ef94ef870f0047d2fb1" },
                { "ff", "bb92c99d849f048f82435992653a852b6046d299210746be3ff013b47dd03bb1a80a7625d2b31cbcf44dd59d6e665abdeff14fcfc2f290c3fab99418f1a91697" },
                { "fi", "ad9bc08c2672729b67927992375dd6b45d6a5e7191349a17b83236e01ebb3035d51c1af3b78ccc200ee7fc87faaa445bcb8845ee084737b7950db77dd0eb9e48" },
                { "fr", "2d21031ae2bc171e28b02511e87a1493b559d6fc782ce0fc963247b21212b5508b708b96899eefed3a7a408a38f8cffda67d303c2f60ed2569a6fe2079dd71fa" },
                { "fur", "d70a9a5d33737a03f97143b9e528e523130bd1c4d80ea9853bbaae99a35ce5806e13f7092948446548bfe78aa66e6111807fed9c05ca92b1b403dbf3c831b773" },
                { "fy-NL", "0da913ef82b0e04ccdb6cd50f7d7aece42a0fa1b4a1b39b0d69db9fae5e173f8d15e1d67a7b4ec6488ed03cc87a29c9caa9a180a4aec1e2421100d4eb82ddd89" },
                { "ga-IE", "74e7235d395234d32b13ac0abb9c7b14c2bbf571effb00a32e24414b5995cc4cd0e5cb29d73a18f57ae33622716ee919c292380bff2016d9dea4d89581e452b7" },
                { "gd", "b20b5de1a515ac6f16b25832e48a4b886135c48744e3bafcf17c8db11f96e9e279d905168d2ebc757063b8d45ed5599bc10d5ebf74fe0ff72dcad621d6ea528f" },
                { "gl", "782ac11639350f2d4a2c6d6c672296858e31c4d84ed67b6bfe36e45a15f4a8a7719a713bbf10821c17a9fd03d7d610ce65137b1e37fcb01fefc22c56e333042a" },
                { "gn", "c789836096b739248837e598ef9098b6e3a66569d9853a24a8bb5c8339c2362d86ae452fa98b7f89c6cfee2d1885c9ea352deb58066580510c567f3567a00f19" },
                { "gu-IN", "4cee16f16daaa38629d60a19e1648ca6f104e6b509401d9f1f5dcaa6cb7e3c2e4e7ffc3b8d636a243dcf4589ecbdf26e4f205cac73b57c074ec842c0a81621e9" },
                { "he", "9b95fb6c919503bea202f4b3904d8b943bc9f04955a2d7542efede6e20c76b598cbe60561b598ce8524150f516304e1f8d4e27b3ab73ecbe6d395d4822b2b6ba" },
                { "hi-IN", "41e8592706f25417334c957227e16014d9e7840dc0208a7b5b48595178d8b17a032336f2c9c699936feb7a9f527612d0b815da57ec5dab7070e070a45ac3d56b" },
                { "hr", "26de9be5cbf3840cf19dbaa4ad17b462c0fd0c4f2d7df95f4bda847397df293f67005f2f94e288d69651b43995b8dff144c49aaf899195ebd935bdbecbbb0a50" },
                { "hsb", "faf9f4a7f1036541c1da5f23b2f1fde9f5ed5d09e006ef457d6fd910d114e7f54885f797ae7124267d146aad94fc00cddb029677073cc426ca137ce6ae6aa0de" },
                { "hu", "f9613d5b19a93794626386c1dec2f96ded57c2c41f5c688261b33d869e18caf6451d138c0418b0239fceb9fe99bc2c67cec4ee4c08e88d601327e0a4baffb9bc" },
                { "hy-AM", "de6a049bef7aa11f0f868bdc0de1355d2a537b93e0853097b08fb6530e7acab803faf224ada7357ff7dcdd9486f13b5f435f31c10f6f2e779b53068f287f77f7" },
                { "ia", "bcf94fe38213ef0e79dc7244bd48b72f9f9c2f1cec2bdb15e51fa75d4338523fa300177257a689166341d736e9bb07215377602dc21b6e8d4dad277487189086" },
                { "id", "093d7d2ce0a4fba32cfe1325d16d70241a923ce1589581607e8adeb74abfc2fb615d6e2ece89b49730f5cdbdaf771579d55efa2eb6124b1632ff3d5e738ced2c" },
                { "is", "e3b3e3aff57ed89b00b4cb930911d81dfdad27d1c585f01864497fefbc6229c468504d099345e806d6a9f2d9e8d8e8f893d9d33acb344e03642f4f309e9ff4df" },
                { "it", "baf6fa620bca02ee71780e5e9286bcb30b7c3f91edf78a5734092bdd59c74a1af7557412f9d57431faf1c073406b1507ef41d6863367c9fe3aa264bff80037a4" },
                { "ja", "bdd1a3ec963c965b5e9d5f178cfc752d7d2497cac64c3ddaf4728989a05ab042dbbe49df692934a389adf4d9d2199efe21f5fdd574100ba1bad34b40ddf25ac0" },
                { "ka", "1992cbe77cc90e1b7a3f7da3289b8fdd67365485a903ce08bfda0fe84d517633993b511353aa21e3285fef453f4131ff4aa5b0ddf2440dcec6bfa1fa5c395c71" },
                { "kab", "dec8f0c79f294160263773397cb9e98624cdfacac6aab03ad651bd9f73a7fbe0cac8dd77203bf39a49e30c54725f99bc58c79a620e39212aaacc992ea95a04d7" },
                { "kk", "09d72135c97e843c7221a6a22becd4dc850e3719e70f115e925af3a1445167d5fde922d7f098ced4e369dfa50aa57b56548f6cf10a6a4c86699d86176cfda94b" },
                { "km", "7d2bc735440706c33552573cb80b6ca4ed5f9ce4121ce5d5b92df6e62f4776a4a235921ab9f746c434a5b25748c55f1406f0ebc7de2887bc5892a77be2ece756" },
                { "kn", "98a5bcde9297c32bcdbc5847240513c4a28352e0c40832609888c3f59fb933f68649d4a7a49a97cb35a1591c476fa8616594da56f7bf34bf7ce04c43bf95b981" },
                { "ko", "faa83d1f2febca7da232d9de1c94c12930e6df4605da36ed6dd226ca4a1f1eef46341a06bc6629bfebd6eaa605f2ebbdf23a5341af13ed22e6f5736b4389fa42" },
                { "lij", "3a25df555207e6c3fedb1a4db85671ff362069c6ec1ba9fc928a70c9443b7f4776a7da958d56c8777bcbe24465d843271c6bdb619aa99e7d0fc58e00f4650e88" },
                { "lt", "0c88295c985c36948e9a4835d22b91d1a56313c0204f70e972c3b70f913105d3e6515dff7250631c59d4afe49be5c72aadb8b6a3480c50e3e7d2139a492b825b" },
                { "lv", "746bcba169ecbd0bfe53856e38777f81cdba19bde2ed05fa3b9adc0707dde20f91cd292c874beec25536d4f6700cca3c25df99bb0f31ee2eed5a3cb5e1b2d92a" },
                { "mk", "cc9edae7301f167a02211d7b89c6325a8f4ce0b0fa523ecad863793029b08dabd1c831422e9078e5ec0727313465d6b7659bc1b1ae506848757e384b7830451c" },
                { "mr", "b5cbe1228a3681df3a70920caf9f735162930fc3debb16743b041383fd570304edee561c917d2b11c43fa9e31929cf77b4b0db0fa60a2a67ed21cc7b8b38896a" },
                { "ms", "b28e530a3eadd3f0f0c5b7a50a5373f4638c7958f75e0cc7f8745e644a70f95f948f59aa36fefba4f467a8b6f0f3d2aa84a29e89dcd0dc9f9c99212203576e11" },
                { "my", "d4c44bc8ff328a886c33a5577e1a537c9afcceb11d8a5528b7d6b654834d2c08e593150a2216f3e5d334314cf585630be38b02e04340c2d97263c151a9206831" },
                { "nb-NO", "f3cbe64a9eb396886ef20ce1a66412a01856aa463a6c0da9af15f1a806ddbd0d6bd16804b1b95323c39514ecac4b8219b37b3ad380fa9939930d3748230cdbac" },
                { "ne-NP", "191ff0314053d411f31f902ea8223641136bad2ec5c57ee1293d1885adbf5f2ecb3f4b1e38dd1d6f1dcaf59cbffe7373091f283077f5b4a552197b4e4cc21faa" },
                { "nl", "7345b6d40c40e5453fad2106a6263e75057393e16aa7d7f0b60c0571f769226d6b2261916985cfe140f7a9ac4576b4d50d913111a1c6841d7ac09e569badca79" },
                { "nn-NO", "b026fe45909a68ff7fcadd7b56e60ac68006e735909248639c7560dc94b259f7a556c16f3f08bfe0d83b65c6418c68bd5f04c3e3b2854a85036339ec51f2292d" },
                { "oc", "1657d9df76371bd67d27f67b0ff712d8d1f916dd02d1807e4b386286e3d9e7e0856ce0364195a5967233cbb22a8574d7f7073fb03b822865e901dfdfb52a5868" },
                { "pa-IN", "674926dcc39aa17ce7eede9a7bbc293f5258c62ce1acd86e1055be715a96c0ad4a04a9e20510617bfe6d02b6abc937f78f1e227f5e81a363e9ad56872c50f90f" },
                { "pl", "2b4dbcaaf8b8e9b45b4055297594fa06d7da4b9986139e4a39662c6137f2bf110c0cf2f8d9d41887d1a7206d016d7624a2536e978fcb18ea13b14e363d228746" },
                { "pt-BR", "710ceca43bef36803c765ea7bba02a45f3e9469dbb30d8ad69b059d7cd16bf160200596eb543b593256ce5f491c1615825e570b1b26527f8ec6b10d2a440d72f" },
                { "pt-PT", "f01b0527ddf6206d46f161aa407dfa50c204afffa03e9e00db78e06e21c33ea12a01d9d95ba8805e642624e4a7340bd68fbea0eae069a42e86aedf67929979bb" },
                { "rm", "c3d962f875966bcb10faebf1b73ecb45e9202284d31eab77a8fee5e58d01d32531aee042476d087cf81a72eb88b03c8d1774ad69fd4deae875d5fb0d2165d8a2" },
                { "ro", "56a8efcd8d106f431a1b8f45869fcd878ee7fdd1707a5742268d120a31194de3f3602270e307a102ee87456c7d79718f176f560e4e412752516c6f43001b0d49" },
                { "ru", "39810529c563646a1f232401205e76bd4ee5ce1dcb989e4c70ef441efdd463ccdd4414d4d0a66aa2c95bb59260cce35764534fb52fa1503377cd99f50a157e9f" },
                { "sat", "7df11d2a32cab1e389297fea66ff6570720f08d6f936a48d63ab5e14e4a3213f33234f5e310b4761ae2e639940b3d12a7b354a29ea68958c1ffe1ca85a1158a4" },
                { "sc", "d4d6a338ba4e87fdd039891039312b54acf5c70785582a011dc0d7cb992357ee579a7619948df36154ad97b6488530e791d1dcabd184fc9d4f4472ee35454a9d" },
                { "sco", "f184d92ce239857a505f541c7edf3aaf7227b4cc840b38e2686768b955d73f2143ee4078e123d6f3c5d288c99a52dad420cf0aac3fc4ed841bf3e01fb7bb8337" },
                { "si", "accb491a9a09a63f3140f1031163f10d03d1ed8876d425062c531c715d31b7aee1c73f8b00357377e553d3d7e08dca0b1c2283b7bea62b61c18feeca6272cb16" },
                { "sk", "875654d723c2511f03cd35adf38ba013b08825a2a89b23db981b8d7ec506f6c4e48c4f5fcbef92afb765eea0fb019ec84a05475e61eba0c23ddd64edb2a72d3b" },
                { "skr", "21f06857cdc4dc48cec923f1fbd41e812359000cc334d05f77cd2a19c1c192760addb01b83aa5a6508bea1bf0a40861a21b1c181d88957039f4533183243fe4d" },
                { "sl", "9bf6d68a8e3e645e862e34e907fcc0025b3371cfdfc39928b6099743b5b0484f771d2b5a2e3414cd1e24e978dab0ab64a5ed08753fa91a6eef267e8548870485" },
                { "son", "314f3e05391244509944f2b398d932a0dc504aa140e6eaf1b050c1b250af160988e133280e8c3d0eb2ac6cd84f48bff4e3fefe161f06ba99c1dcb9e046515129" },
                { "sq", "23e8bc28694f2f2ad5c28f4695b208cd2066f6e727f39b15c9519692cb6bf194e68d7c253a139ef6f24f1705b6c6b74e46adfaa62dfc0e5794cc2f780def7baf" },
                { "sr", "4cf29e570eef9dff6a24dd5ebf93000c91307fdeeec2f877c6f7157446659ae803dccb4ab6bc4217fdd91d0b868b5e327c6043d226ed9d44e2a466518a0204a2" },
                { "sv-SE", "33bf8733c8d3145d72ed4a8bc3576ad9be013c10367c0ad9662c2c76aa3a8e66561038b7da3b492f0a57498ed938abcf4eec58d5d349057dfe809d2ac2033e08" },
                { "szl", "cb630b003fed911a13c17697fa987be0a254e2ca7c78c22365f4ef5166a56d4a7d8db430ac90564fbe1dc98c15298b8e68dbb1fb5e1e72eb335f4080850fea63" },
                { "ta", "25d0d9fd3f8d3de997af55418226d8537bc301c8d05df944f6ca8971ded00a5123bac802b8a37955a4d110facf20455cc3ff230863b1d8afd44561990ad66b10" },
                { "te", "e78abf3536c92e78a0b71a6654bdd65ab3d1eb4fa08d52b094f36f0d83a1ef3a873e20e30e7edd872644a473d790b9e2ad997338f61923aa4ef5ca615df853e7" },
                { "tg", "09df7a203a24fd00da71ab51df0a299dfa140289fef03a2d217371482489e7e50f6c2329be0d8ccec44c78bfdb283504849e32241361e5c017a6b5d5ec19506c" },
                { "th", "dc68b934ffd407b3d17400f5e760b7671c1389cdffa6fc5cc0c1e6b74335d6b8474e41a13d2f70b616be5fc8dc0e26cdf5188be164ce29a149c91c452b37203b" },
                { "tl", "ad83963d5e2c25b4709e16af0643541d9b76e6fe941ca0407022e93a6d8171f090bbfa7280e48d2bc6882babf6bfdcb3f1a0c08bf7fcda5f50214659b937a455" },
                { "tr", "baf427fce13761d99de702d0d130de63988b6044d6f7c54e86d1234c7a797b703fd901d182b8fd10d9c87395b4fff79f865686a5a7c8de07e778dcfadb62a69a" },
                { "trs", "27f564eff12da4e90729501bb7e029356ed51655b0977237619cab9284d2a4149e9bed54e9edb6246fcdc0646d6b34c3ca9f088ea397785cd5bf0c4ff4719ee4" },
                { "uk", "4f18f833c520e6e9ec615db38af25c9444b3c7f9bb4bf94b9021804e144d615f4a1ac4d277fa0df7c8c2b3e4eb50d8ef3924137ad260179b41419349c68fa54d" },
                { "ur", "dfe3bc66159153adafa54af5bb5192acf9668f97373e3d2476297644bc12dcdc9723b37298f9031cf480af70a7983640eedcd46463c696c27344b42ba769d64a" },
                { "uz", "eb24c30b374e42f4deb1f4d7994d921220a0344406a34a1b045c684a0e903b2757cd953825d5ac813cd62ea8dd3c42b4f9dff9cbaf9e5aaf8608bc7b254ef4e1" },
                { "vi", "27ffed45c1ba6dbf10c36a838d5fd58f6d40beee462c63de116b8327ad0bb447e4d43cbba16cf03dba2b6920bf0c0142befe6397da1904176bccce55abb7b527" },
                { "xh", "0071b98c66d74a3d59110dad55fa3d9b310cf943b1d8be92986e8727d2d3a4a9e801b927fe51064cea61f4159a5992fcef7f49a01435db3934ac81d5e421b55a" },
                { "zh-CN", "dc5eca14688d6943a456dd22829565af74b8764e9b539a18d8535f1583ba1d322fc508475234ea6c31a75e2f2f558c9d3449d55a1ec3fb1f498c71e81535ea19" },
                { "zh-TW", "5bcff95dbd82527b4e521031b3a3c509c47ddc509aea7a499fffd1831e6359c4a33416471cdf694ee4854b9bf98193959ff2de80e074b57857145d609bf88f64" }
            };
        }


        /// <summary>
        /// Gets a dictionary with the known checksums for the installers (key: language, value: checksum).
        /// </summary>
        /// <returns>Returns a dictionary where keys are the language codes and values are the associated checksums.</returns>
        private static Dictionary<string, string> knownChecksums64Bit()
        {
            // These are the checksums for Windows 64-bit installers from
            // https://ftp.mozilla.org/pub/firefox/releases/162.0.1/SHA512SUMS
            return new Dictionary<string, string>(102)
            {
                { "ach", "c46dcca8b0788421ea9df21bf5c4e3a4f74aac264c26acb658de81ab4a418dbf617e4046daba7bf0477794a17af6b87861e6f6b696704a7485f1d22457bef75f" },
                { "af", "313e5162d099af1c962e31544f421cd1dc4c2a6d82cdfb87973801326a6f76906a9f6167886743c57b6c40a94ae65d7b95b012c402448912d9b6fd509a373494" },
                { "an", "73aa6076e61dd7f242a5390f6ad52212a4fac8caff181490ddb893626f0c83623e190e4d7146346c27d704e637624e8436bf54b56e5451dd138cd19db1d391dd" },
                { "ar", "b2c674282b78a1bda741c3d0acc5cd3edd7887d3dd64b94a9b278210226e70e29dab11989b21cadc6624e09ded0fd249d182ada10506d6f64fc900c6cd750def" },
                { "ast", "b1d713976b630597ba0ab296d8e09a91308eb4568e87aa2e196e4d04de9f5dfcccfbabfebe7d6e5f87e95d61f7cf617e034ca5bd8e87b6ff2be172b18b182eb9" },
                { "az", "a071336385cb542db668564fc0d29242de560f6abcaea12435fa91a5e3d87becd5a5c4adede2d9781bed739fe85b79df1dbc7151cb59c871c6760444ca5b1d63" },
                { "be", "4cb0392f66152013f34c5102927b90a543aad5beb0a69aadeac183a37a5bfef9ae151aa5f3a352f8f165847b2f3f86304f07f919eb8d9f696a60116f17f3afbb" },
                { "bg", "652b2b17c2b77146554ceca1c849d45d941633691943edfa8202d8bdae4cc19bc14b3e0fc33fa5ffc887963ef1da78a611113d6eff354b84e13d7060bfb509cb" },
                { "bn", "f5252fc8db49cf858b12c935fe4e046472b0302afc57324e7e2bd88879acfddf45593ce9c8d8c7c6384ffb528edd8bfc14c2dcbda6cb44da949358a62c04fb63" },
                { "br", "41e408309b16d6d99699d0c917e765a228de23d7f47d68e5a0aa9c73bea8efe2533ba89243cb4d0e7466c3479a1bfa463e6bae65a68d8658b96d78e647ae584d" },
                { "bs", "55969c1ebd2e2907cd369523921c625ee3669c3ccd24828a447896cd6dda5c418f22fd4546beed65458907dd33780551e31704a24ae1a5453b98e2c64d5138a4" },
                { "ca", "d710045f6ad1386589d92afa147b9c8747acfbfce4a6f70811b8391a5e4048e2262dbed65fbfcff3055efd16a40134d9e0fdafe8c77c5347146abbfca8027587" },
                { "cak", "bb716fb82c437306a52eb3f82c943f3368abd93ce71496c6f5f309f179750f15fcb713079d8bb9a1ef2a99f93899163d601372b9c6f0cd3988f21337ecf62cef" },
                { "cs", "3e9235d959abc511582ea4ab351fdff2ae644973d4ca39e7c9e180f7f83897dbb48c187953c2af0f2d321dba42ea94eeaff06a3af41077eca7c5a2515a2a7475" },
                { "cy", "97179987669ea584109b671f36edb028963afaf5add37c2ef6aa3de37fa9b6ec018b058c53ecc45ee9c52321931aa3f8966b34433a0bfb14c6196796b8a8f45c" },
                { "da", "50f1682364d2b0e7bcc25724cd382155ac27a589b9d795bf080df694c287d6ca0416645890b8120b28ae99dfae9295caa2b7b2375026cb92f8aeaf84872bc21c" },
                { "de", "2b2e2711bcf9f15cf50423f9ec88ec7f136eb57e80e8b59e7d71ed48af88cfc0feee8d45d72ee7fe368d53291f0f2ec9858d5366b2d320c490074a0f7887815e" },
                { "dsb", "df9031acf3e2358f73acb9c3aebd6e3a23308be554cc00c3f68a503901f64aa93f7f0a713af0ec51d550c7918f70f5c933447836115a8709e2c17a87e0a518af" },
                { "el", "48479a72a0e361275c3db1d09fa0cd7729badf3ac19a1f3ab700107a47c5158c27820a03e53bf8fc85db4a3baf26ec523c93525e73701d965aaecc1b7e94f318" },
                { "en-CA", "0397c06e66607e34568582f13be9ea6ed10a2c75ccd19be2ce733f89abf7529419f944d31b994dc32dd70406175654c23fa9f127c9d0debdc4bca2d036197387" },
                { "en-GB", "7dbd0b5502f7a4ce8b982ebcc4c84a4999e960a0ae80851e84a50e763f1dba7a71a050bb05718e8af3917d35d90da9a47b727b31dcd373e4aa6721a45a184b5c" },
                { "en-US", "0ceb7cd4905a47a327ed61e5a5c14900becd1753de19c2ec3b3ef4f85e48f357b562213d689f8f5c4511cd1a0f141be4cf7f6899a24fb11883f65b30582652b3" },
                { "eo", "9d4ad0a71ea8d27759aec8c33d7c61fa116f0088f0a5109ebc859c251c2aa0b18cda279a8b2fb6f8bb23c741fdbed8a89e55fa6cce40d59d22eb16762cd8d1da" },
                { "es-AR", "15f67b3f4a0c64b31fab630bd48f1216b859c2d3993a78c70d0a921ae16c5656a0876c7b9083715c49c9d842ff3d580c763d57e48a80a322f326767e85fdbe1b" },
                { "es-CL", "df0a0246a4f0388fcaab50fae12f17d6a19320e9f00303ccec7828856ea5e6130288828a519096969963051de53c3ef0b48b0fa46ccf0d5fc4b5007268007316" },
                { "es-ES", "aa190411f8580c7ff3639fa737a11c68deffa91effd87a270cad1860fcbf335bc46773f09afa525e24e053da4bd8215fda1a47fcfac4d70db91acff4caad59f2" },
                { "es-MX", "8a825d80aabbaa5421b0159c72248135414394bb8801e2d0eb1fbf216b0ebc467be0c587a92136792f1087075212ecf29f1166fa94baa1889b527285b8c50323" },
                { "et", "ecbc2e150d0de78d27add978baefa3f49d622c5208a261b03fd696e44d758341f4003c4cbf98d28c1a8c42a06e26141d282b8efac6c9ef3f1527812e132933c5" },
                { "eu", "b911e0a76f44e346367efea5ac61d6db672f500c7aaad5b6ef3e173918097464101e160c5d988959ec8425abc537f13d8f12d3f0a5adb0b516848b90bbb41aed" },
                { "fa", "b332abe9e025fd3d784f6052f6ddd2680614c909374fe90ae930a54a294ea3638e2ac34e89c4674c54a41291f2439a7ef2f70d42a4f7fc9ef257822f58b1ce67" },
                { "ff", "207f6e92c61896a353de9961d8d73985fe85f8bb4ecb1110fb62b05c5ea49ad3aa6c31930c43ae41f1de28112ccc6534f91b5749787400665e4f6cd2da9e0154" },
                { "fi", "f38504fd17a5e9aa8449da350f3bb36224924c1a1b426e6bc01b6369e5592167bd06ece18be41c57b2f7d85218552ef7de2b4050c51f7c7a7d41213ac13a494a" },
                { "fr", "8b1e9a35cf1771c0499b40e6bf799b7ce6eb92a657c5083629669d4eeb107aaed3a40985ceb411f929d03de598f4239e68abfb61d5b6e64b5daec80c3f070463" },
                { "fur", "fb17ed2a76c7ddef71de309ee33888753ec55129a3645f4f772a152116892c2d5f4e1c50035da5b4c7fcf395c144009639aac216202fd7b29d5e5d45086476f4" },
                { "fy-NL", "8d12f462757d7ed8e7da7efeb0cd0b6c17b411205686bf804aba2a4942e49f94a86ba9df80048e996aaeb5214d24751b97b2b60f6bdae3a42729d97d4e99d01e" },
                { "ga-IE", "497b8f74e84b8b87dd01b2266ebeb1c44045d8c831b8b84951038419a7fee5cccfac71019ae093c5537bdf2803b21940e5139feceaf831cbe1fd803757884bc5" },
                { "gd", "a51e0a0dd3682ce4cb6dbc01daa0961a851909975ce033a3822d082197e93c5f5ff3ed6d2928c93ba258bad796d6787be2800221cb3529533602ea1a36d14ac7" },
                { "gl", "5ea02b4a38e5c119ca311bc2219e28dba999ebf8e212de78c6143805435bb1949d691d50fbecbaec76e22225e1f47d9b78725a08ddb83f811ef48cb80a074a39" },
                { "gn", "65d48935230c65fa0590b4c63313e8d86e7c17274bd7f33274d84d2cef4c25eae62a2b859a70e4fd7607d63eedd9fe0a80c2ebf8c6d93f641a7dda2a5b78ed2b" },
                { "gu-IN", "ccddd7cb58376c64d632657e03b3c6b1ce73ca4a292160c5840ddcf25fe90ddf7128c268bfbe4f7de2ce19ab40b5acc30947d5d5897a288295e391f5d84429b6" },
                { "he", "1c77856268bb198864f7b5062d9ee4a7e7473aa7a954319301a8ff4ed68a09445e46d9b0d591b0ae50181f1db29111d495cb2adaf68b54e5cb610f8c0f122031" },
                { "hi-IN", "bbfd187ad2b2fa8401c784ba9bd49871a5bf17f3f0d47109b82302a23173be9325e49b69b85cb82c71237d88797207634aee0b62ea45305db929eb650a6a6ae0" },
                { "hr", "a0062795d226a6e65495417cb8711b4dc2de33b19a9882f96081fe5c622a940a42681bc3003072439b9b9f13645b19d822dd6120c3cd175b5513c89715adce76" },
                { "hsb", "1337de8d70d61d745f8d573c0606f67b4c1f83a96ea30e70dd7de57203da783dab1ac7e58072dc91910e9868ddbe528a1ef92219b2bb140ce1c7f34951bd2969" },
                { "hu", "b990b864bf241095b28ab24acde2cac503b188fc1d7e5fa0da484bf9162dad6341be342b6de553ce6da1db629f2c7926a3ad7cf9c7ef1134f75ab61c5cf04354" },
                { "hy-AM", "df5db9f88b6fa6312b34a2b56cce828f013c1ed471990744f30da129fbfc20a4dda22440d14926777d3e4d8e0d1ee6c4944b992526749cee3df143a9bc4f5b96" },
                { "ia", "585477c1fb0122b35e849e7bef1e85ed232972dfa9cdb8d4b825cffac24833243ecf846ef0a7f6dbb6a05935f114b02f5039752dab27352c00a2ef2e9c09fbc1" },
                { "id", "80c257bd0d51dc9a0a48cf7d15496d57335f703abcf1f26946d53905f32468bd24bb75cd5a32bd950d389442a6064028f26522cac3b2ddc53f44d594e86e0c16" },
                { "is", "22222828c405677222ec09d6adebfaeef621cb5418c0066555a49b544074301bc70560af55fcc7b1bf129dd01db146b578500384ebefb823e8c3bfc28e95069b" },
                { "it", "e1657b21d726f8c02f0898a36531111fec2577701fb6a21531957bafbd4c230f97963334fdaadf9d950eae2d70d7e099af22ef74d2237f66b206a15c874b7e0d" },
                { "ja", "80a62c1d8f6cf2ba2905e280e0c79ff69dd20dc1f12f333be1c89b578a4f32a77f96e1c41646bce5c3a6b53a91d55abb945f0452b112f1ffb147e62db1d04dfc" },
                { "ka", "e4fbde4c4a446704ca32c4ed53591c79ad6c8f47ceacfef92b4c031ee81723d63c9bdcbb1e99180e93f024606168cc9334e7984955b80ee7ba909216500505e5" },
                { "kab", "e4807ad73d0eb4f4eef88822f9c17fb35fded3782d35954248f9805414994d4d9b7f015d045f76c96f3092e9c711a76ab917c209603edb88fde09b7f27f2002b" },
                { "kk", "5d6b0bbfa7d57b7c0a9b4147ac1a08aeefe912b2bbbac0436fb6a0b19b512e0f131d319adba9fe0cbf6dff5b4802484e32da8b0937318b8ebf828f22d128d387" },
                { "km", "178cc00ec2f77afcddfdae16364af5d69408a899e4b6d4ada643a3f64b2a2c110a312d4d1eb73b90165ec78e810d0dce5631d8b5fbd5f9f9d3055a35c0aa0c1e" },
                { "kn", "dc91840fe4721fc4c45dd353191cb09326f406722591554db570aae6d4093ac66271fe6f6477f14902aecd172780a8154501b1e5cf976e3efc28f0775190216e" },
                { "ko", "e2e8347958e4adc8132d4e023cd132684130fee97f40bf7df8604096657dc21cc2fe0eead700920b7866e010e7df4e2cfcd4962aca8dce7e68799840292455b4" },
                { "lij", "2abffc752cab5effa36915e1853fdf7239c4156c5b69c1ef19e2c14062b6548aa767d0e062957c0908f2041133816e035d7d74f997fc16af704c57ee4f128362" },
                { "lt", "6dd2d8f061afe6301d5436775b755726ba8112e1cb7a0742825336e4c5ba3f8fba911002fec26e53132b458fd6ae7b347626d6ecfcaac0a8a078322eadd2e220" },
                { "lv", "29f6180774b27b4670c06a855c443b397ff33ddf4f86843977efe7c5c0b610acf33b6f96ec6b071302417de54c1bd08a3a03e9b7b048777f8ce4a958c95af424" },
                { "mk", "a3ece1354c3d673db2d3f19efdbe22fc4adc845f8daaf4b781ffc5061136fb19ba4a5db0d3d342f72f7d90fc8eb8293d9fd9235239750e416fb86fa7b7b0c11f" },
                { "mr", "20f57eadaed0e54d26a827bf0b18c85ec0b26b0a58c69684bd5e47c065d93fc0e7d3e8f9a765198743e4e36a58c5745d16044e29c5367a86d0253d6454475f31" },
                { "ms", "67a3d348ee77c33bc6b36aec4bdffad1ca42a93d84a5a45a37997233e62967707e8b39288e5079dc8f638600f00ab8c337b878e00ab762eeeb36cdb4bee2f1f4" },
                { "my", "d89c715a033999953e8d04dcf6d7d1cfeade33b5666e77aa2fcd96653c0e81df261443f1aba76b62b3a628475b102a9caaf5b72cd27a3c382db2db8acec5bc10" },
                { "nb-NO", "21a4faf5f55dfc5134a196ce37fe643c3daa6e5bfed1b94fd0eb4bc34e779b13d395b0bb7c25398a3fcc35330c8c217ff4a62ae00d92dc86c646b8513a6f1836" },
                { "ne-NP", "e9903505e01c535e708ca98016bbb5c5a355a7a867c1cd295d4a2a00f3d02ed04b02a74ef1ea94ccc4bb96fc42078508a52d7a1ffbff9df721e14f47b6d7dfb1" },
                { "nl", "b778cb2f807541484c3d59b2c292af51127509f59cfcafa2eea80ae35d50e1f683bfb2538a22ce1160622a5d278d7912e030f949229092ad1ec6214bb720d142" },
                { "nn-NO", "2462e0cdc6a6d25f72b5093a9efb87c982fb2eb5b6a339af1d24681a1f369449e116e819739ca255958a2187c46aa0a620b8f96b6b5b2ba26262ba0537d3862a" },
                { "oc", "3f1931f201a6e7513efa275cfe6bf62326d7d17256b4da858ff58166bc62b5fafb3db7f8bcda347576772593db7003a6ca33dd08f80a9affdaadb56435184cd2" },
                { "pa-IN", "25c345ebfd70c38993dca1af3ab2d269d87ef22a3338456ed1fa9f47d14f1873df2b8e723ee89df1784a49f4f9ce836bfbb19be643aa0c9909459040381a1d7a" },
                { "pl", "36a40cccad297c82e86719baf62adf14a7d7dbacb1b7789920c1fff9c8a1ad4c738079759373c3bfda6f53aa473d752cf3afe853f266a0337045af8c1bb8a600" },
                { "pt-BR", "282c51f5c7e6ab92f7ab611dc644e3c4c95379834ca3ca24f29fccb7234f240523e6150657be5c4e8d0d99143e99c5059318adf88b86035aa8d1c379cfc08167" },
                { "pt-PT", "62f6ac72be1b034d3787f28f152a9ac61a5e46e90f6d35f72af51382ebe7e8ae420c001d3d6e430a9edd8165c43c77c266cb4e1b2f99d2b42695651fd845ded3" },
                { "rm", "a138160f260b0761c03a2c6ce125c207b448ef66d1642bb6bbba6cdd0a758858f64e9b7a8f95ff91cb90ff72b959d20806b984e96eed71d1d74f7f38a2d34c2e" },
                { "ro", "2ccbb250dabb208a732424725a961bebaa086e7fb6e0cf0bfee5befebfb9844caa2b164947500488f74991dd6530412a640949409f0c44142125022ab67edb71" },
                { "ru", "73ae50c46a4ead31996bf4cad13807e416d8ab87ac3c80aadaa61c39db2c0479d7b8ec91311b558972cfd564793264911f6b821a62ee04c1846020a52577c137" },
                { "sat", "dc33c01a324c0e54063ecb4d30653de855adc1bfbe0ab0b7dcfa5dcd7392096f7c130a0b8acf3a6777846be03c67105a35dab77482e7f806a974648253ed959e" },
                { "sc", "0e43e410d0f45f7ce59a22ed325e0b95e9eeafc6020fe5fe61231b9291ca22bf32252f315266579165d5f109a3ccae589151c7144a7b5eadbf1a7628e4c9ec40" },
                { "sco", "7f6f10163a4a56a1d28df95ebced9cee16728a1c7bb92fbb186e280ae2d4257ad0b62d9e9d74da6e0089bab7d8ed2c2bf112e1485eced1053ac00a139c5b4f6f" },
                { "si", "066af15cdeb662c25c20cf8bc4ec60c934a1113d546b54ba339a0a4d526e3b8dad02172000f6ee0cebde73705a12d1717d61d6c1a410228be7cdb8a9e64860a1" },
                { "sk", "c686efd2fe329b8310937e5e47d98787f14ce470e7e8042d898ed0832177306010e966a9a6815ed65d6d25aebdb8bae49c85763e4a36a29228cf01a51e781655" },
                { "skr", "07244018199116cee089c4d7601d6aad97691e94286c9acb41dfd8dac1313913c5ddcafa1574fb7ac724c9d3269681bf7cd3051a5b06193efdeb8878b0debf87" },
                { "sl", "fe49b34ffa83a936a4554c2f8d85f2681ba38b8621067de7076123e6feac8521b403338962826ff8550b2ffa2e4510be730fac4cd698dbe251976e5450daba31" },
                { "son", "61d4e9003be7cee741df3fd20b493b26aaa73216f4edf8591f798cfdfabc5ab343efddc16097f08b82ccd899139c4b5c789b38ac3e712ace5e27aabe14d8984c" },
                { "sq", "b22c57747b8d914e308eadd655fe44fb7a9db100916e784f55b91e474915f029ea5ce96e316f7b580486a7ab2d6f589e78b7817885556173da077223c5ec884c" },
                { "sr", "db6fcf6cdeb68b34b341a701177daaea366e06400f86325f4c62057216ae0761eb864e780021d67db0a024f433de59ff39c3084b46716ae27ea2cd4237308583" },
                { "sv-SE", "3fa5d2a8216b4759edd9c3b426db459b1e3d20032fcf55d74a2e4ec0e4d744a99bb84b40a127e316b6563e2d0963af533dd796430f0f212d5bcf51b79daca6c5" },
                { "szl", "60fa9c1c77e57000fec9922d92768fb7a32f07278f5b603a8d2190e78bdc39b87a75eddfb74731349799f78c7f054691cbb53fe2990813152540c5dac81811e0" },
                { "ta", "83076d3370cbc44c0078811a96c753c8da872190a11746b0093f9fc426ce79a1302acafea3fe755ccbcf2eae583288cdbb130303fe94a5f88ec95e51dda286a0" },
                { "te", "361c6bc961b32bd5b6322342ca564f1718bd93cff2c60c3c02d5a5e01ba07c77a09e4fa97dd9e0e56f0db8a272e68ddda61de690e1a044043ce9dea9808bfd77" },
                { "tg", "9801bfd2f42b74fc19bcc96b6a9e9252a2a414e92499f4813ac5732a76a4de30793d1bf7c43ad03b1c0a5afe4f077172da423608eda0f1d58c53d6697f82dc19" },
                { "th", "97e3ea7edda0e6a5786568f044c2a311d01c30bd198ae42468f2a0e27522ec38d61f6544307bbdb01bc55a6ac38464ad1e7bd058704edafe6aef7daf10fdf26c" },
                { "tl", "eca6a53100138055a7e932205525d18d6f027aa190adcf69f5fc3bd9555bb3bfe681f392cb194e1344b31a5da65fcf8a9dfc82ae2b83f8467c489e5b1b54da68" },
                { "tr", "f2be11f4512921f08bda57c6f9d61fef9164f224fac195ddc54aca86bcfd17b03013d11b66878685540dac7d70f18f185a346eca0a2cef569c532e25b2535611" },
                { "trs", "3b7be21495b9b1918b8a8df7d2c1aff5407c3f4eee71d7e5780af1b6fc6fb567958d8d35cc067ae0cac01fceb48fac875b337c0c85f5f1aaa4108261711511c4" },
                { "uk", "5595482e55e214b2974f592928733a9be886a8951b2067d3e7aecc2a6098943d23653be6d9b607f24b465c7616240a2ed5016f5bc2ea83ca657ab6d6b91bd399" },
                { "ur", "776837fa3df3a18ba537e676d2caa6c1e5cb16e046594a5a6d2c159f7c1c322a53e435c619b2e3f613d65b3acfa536e81273ef7f9f2716244fc5e50398c2bf6f" },
                { "uz", "98f8ccbc96e25ca6faeebc269295eb0a72f8873a0a8dccaa453b3b10a09c455c8888561e9c1aec749ef92b0adb147612497190e1aff2878e114b859daa000472" },
                { "vi", "20baa48b19f3974eeda1954da725a8e7352a7b0751d468f56518f7aa319080c06817d8a7fdff33ae84b70c0af13002bb98d5dc8f11c44eaf5e89bd22e275d6a0" },
                { "xh", "f711c4a9e828166bc09eda4b26e47683a3605721f0d63155feab85b199b84e7f188387fc224537c99ee9384643661d4b92ee030e8b08e4b58ed87761e56cb5cf" },
                { "zh-CN", "9a83477d2cec410b4d470ec81f29a3d0cef19e99e642a6b72a6567ab08dbfe4d18a642c665c9c9cb2724c5685763f9b539c08d09c7f9c1c73b2c95508e86cffb" },
                { "zh-TW", "c9ce0dd88787273e5a557838984646aed7329ca7c7c35160ea0f0b64988adcceff91b602b6bd0083408898974c105825775214a0d24b55673a14e23daeb18431" }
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
            const string knownVersion = "162.0.1";
            var signature = new Signature(publisherX509, certificateExpiration);
            return new AvailableSoftware("Mozilla Firefox (" + languageCode + ")",
                knownVersion,
                "^Mozilla Firefox ([0-9]+\\.[0-9](\\.[0-9])? )?\\(x86 " + Regex.Escape(languageCode) + "\\)$",
                "^Mozilla Firefox ([0-9]+\\.[0-9](\\.[0-9])? )?\\(x64 " + Regex.Escape(languageCode) + "\\)$",
                // 32-bit installer
                new InstallInfoExe(
                    "https://ftp.mozilla.org/pub/firefox/releases/" + knownVersion + "/win32/" + languageCode + "/Firefox%20Setup%20" + knownVersion + ".exe",
                    HashAlgorithm.SHA512,
                    checksum32Bit,
                    signature,
                    "-ms -ma"),
                // 64-bit installer
                new InstallInfoExe(
                    "https://ftp.mozilla.org/pub/firefox/releases/" + knownVersion + "/win64/" + languageCode + "/Firefox%20Setup%20" + knownVersion + ".exe",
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
            return ["firefox", "firefox-" + languageCode.ToLower()];
        }


        /// <summary>
        /// Tries to find the newest version number of Firefox.
        /// </summary>
        /// <returns>Returns a string containing the newest version number on success.
        /// Returns null, if an error occurred.</returns>
        public string determineNewestVersion()
        {
            string url = "https://download.mozilla.org/?product=firefox-latest&os=win&lang=" + languageCode;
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
                string newLocation = response.Headers.Location?.ToString();
                response = null;
                client = null;
                var reVersion = new Regex("[0-9]{2,3}\\.[0-9](\\.[0-9])?");
                Match matchVersion = reVersion.Match(newLocation);
                if (!matchVersion.Success)
                    return null;
                string currentVersion = matchVersion.Value;

                return currentVersion;
            }
            catch (Exception ex)
            {
                logger.Warn("Error while looking for newer Firefox version: " + ex.Message);
                return null;
            }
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
             * https://ftp.mozilla.org/pub/firefox/releases/51.0.1/SHA512SUMS
             * Common lines look like
             * "02324d3a...9e53  win64/en-GB/Firefox Setup 51.0.1.exe"
             */

            string url = "https://ftp.mozilla.org/pub/firefox/releases/" + newerVersion + "/SHA512SUMS";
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
                logger.Warn("Exception occurred while checking for newer version of Firefox: " + ex.Message);
                return null;
            }

            // look for line with the correct language code and version for 32-bit
            var reChecksum32Bit = new Regex("[0-9a-f]{128}  win32/" + languageCode.Replace("-", "\\-")
                + "/Firefox Setup " + Regex.Escape(newerVersion) + "\\.exe");
            Match matchChecksum32Bit = reChecksum32Bit.Match(sha512SumsContent);
            if (!matchChecksum32Bit.Success)
                return null;
            // look for line with the correct language code and version for 64-bit
            var reChecksum64Bit = new Regex("[0-9a-f]{128}  win64/" + languageCode.Replace("-", "\\-")
                + "/Firefox Setup " + Regex.Escape(newerVersion) + "\\.exe");
            Match matchChecksum64Bit = reChecksum64Bit.Match(sha512SumsContent);
            if (!matchChecksum64Bit.Success)
                return null;
            // checksum is the first 128 characters of the match
            return [matchChecksum32Bit.Value[..128], matchChecksum64Bit.Value[..128]];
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
            logger.Info("Searching for newer version of Firefox...");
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
                // failure occurred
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
        /// language code for the Firefox ESR version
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
