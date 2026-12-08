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
using System.Net;
using System.Net.Http;
using System.Text.RegularExpressions;
using updater.data;
using updater.versions;

namespace updater.software
{
    /// <summary>
    /// Firefox Extended Support Release
    /// </summary>
    public class FirefoxESR : NoPreUpdateProcessSoftware
    {
        /// <summary>
        /// NLog.Logger for FirefoxESR class
        /// </summary>
        private static readonly NLog.Logger logger = NLog.LogManager.GetLogger(typeof(FirefoxESR).FullName);


        /// <summary>
        /// publisher name for signed executables of Firefox ESR
        /// </summary>
        private const string publisherX509 = "CN=Mozilla Corporation, OU=Firefox Engineering Operations, O=Mozilla Corporation, L=San Francisco, S=California, C=US";


        /// <summary>
        /// expiration date of certificate
        /// </summary>
        private static readonly DateTime certificateExpiration = new(2027, 6, 18, 23, 59, 59, DateTimeKind.Utc);


        /// <summary>
        /// currently known newest version
        /// </summary>
        private const string knownVersion = "153.9.0";


        /// <summary>
        /// constructor with language code
        /// </summary>
        /// <param name="langCode">the language code for the Firefox ESR software,
        /// e.g. "de" for German, "en-GB" for British English, "fr" for French, etc.</param>
        /// <param name="autoGetNewer">whether to automatically get
        /// newer information about the software when calling the info() method</param>
        public FirefoxESR(string langCode, bool autoGetNewer)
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
        /// Gets a dictionary with the known checksums for the installers (key: language, value: checksum).
        /// </summary>
        /// <returns>Returns a dictionary where keys are the language codes and values are the associated checksums.</returns>
        private static Dictionary<string, string> knownChecksums32Bit()
        {
            // These are the checksums for Windows 32-bit installers from
            // https://ftp.mozilla.org/pub/firefox/releases/153.9.0esr/SHA512SUMS
            return new Dictionary<string, string>(102)
            {
                { "ach", "b597126ea78bf43df8570e9689c885a64504bc683408fab1461f7ca91db98bd3786ce2d5f23f27197f396b04a2c254b3fc86781e74f7f05d1efb502fc6fa655a" },
                { "af", "86ee614ffcf1ca77d7a5d7f4ec4099a800a2d072af2b045729ce1b34576bb52a10424461247c0f0e50cc7f84f9acefd9ca6ad54bb47ec40c64a36a88348706f8" },
                { "an", "b4ab4e844ab386d586e0e651c5319d451609cc3a0069babdb766924441579ab86c511a88f2b48e3f8e73e6c3d31c782254e82556b3e876bf1716b360732b1bdd" },
                { "ar", "7ab2e4f4cde4c88e83d9394ccf4736bf1bedae9f4a2abbfc827e6b7a117b0f74df4ae3b1d9290b1f8e2e4a411907de54faf253be71cbc769529f2d0eac71dff0" },
                { "ast", "c8e74f9281accbdd5d16d64a6afc4ddfce7065112a6678705cb9d59c237107ddabd4b28ea2d302b12ee47463d849c1bd7a426dd09a608a1e9353cb2a49c9a19c" },
                { "az", "f05ee1519432dd41f167351d6791ac3481d8149a6c4de44202d5bccb2a1a4c662413563ef1b3d3f48fa0c61fa6b5b18c246dfd1f36d48b94e27b9af2f875620e" },
                { "be", "dec5fd9d64348892361360c4087893bb7db04451b9528889f438399e7f392d9cc67b3997b4103a98ecab96fb77533496a62be27519304163a3e4a9c46a9e9942" },
                { "bg", "eab4778520873dee8408a679bb1a0b63a74bab394e0ad84f8c0ed58e40266b5d48df3740ca994cead3494b0c407b3aa7f9bf3168f23dd472ad6175ef9103278b" },
                { "bn", "c9f12872c80bd3843b4d8af3c9c73a645df25c8bdda09a39f9a6d6929b4b1412a987bb59d0a39637cc27953591f178775a8d150c82ace4826b5e1abd3a3db9af" },
                { "br", "42bcaec31a2e4181f2100d39d51b1747a060f25c6edc594453b04d4c306cc9631ba36e34231578f3f14ea46ea67318ffa98b28ee0aad0dd9042219aa701a8a80" },
                { "bs", "de77285e30a76606c4b9089cdaad6c5b53a2ae86141d29d0c3e435b453f1eb6e492129218d75533297a59d0141c45181efcbc8ae22935be279d6358d42babb88" },
                { "ca", "8e2689bcd4a8b1c5c05808d99148f6d5930610b5293a48512e39a9c33a522b80a6abda407715e761c4331d3488c92bcf7a120f7945869d2a441080535bb0d814" },
                { "cak", "0798a29470bed36dab69eeebbae54ce2a3ee9c9857187e827ae66836ff0e37cd16c5c5155522c177f550ca6f5bfddca0b3afc53f8b7eab22ba00a2148f56b54e" },
                { "cs", "ca2f2ce555daa4e71036e86c9ce716270a4e9cd51dc9f4bcb05c5686d9a47ffe34be12de0c6dd4a451792a357fce8dea8a697c09cf52c48c5070344553fe2e94" },
                { "cy", "70ea58237535ad16b9a5da4ea4b8984fe5b45a8e613115cbdcd007722e0531a957f366ff0e170ce35b87d6e38cd929e95b20af3b1c5af5469f8a28463217dd16" },
                { "da", "c16f1bf554a8ee1640dfbb4a0c9648830fdcb43e761894cc1035cfe1718790aa91283686e43f6fee4480dc9d85a72fdd82c8c52338614dbf4bfe300a9b470013" },
                { "de", "910c3bb1ab9baf1f5c66ad6528072050d05336d0a739ff59c3714d730de32a66439c8967a804dc6c419859eff7a6c07ab1980fc55dab22b5ad34a020ca50aaf7" },
                { "dsb", "b025f8cd9fd8477443765de9cba045f3c300707fd55f2fc73005357bc28e91333121906d9ca3c2b1acc7be82c5a106d0dc22e1acaa23c9b5bf5ccd3900765136" },
                { "el", "7ce4fe5bcbce5d204e1f23351c5e16ba3f89bf434feac4cb5c453c487f1c418f0dc8779721c1d0c6ab6064e7bffcfd6a3864e3adf0b0d401868140ee2083e3f2" },
                { "en-CA", "3ecb31f541de4f76b10e3428404dfa7d35698975e3bb3919f0c3a58430128c4ca88804c892f7767a1aab483b10fea232417d6538d7d8b2098e4c924fc8bee9d1" },
                { "en-GB", "7b50a9b84aba8439af6d335c9cbd70e388113ff838db67ea3228a06363b3cebb1dabb32a69b02029e59c1ea9a8a100962f3fdaf10f13eb30f924b7067786e3b8" },
                { "en-US", "e943a3651521983e155506e268c53825340afd137ba0fef569a918d34e06d0f751b3fa5e6d53fb420e8336ef72adda4ff68f8edfec5c492079b534f6e4e56fad" },
                { "eo", "9385ba2af1ac9b654f83ece2ca8d90cf2e67b64c8419c285c2eb74321b1506ed2ebde39f312cdea38d54e24802cbb77552861f343ae1284f6574b08a17900759" },
                { "es-AR", "c5938a4c00b4f8f675fac2ddf7c933032bf559e01d1bc471630ff13e023ab4b93096aae55343ff25e415286591f4e0a5cbdf73eea88925219b6abe28c08d605f" },
                { "es-CL", "28b5b970a50ffc555230b94bcf2bc4bd8a5354d9de36783a078e576558761034d1d8f2826b21ebdf9b68d0fdd6c8ef33ceb23b651b1a82ab06ea13282ed17738" },
                { "es-ES", "d6de80eae3f8621e94a88acf20e79ce82fcf50456367d1918855c45988a35c2fa148235c4144aaa5e7cff0bf18bbb86b89ff4d3b3ba8b2565554cfcdcbe8fcdc" },
                { "es-MX", "fdd5cbaf16098cf5e54e580bce623dacae001ae8b447e3210764417528f3018989a796b5c185ce8e7a0b166041c1179fa8294bd0321b2cba5cdba4293d6dacd2" },
                { "et", "9f99d2241d72317d4cb3855f37bae7f0c2b616f11055a16e886e568daa3e646529e651e5eee3f6dd5e19d85468521a96a553e85ecc213f91eb47e3fb065adf69" },
                { "eu", "f6bbdf3767cb56b996e254e31ac6123dd90e89ff18a0019e417456ececd1ef77ec6572be622937ddb90301051c6166c0032b78d13d13b6af9ef14ae7db1bfe79" },
                { "fa", "8229eb43b953c37c8dba4b461dba19c1a63c5f688d6291fdc39dc8554333476e9dea0ad1207e23cb227faca14a6a438a982ef1d2a176380c1f02db4973c16500" },
                { "ff", "c396bf2a21280c81b9957aeb2d8177223ae43fc7fd73a7394d578be286c1629d49192816ed1b7b821b0073c048fe3cb576011a8fb3561d05bd9fc52fb1f8d14e" },
                { "fi", "6c0e1a784ca980134692e33154e832dca953d9e74c6a02bae5c829b02bd3504dd8d7c829ec1656ba501099d70101262b6d66b44ca28b7c20dd28a2fab9fe9638" },
                { "fr", "d1217cf90f4d11d6f19b5b28f3f7fac88d5581021566e0e08d46c08b4e0186f21f7816eb394207dc7e5cce29bf43591d2a2d4af1b14eedae594dbf99065338c3" },
                { "fur", "506bd762d7b0b790d8e384b39388077a5baf5260ceca1b0c6f2fceba9d3b1979b01c489b8b1dd5d3c1fd6ee375c2ee52d5a81a4b07bb40adea6d6cd2b4b41b93" },
                { "fy-NL", "0abf90bffc5d6caa14a8bc12b24e368e4074bf12754254b60d531898353199533db16ac89299b33c5c3d8fd1fae79c6ea9cc3b0f0fbc2f7215a00c3b42a7e9ff" },
                { "ga-IE", "bc25bf562f29b1cdb44b4cd133a485bbd110f41f51dc4cd42dd5b9857033eef964949304c58302c4070abf9741e0093a5cf9d927b5226baa4eaf2fcf6ebab9c0" },
                { "gd", "d51bc3e0ea3b79aeee3b4635b380a3fb50c2c07814653932e03b86a414670b96081019369f7411c518211b8f765921f99a481e8975a01495497d64495be50ca3" },
                { "gl", "ec2087a74a578dfc438ce3ef0148b93dec5ea4dec2651c7dbef8e501f9586a1be94389554dc3f0c71e136960bbe59c26e7c241db9aede05b36f8125f3910f576" },
                { "gn", "7ba68060e86463d9ce16ec55134ea53306035df055f6e7355ff206322dc905e765fc4bc61c7df0ce8f6d7a919bdb2b4349adc278977f9408dc2040dbd45675af" },
                { "gu-IN", "18af02174a95ca7595377520ffeaf9ec4e89f79aaf8a55a94de46ebca2d719fdeb672e6b36de04a6e7d3ed7151a6fa36ca41dec57c5211d4051cc43aad1771b8" },
                { "he", "ae77de8c9ca2650b5301843c881e2dc2ee5b2d03d246e8ab341d27fbee64cdf0fd40e59aa68aec7bbe2cc1e9f1a5feaf2096360f9d7d590534b26cd09f262119" },
                { "hi-IN", "9f0508bf65402567b27d5d3807ca5811ff92df65bfd5417a6fa20dfa67ac0ef52c43e7098d5622e06d33be963589a29b1bc7f93dc2002f56403edbcb3750af0b" },
                { "hr", "07d6563c5755ce1286e0cd06c37e7324451952d8865a84d2bfd5f99bbb8d287cb4855fe9681bdf3c028fec887cff76726166b77d0b16acc0b5330f2df28f04c3" },
                { "hsb", "0df6516cbbe77d1559ddfbe7345a37f6f4b3babadbb91a0665fa26b3052b833781f2d2c0030f026e31757cedffd606f681e46ba214bcdc76e23a5a631f4e63d3" },
                { "hu", "514f17bd98f8e0183c16edf77db856f822157d9735fb16fca98c2dcd4acba9072aa272bee4a3262710310f5dd0076277e9641d5a8b40cf95216533196db9cb40" },
                { "hy-AM", "8a47939e0f6ac4c530a340aec9df27b65e8bd1a893857bf477615af4b0b62f662ce4fd46e540f318443204c73e5c8076ce79f4949265984090310e484bc83dac" },
                { "ia", "c5664d2a92e5ac3c949f8b8a85299ec1496c7acc1432a0c7006a8344fa27c6d022ba3ec8082ad107e8b95792c68ad493a64d40941529ecf9a20f5e5cf84a1748" },
                { "id", "4352e26e111cda2751e39526a9a58e99f218744f30a7a74e886389090b64d3b22ba847cd1d9867324d21c0364a98779bef4218628982d18df85aa8138082a244" },
                { "is", "4da855c2390179d573e93adaa094a4c81f6d11aa8947660caab563236d646b0919885f792cfc08d36a6ccc26717c77c24c161d84705c980f0b196a8e9170ac95" },
                { "it", "401843eea1479e49b5ca0046e9a90c2c47e77c7baabddf484aa4593a41bfd34a36f4b299f0e20fa9847b46a945b592a1373c0af3411260d759cf9cddeb0af521" },
                { "ja", "0891af46dea7a54a0e7f51de51fd71389e8d84a78918bf94870806eb0bbb80edaab4ec2b8209243eefc4bec1e784edf7eb0fa0d2efca29f38d7b42e1b66deae5" },
                { "ka", "7aff82c08b64a8bc56ee9fa48a9e4f1a010e73e039618b26195d22b545e05256be25ad7ad4bfba4664bcebb12519a19dd92be92752cecf29804b52029776e9b1" },
                { "kab", "c4df3b0406127755580e69c7dfabaa82c23e7146db85e85b584bea962b659d8b4fe844c157fb9eb038850d479041152dbcb057f90c6d96f16954404e4deeb9f0" },
                { "kk", "f722a37345afd1776707030f216977b5d6a7d43c013edd678e99a664c61517a7be6eae5190e002aeeb8566664d7d38e13c9e521cbfa3090ca2bc44465f07a8a2" },
                { "km", "3d3f8285ccf36676d94a3f0e1965f33a6a098336379a3439305a6834536eba6cf2298c972773af25862fb99afb42d71ea1ff90f89c07ed40d73297213e90c10a" },
                { "kn", "135f6361761b5833a719dc435639e7f9648514555734e098409365762bb82dca85a7686029f9b2284ee7b2908b94ba31f14fd9b2be958bd3cbb18d89cc9e9166" },
                { "ko", "b2bcb05175017f9248352187542df3f1eaab758b4d69a0a0d4c50ca4b8663fd9909bb938736ddab13af783d3bd85b6227abb87c752e5ca0f2c3ba3cd9f654bec" },
                { "lij", "de0153ed6b399c4dd0fafeeb15ce9372e5057af4bf7264681d23378cdca0476bf47c50f9fbbe885dd31f1d56bb9c8279e17d1c0df8a53b36bcadc4b395c94ca6" },
                { "lt", "f4dc1242e30a7f137f0198a11cbcefc8149d7191e256eee79436ee36462512f5d425960528b3cda92bc7c4fcac08788ea25aaaf3ee00c53e1b8301197553c4bc" },
                { "lv", "842fc1b83f93fdcfa91644f8a24ad4fd77c0e18472c747986271763362c0d36053cbcc8b8042f314dc78b5c10ee87e573efe9a5999aa4f8cd7e3d9645d197fd1" },
                { "mk", "86e4543574b9d9a2ae732cb05f70dffb904967596fb9cb1d3b959ad5e995d4ab5d299eff800948a86ab5e11feba8e44ddfb2886d041c7908bad773c004a59d16" },
                { "mr", "d1dcbe00aac22c3066191b7bd783f970a2c8146b954c0afe36b2398681a187c227a9e491b536026fdb5a6fdac7b9a3f45d15804e7870832eb335b14a71fc96ed" },
                { "ms", "7c94facfa694a821812f08cd20c07da5a772098f01d1ba56da8da1dec096f51d990a7c86b7d7d3f7dfbafd65ebab99c478c91881b518004da6de106b6df93320" },
                { "my", "48f8edc210859b6aabc09877619b2af124e00082035ffde4f8e8dd5585dc266335461db51e0fc1788ab6bde9b0c3fe34845ec5ef49f77040b58e8f0f2ed9cbce" },
                { "nb-NO", "086254d17e3e14f1b050a2777ad57a1b2bc014228042c95415294e42ddc08530c4c0cdcb58e868ee0952d904a71dfbe2d218a819775f17494529a842d5626898" },
                { "ne-NP", "fb05a37ef504a27a5422fb3b55fc88241ed8522123191171363b9775f15fc2b9bf51765f66b0576be8e4d2e2411445297b381db219903b78dcce0e9a4be992cf" },
                { "nl", "1169ec3ed5491e961b3fb3e80c73786b940a229ba8cc7fd8eda51c026e3b7cb4f3236c70f01e54d65e2c7d744efadc1bdfcc21193f660ece6015efbb68336664" },
                { "nn-NO", "46c3ce02f98f27d71584f62cfbb7cb278f98a8f4d756eedcfec613b49825ad92cf7465666288b97522250e2cfa2b46eeea32046aa2f5bc680df05fa8be103994" },
                { "oc", "89b0e6d9e93105f6ef8c80b93c00fed066ee917aa9690a2cb79fed051bc9223711b6f47c26657145cd608823184c7e2ed48f34cab08ca06d5275cf119775facd" },
                { "pa-IN", "aef598de29fe658b90d4e3cadccb9f48f8f8c9dab4c15fba8bc7d0f1f94301d6b0c42f27cf1cf091f558ae8883e5248e078a0e17f42028248c159d8482030cf8" },
                { "pl", "451bceb07fcc4eefcf982e18ee90a5d9a77f8af0c90be8fa50761732a9723d9d0994577060a4911ded01f2262a7e884719bf7e504c8ee1eddf2bb0db19061455" },
                { "pt-BR", "d545ca412c3f66042fea6ff033c1869122b550e6274433ca2738fe8300b7c7c45ef2375be1edb7ebfc575ffb1ea7d2cc1c8c59cc16c5ae11a847d02707d96829" },
                { "pt-PT", "c1bc88c9134c265f4fcddbdae6106753da6c31307cfe144ac2ebf7772d6aa765aa8d7ceebf7dca8caec2fbb6f0736e010003b0f02519e5c797e8a549de8aeadd" },
                { "rm", "f32d30b595ec882d10c1c5ebbee88ec309b9401aa3b0076498cef3adbcb83e22bc52e237f7063dea6aa72ad2d214f7e494b8ad59b13f2f3a67cab3d9b2f2a189" },
                { "ro", "a0b368ebafe63f5d438c01f9903dd567fc5cc157cd5e3bf971bd2f43e7b194ed62b82576a1f25102b952b1f786fcf4d27db393abdbf4aefccdac0dc76a259054" },
                { "ru", "fbcd75710c6b9cfed69a080ad2f1a61b6756204e645a35cebf2f8bbc09bdd6ac2fcbea6c3446740d9d6b8ad7f58d26d9239a5cd71c34fbe942f820001f8c8ffb" },
                { "sat", "beea3f306ad4e03d919ed85fdbb6dc0997e705cf5f1924a512aafe3a3a21fa2cc341bd8e651b6140d6144c35c59dbdfa025d555536f52a8d8ce3c95cc5a27756" },
                { "sc", "be0e8d9672d9ac8122ce898a3f0612607b22d0bd40c52f49e291a0cb2313305decdf2199cc104b0d6b87de8bbc258b50080ddfa43f8776929e34a43082e8f15e" },
                { "sco", "770c591fcd9bb7e43066542e4974e631f694c5b52f9024782a55294a9033b669d25e83a608bed94d6c05e24974686ecdb58ea7ff91e51eaa4da1f5d0e992b8a7" },
                { "si", "6dc7c62b588086193816ebe8bac1a95a509dc9b4ea42e3e2cabbe2846506c04486f640baaadc1cd915e6e14b9c149e4de3f7286a8e77e00c4ab0874bc73de464" },
                { "sk", "1395ea2cbda7cfc33c657c9bf11eafbaba38364628a7674aa9e96ff4ef3f610f7690bec645331d8bc1c34e907e0825010e2bc69c6609cc9efb3424e768fd72ca" },
                { "skr", "4311ed9bfc91c1d076fbade23a35f767ecbfe14c0b790effdebe09309f23b5ef302893005317ca941e20dc93e650414fd1befeda8174fd48e64d839f845e1184" },
                { "sl", "48fda6ff5c02a82199ec1be9054aa572e0c64c1940b2449d2ab9047629660b74a7c1f2daafe855e045e309124d1fd5648b133096e4c46273a389582ace04966d" },
                { "son", "df06bd14c672b3ebce5c6e0961b6b178b472bed5e6414a405c90a72a808ad0448c15856103ea173e6b0eeba776307efae8d94ad618109044253eea870c15a59a" },
                { "sq", "34eb1b67d052cdcccaecc8c8b7adb93ea2b59e2d3b5ebcc0eb7ab48f10e7794c0efb6651f9a218dcadb679938d4da191e200b8fd90300becd9b55a1812bdb0cc" },
                { "sr", "294cfc2fa99912d8c6c7bf4ab336abf8fc7a6ab1f2d1334d7abb6464392ddc03598252e9188a2c730945f62a344f1ec996b15fb2a33c13ea305a91d7197769a8" },
                { "sv-SE", "cb58b7008e0ae5d9dac260f68d87497414d9b745287e54df2f49996eccc40a8df09aa98aaa68ae51dfe3337f6770936d241897acd3e3b1cd72e17670e89a7950" },
                { "szl", "a739e8b9e7db386f226033912aa4278206104c611401e3f7ea2c08d73c153dcbea3af89f132b8244c1aaf6c7f51d786fc7f6aa1542527827e16f1f5b95c85dc7" },
                { "ta", "39123232ffbb7b6994f0bcbb351b142bacd03e15de041bf39f298a275d94a507bebae9dda43729246494c5d34b1c54fcadedaf5b7ea7c856c0185e48c4ead61e" },
                { "te", "80df1ce3e61aaa636e3ed06e14167478bff3780973bbdcf6d2dc2e4614684155fe4cc789a6d336903b9be3cae6231c172af9f2f5e10cb2dcea1606102cd0a203" },
                { "tg", "33577e084be4815ad2a41b00ed237a50098acfd41afad4587b3e14c55b9fa1a48fc95c726720f8c74727e2ba179fd4f58e3e0d3c500e7488227bd33713415307" },
                { "th", "a81e7de5f29c58d8b67eb8120fab65a1fe86683f0466df400b2de29188856bd49530e14a0f25610d6881bf366d977840f41d6b4f79b397371b42504478605f92" },
                { "tl", "30a6e428d23358ef1a86df42462f9baf168a90ad66a5b07b1dc13712b8afdcc6bc2619396e67428dbe069b2a26ce71a62e7fd313544463e08ecb5de9de064439" },
                { "tr", "d7059a255996621d3ebd94eafc801f3f23b78fa9c887b238f7a51779dde08dc6dd75f1812dd068dbc1f8f0ce88f5ad3b4b1277088a2ca7498c9945fd5721213d" },
                { "trs", "db7ac086bc99648727d81f59ce975f231f53528a8ea8aaa755c5f9eacbdbdcfbdd757d28d60efba4114aee50723c54e790ab97d3250743bb3e82d4b88ab0083a" },
                { "uk", "57f5363f4fc63dd1630e8357f7b325aba0b2a9725d03f9426728d0e6eed9327567715c4178cab5647ab60836ebf45aebe7bcb7ba3f6c2f6cb832bf6251e0e8b1" },
                { "ur", "13bcc377677b4367e4494d44c3e055776c9f02f8124e99ca4315c8c8568e313674c1dd79ba6065bdf9de2c5815b40ff2a61ae47e598a11944d294db2e11e3cb5" },
                { "uz", "5803981aa9e48713e733102cee28b328c0eb2e61e472c6d9f0b70e440b2f14ac226cb39b498f5ac09b80755e99aadb211bf0afa6a06c4f6ddcff3ceacf5a924e" },
                { "vi", "f6bb45f06f21aae703a5a194336955841381c49894f62c70573959dc82109328e81ab36a9331f4b64b5ab25f4a08f4bb4bdd53ade6a65565a5462a988653d450" },
                { "xh", "3736a624a0d87f7c66b06db8230001bf2b887d1099b8ef33529a81bd111fb026d2e4286ef7b9128f369770236a6ffd951db02b498d113709f9350f51b8a9caec" },
                { "zh-CN", "77a307a051de7b219f9727e036844940ff0492fe23a0cd59385a80576c5125a5ebe272ca20449c774175362491b469fe8a5f637808aa192a5d6c21041be5f02f" },
                { "zh-TW", "c5d2f89bfc62dc5df733a7aa8268cafbfd76bf901c6b819a6690c09e79f31c3793367acf612e18992e6ff647d60982a79d772f7f6b2ac642aa00158c87553d8b" }
            };
        }


        /// <summary>
        /// Gets a dictionary with the known checksums for the installers (key: language, value: checksum).
        /// </summary>
        /// <returns>Returns a dictionary where keys are the language codes and values are the associated checksums.</returns>
        private static Dictionary<string, string> knownChecksums64Bit()
        {
            // These are the checksums for Windows 64-bit installers from
            // https://ftp.mozilla.org/pub/firefox/releases/153.9.0esr/SHA512SUMS
            return new Dictionary<string, string>(102)
            {
                { "ach", "31cdaad3558920f5ce8ec262a01fa86040287755daf03ac5130fb1d6f16e8f03ca16cae0392ac02a543c43b67d0a3ece00cb8bc3b61c0b1e8c142ab205763508" },
                { "af", "ff83760b4327dc08a79c4d63b355c8f3eb73819bebd418a89c4324b4e36d88bc89a3bac2dc384f5e33a382357a1d83473a9f8fd75c3d11c96dbc791c71a56779" },
                { "an", "b0c30aef40a63365d848fd8320441b1a32f6cae3c093da76379b68b58bf9e11be1e7d84e625ff13c221bff8384f72de11370ff607af281bdf1efbe098d1afa58" },
                { "ar", "3d84966e4b7c683d355a656d7efc06c1a15fe3bbba5a60080111c74f2858fc1d33e8b333d37c8d1f6c22582baaaf9712daae542a72ed6f74c9138a228ee9427a" },
                { "ast", "7ad792dbcba23f491d953b2f935068423e4032b8a2a98f3acffcf407ff4e6e39dc4be0568c60e33800f77c53cad3296c9a82d39299be7b5a20ce622974b110ee" },
                { "az", "3014630ec689e547ac4933e9d8331365b3ee183fc13900dad38cba8afcaa5ca8c5d730b156ecf61d917954fed11769b62d69865f628d61d7f0cd303cf7012f30" },
                { "be", "2e24a7a70de67a752aafe80db81122cac335ba46157eeec7db3788fb4066a653636cc8bec6d602540bfb0e06cf1e9258d66adcf85a918a9c9438a4fd9b17d4f2" },
                { "bg", "f4a4ea4855008ad3326cca9f41896b252b911c2d86700ee655d56c6db1aee3c555be96d5c37504e0cb8b35992b1b5ba8f34650fbc2353314e8e6687c7ecfd4b2" },
                { "bn", "84b9ba3a572d651b3cc11f63296ca9b0058aa9e8de54e10ffa3f187d8eef5c66f839f37f7efdca4ec11a2f32992396cc7d6cf89003d0c3098d1aa8d73bc864f4" },
                { "br", "f2f4e4cfdb304be5dd52f7c319f84bf3516919e53f725df7b4d1c8000280d302fe392e5749accec420ea95a51500d0bc887afbc2fb7ff0441b3a52cb360b1829" },
                { "bs", "5c43a28271c6a8d8f37491def73dcfd53adc92eec5d1d1cd222e84a69809744f9797c05ae1e6d09db94b567100fae6310540e7c7da54eada6bde00f4bc7c4e3e" },
                { "ca", "613c06c2adede11afeb6287e4968ab5a1ec7447e47e9eb51bab1ffd506e76343336fbae8411d9044513dc5ff8dccfa2bcb7c629ec0a768f3293d6fc4c9d1020e" },
                { "cak", "fec8a1057c0aa9a94bda27ec6258a22061a4ca37b07e6104fb2bf3839536cb7a24b05483077568d2739a5c15255032965c131583d77c7285029537ac621d337f" },
                { "cs", "4a8f42b2f4c52824e44328070e5da3d99d0892e4329cd41c7d4c343f1cb7c9752bc01e3e2704d867f8eb3f22318f76ab7b3332a4d229531fd242cc256dad697e" },
                { "cy", "7ac5cf3f04c746f4ec85e32de50f726f5c6d3df7b32dff7767fdc42550c8a8667aa216a2a75f5f8da0e9e3695965ce147e5c86ebfced54e054c95c07cb25fc47" },
                { "da", "1b1674b2a529b179c4907e0668fcbd50cf02a3fdded575e6ca5786a3bbf728f982f5833e62ff4f89742c2818486c323da2619c16d854e690ec02b34f76291fe7" },
                { "de", "25336d77b354f74eef7851cd888ef6577c60f394be66139689392ae95d21164f75479959e7281facbb9b84d0fc984b212b9d8e5ac371152b1414aaa2a90f703c" },
                { "dsb", "d2b0800c33727cb04bfddd5c248a7fb34b4257ea0342e0591687d38e513deaf0a014a971a6c5a696592297e0d71de7a051c49c5f9120aa25229994a223ff2437" },
                { "el", "b4e371a47eaa7068cfa97180d17d524d4824ca73e904bf42c0a33a9538efe4253cf9187de5ffe252e0998a9d41464a96cb0fc8a8bb32c65907c54774c8963cf5" },
                { "en-CA", "b508092e70751d41352dc81edde1f7cfc794b11b7705776e8a94bdc33931d716209350a6ef2b0c99da3d61e9c2bb58e3db0569990ba593706ff3d76a1cbed5f7" },
                { "en-GB", "129eb851072b6702989c7606d7f25aee428cd4077d5d5639ad125ca89b9e71c3242895bf15db36e899920d4040e6818c229d59b3c89fb94129acd4b0ca0e9ddb" },
                { "en-US", "e3c23b35e97e876161162412091998a823458ccf805b2d0a819f24ae0765ff49b562877ab58ecfd1cb038916d511e55205ae3cdda45c9a0a11876e606e7da18a" },
                { "eo", "84099bf82c037137dfad57064e9c69f4ed37af11461ed0e36139b70668a8fd8d1346ff1ba0b7b9587e1d83f6224a1faaa2f9cae59918fa6a1ee95e8f33dccc02" },
                { "es-AR", "68cb1f7933adb8990e9c4468d51826cab8bbeed5e5f6bcec69f229beca525715575462d7918c1bcfdc845273d60d4e9112ddb69e598f9ba58f83a40b786ec20c" },
                { "es-CL", "8b63800b1cd105eb568a8f2560e8d59c61498c02be896cbfb0ef1e4311576284f79015a20ba217ccfad0d7c263543adcd2e186d974c4d620c0da08a9564e4906" },
                { "es-ES", "8061960481e12712270b90e2980a15d5494eef958652264d3489d75d92d7df1135a21c98bfaacc36a53210b33d4ddf63f2ab4c079d905cc250420ba0b8767e17" },
                { "es-MX", "26b665703523e95a07799771dd6a36087ae40e57b55689f8b9bbea45749a6e612c5850e474a6746bac6a131d6a3fc7ee2a7dc8c1fda9a79273044a968dbdbf63" },
                { "et", "4f8b34d53f53428ab18db057265ececae75ea1500349b3e6c65d20035208a7383a6339ebe946791697a2621a9dedd31ce146068d8a699e1aa543805952e7e762" },
                { "eu", "5b5c1be06c5e5f5e573f90eb0bc3470964bfc9fbbec7ecbf98f63d6daac2f9a6421c64886543659a40e5f443a13e7c1a5256b5e58d97efa7100fad15f8b683e4" },
                { "fa", "95ee2dd9c5a8eaf25b58ab736b4bc504ec3106f5dfb682c29cf5080636feaa32b18bd5c84c80880c2c8999ed286f736c3f07226a0c4d4adc93102e8f0ea11838" },
                { "ff", "aff26d43cddfa1b9a5d0536ba3b7a5e854088ff813ad9d9d893a0ac484dfa60a397dae2381777e5429bd05ae7597c732ee973d3141ef2592b62bf3b9e0b0563d" },
                { "fi", "439bdcbe83b71de962a812ce1b1c5cff456fceb4a4fd02d18adfccbff876e7960dec2c0845595afbafbca3f0ca14ed896681cf2417accf661751b49ddb854e2b" },
                { "fr", "ae2e7d707bd285d0485cfba231ac933db867a05edfa563d7a6e655b8beb6b924a2d7a4254ae035770ab8956fe1da3bcce596fe9183d6c9743b2c8869c6930774" },
                { "fur", "ba1eef7b9d53db3fbfcc7dc4af16c2d25745ce5e50e8a890498fa95d9d944dfe06c471bc6d9ffc764f08260f887f4c4794392bc90aad50bb65874a4a160c7961" },
                { "fy-NL", "0070933125e790f16319527c55f26a92c074132eb94056708aa3edd0d099783aa15d24b25ec328d8e7968d531cd2f122c882901b518ef969a8bdf6a0b629b790" },
                { "ga-IE", "9ecbc5483d22d12926c4bb8b922346b57959cbdc92dfb5972412f4381644d29952b7d0ca2f282b66a14ca8d14a2055ae39e5588175f012449a2a61b72197ab12" },
                { "gd", "a5f26cf8a5fdf69bd5bcb95311a2cd2b993d068098cb6d80dd27f174cee23d7885b4631c7431b3325e9dbcb4170694782b0612df0947d8c89aa23d6c490f9e47" },
                { "gl", "a83ff0f86312e98a398633327ca954c5dd22e0f9de86e0c9ada7ae839fdaa9f8e54f083d84726113827d22218fe616343e45b21d63d18f04aeef44315b1dc5e7" },
                { "gn", "ed0a9ff8cefd7ed0e8e6ee313ee9b18712932bfb59f8fde9c177b1bd5499927214cfa1534e81cd266762a3af1d840cb884785ff325e4c0953a52de89ca8e1ee0" },
                { "gu-IN", "0b6cc904e95a38baf85a274bffe7a7b2fb884dd1cc1b50ce8c209f659ad6b8c6159ef4b9ef4376a7ab5c1181aa63d0cc932c023da7e311cc603fa4136d8d77e5" },
                { "he", "89c8fd9e19d08fb3befbb80e7e20d69cfb1f94d577d1cbbf1949e73e6fd42e35b82ff57ae796977aae2b3aa5ab64ac35000b732f23c47a19fc427f878b6a05e2" },
                { "hi-IN", "3a9fd4c2f02b8090c43a11fb61701524933991049d820c136c31dade58ba6ed6dc15b6859d61ef7439045825e5096d59c2c8445665730d8c52ba92a8855460dc" },
                { "hr", "fbecf72d2ea6732f2e6b0d2446adcc55089da2816729d9e4c3a5b4c36290cb271375e0dad776d051d7bf0d6a6f04cdf5a74dbb5cca7ea6de40dbba94c2e5a24e" },
                { "hsb", "9b442c2683313b407d7bf2159d72841c27127f2f909fb53ea7cb9be6df58d696a3c250ccd4c17d07059098c3c1936efc6024f2926e7805723d5008c9f32348f0" },
                { "hu", "e717d9d8edfa14e7c9f64ba8797db12481637affce25adaa6bd779370cefa81014c3ad54bf2300543a9a8ac2105d24afbc83b6cfd7f1a4812d01b99f9bdfebae" },
                { "hy-AM", "02058039d3c94893a8e9a72766e66eb064fb81ef876bb3a42aed96c8e50daf69366ee04eddc725e58e8029fe4ddad1a48ddd553fcc125e44d05e34b77fd94863" },
                { "ia", "ebf09b9eed31c8fb9eb044ed63cfcca4d68886bb8db747d47711a5abfa15b6cf2d50519858a9d9e9ac7f3bba8ef5a8985806c5239aca7cfef8c8a926076ce4a2" },
                { "id", "44a71decd79a83de35214be361af5cfac353b7c225d62590f7cc873f862168691d106d7168cf73ee25ae3b8e26721a733ca7f52ea625ed2eed722dd0533e1331" },
                { "is", "f44dc764c95df2c4179506457754943e0376ef02fd0f3db6cdbb7293dfee9ec2e6f2cafb79cb7e1cd30d4049ca2175316caf168ddf007bdc345505fdc2035aea" },
                { "it", "1de3b2285e0c8b8adae4b08dec5b4ea3fbd8a6ff3e0cf0c6254f89f84f8a02ead903255b2303025eaccc973a892ebe0aa405ab08c8c76ae08d09a60bf61167b9" },
                { "ja", "5bdd6f3b6dfb9bf5c29a48578f1505a971ce2c04167b1701d27ddce285059f6a2d70261aa0af8493c821df154bbac4e2b9d9d11eb1949e8ad15efbb104d6f89d" },
                { "ka", "0fd5b3e7ca9b44a286a8efc6c8e81ccce2c5dfb04a2eab8a9d59cb67297ef9dde6c9ccf912df32eaec2003dc9f8ca30acf42bab9ebd45ad108d9e279dc5379e3" },
                { "kab", "5d8a5d2d497f77a41d0d35889c7b6575ec228930b98f632dd6550ea24aa7b86a15ec272b4617b74cea90300b80ae4ed82bcd972696ed6b512b3d5fb2f3c66e05" },
                { "kk", "3059b116431dbf9f24b7ab82f9133b713919d8cd9771b690ddb2e7931a8ace608e0112a988cebb78b1ecfe087b1140fa953c2f46ba2e78cb4b53db9db9ff79d8" },
                { "km", "b0595f1b5083a580210f0054c5d06440ea5661d5b9835a6c4f56fb71103c7d7eb56d7cc3c5e224a5383b478c456e955e05af24793320e8b11df3138aa38c9429" },
                { "kn", "7bfbb3efdb1201227cedfcb9c8d2254db00dc6e2b7d4e444eb5fbd609b86d03ce56f0f5108aeef54bf0d2ae6449ff79fccd71e6178826510e0cf3d4013e598b8" },
                { "ko", "0eb02e14cf1c33baf367b5666ecb6d000d50d9176cfc7378a638cc5a569e3fe45006324a2f1265565a657f048b731af989034d8272dffb36cd5a82f01931cf51" },
                { "lij", "335c326299a9dfb0f8e10f5773eed736cdedf7750d65b927d26c3b887aeebe28cb99a496a6b8aa7578d7f9f4a1c254748be61e80fb24524b60b3c9775b6c997c" },
                { "lt", "00856ee78d40f1d4e7fab6ad6d885e1d144d71f5859c5e7751cec7df2fdfd1bc5fb0908349b62da0e21b670a0bce3b89d9566eb3bc00268362e4092877538f31" },
                { "lv", "bacac13b736ad88c788a904586e5789f1861194518f2e11062e104bc579a0ea4f404125f989b28252b953cbd2d761b63dadc6d701555a7c068f309af011f8fbf" },
                { "mk", "d8d2eb8a5b964244ebaaeeb3a1ebaaaa10c4a50662c580fbc581425452feec4074ca16618ca437078dbefbd327db2ec244e7b587be087d3b0df3ad9f4e45a76a" },
                { "mr", "1b69b12999bb2382c4d3d15fa91f256d1aa2582bcdd5c6b487758c68b9701de8450b9c19a1c4317ea9dd6bf113fdd3e9399d5f85523bb100941000995dcf5b82" },
                { "ms", "25a8e5f0f7175c29adea131215a22be9b20c75d2e9fce2ce72f559798626c164abc050964f2ac7b0e4f1f5ff427e0ae66cee799b741c564acc08cf1a4e684fd3" },
                { "my", "52bee5bff511b7835189222dcc1c8bb1066f1b0a4047df672151ff2ad0f8284f0c4d3dd1233b40066c1360f6a18458b7795f0a157bf17208ac6ce03c6b3071c6" },
                { "nb-NO", "6f0533ee61825743fc76ee67e77880444fa95f80863ab17f04a315bf62eec634d18563bf1e739eb2d71e103a56d0fb9ee8110d15d8a976cb640e5af0cb57eb1c" },
                { "ne-NP", "adda9bb04bfe2abb45e02f116271d219fecd8e8f91e3c235a75dfba3f2498f92ee5bafc1a1c926fcde7534ebfba4a4d2df3e42451baf601e60965d41622fa678" },
                { "nl", "5f48a8d5c45e75d3515e76799046003ac6cfbf185628aab80a7be0eca51c7920c0765ff328d28ccb355ef97d3fa43e796f91bad81b426e9653a6aa7e0d1c3bf1" },
                { "nn-NO", "4340f9b34298a7a5b3aad93abdbb398833832847bb7e878a2be66bbef750224bb51223779916907526956e89faea216e8fac9f04fc9d5d91e0e5181ac718df83" },
                { "oc", "cd1a401eea68dbff2f2bcc0b9ceb4c8f4d4d14c265a075d3e2d0c9b1b71feb25836b81bd8ad648b8c97550c640510acce489b1c56399e8abe46df866a596cc57" },
                { "pa-IN", "5b2d33ae99488771373a18e232926a78955535018b925d4a97b0a9874f67e913e6568aaa7ad51cbf7db7dbb7862e3125db76e971a9ee7751e90aa4348c370ded" },
                { "pl", "01c1d386e4f3537c07d20f14f7bca28ae6c0b8ae6cdc25a7733315db7637fef5a56e8f2714d011442d2ca16bd5b30282f8e22cdd6c4cfb823890c3b26062288c" },
                { "pt-BR", "7d046750e25a2b2f9e562fed97f2fc8afbe624e1504e9d500150ac422d0f18c7062f8a4b26a36706a56884e44826c0e1adc097782d4e8e06f9c3f300ff34dbca" },
                { "pt-PT", "73eedd9d05067a789c061d774b6337d69935b3712143e53d7abda0dd1c9b3f89af7ff3b863ed6850878c8da994cb3220046e4b4e2619823111a05e0e7282c32f" },
                { "rm", "be4095ab6662ab8c6c553d4dbd26b6051167c6d8c00d09703126e780e01da3a1d9ee8472255aaaf71c6f88a80f389bd95e455db7386f17c66e9c895650e4abb6" },
                { "ro", "4ac5d1b0c26a693fba4e96b3adfb6000b35e0bd5f7e48f1c96300d01ad0aa0496e5cfbba1adb6e3a7c7369edd589d4dc3020dacfd20b807cff7794459f69f6d8" },
                { "ru", "b4c716e2ead8e18d5fd712c50c940ab0f806975d52715d4d647a00ce2734d621817bcb7b9df700c6bd2478c94d68737c701aecc6c308837055e96c2723bedecc" },
                { "sat", "b2dcf1d70f5bc19f0b8febbf4fb25aa0240d72e4e5c0f6b2fe89ded2ae94829f70a50b4bb8f742443c5d134e8748b9e217e3d64f5a1694c5d82928e4a21c5b16" },
                { "sc", "0eba05fdb1376acda8e54b9f4211c5d1d458772a8099a9da733eab20209df918a5c88aaa20e58318bda80f28a0da96aea12ddcf0e42b5e01c0a828d0f8823194" },
                { "sco", "0f366cd2fff8a8b01c6e52e47937fdcf3710a35907cf6456e967522ab43b695e37c4d31885d2420dfc870683ccc2943bd16eb13edb854faff631f26207a94658" },
                { "si", "c241b12468e812d48eb1e4c2839c8e8aef2e0905bbc18f117dc08123dac8abe7cafe1b9b18c17d7c23d9a87b6d0364e5b8e53456a2aa665ce20373e3d5737d0b" },
                { "sk", "708a4b70802112c4265e1c8d97d32b6533bcfa2ceb071a14d4eb50c5a49a7605da2dff4837f372b3b0d0fe2ca1a088d413590977afd13536b1bf49d177fbcddf" },
                { "skr", "c2122775e749b86a7e28e8215c4bcfe2571d443971ce545f9c90b3bd006c81f8bd7070d15300eb79a08f515b0e037c936e9375d45b0749e1aba81bef83cbf9fb" },
                { "sl", "85c9acca124600f2c0eb9a1f8d60782ff89d3928157e860324843936c97ce259a72d731e5508d35c9bdd1f489dc2011330b32a403479b129b87e5f18ebcfc10f" },
                { "son", "75ab155949a3d292e31913634f75c0c7f5d1ccad18609d4d017215d48c5e80f55ba68a0afce9bebc5807bc95903f74bd871522e39850e1f556868b586fbb00bb" },
                { "sq", "d29e85d2ca582f6aa13eddf9cb7b5c471eac8881da643ad3a0c65757ece8255617cd4d6a4c9258aaecfd6b2c2645381bdefec171cb3a7725677ccf43034b1eaa" },
                { "sr", "e66ace502462c9a553b8de9a256050b56da48426de4cb4dec3aae99237d52c315ccfa4279ca151c9bb2795765d54466c91fdbdfc9d10658b62f24b80e18d4e6b" },
                { "sv-SE", "1f4ae548e5349c4d0e76edecae5d58a79eb04beff39f52668d5f7e32e6ff767ae829f846011e9e1270c092a0daac6864580a86899a45347afe0831a9672e116b" },
                { "szl", "6d09110cd2456a4cefa39018097dc8058ec093047ec82dad589a2e9cf5a69b7b8e23f425b239defd509f2da58b9e68b8835e585a34b15555ce1998d699d92408" },
                { "ta", "4fbc15c1e0f02bd728704336b0e03bee37a18c8e0e68f16b9bf897ba9a4d4a0b8c5f559c67426b33296f882b8d237925726aa851c7194252e5b3cd41ec21d727" },
                { "te", "ac15796ecb614d445ff8b135ea238dda5cb94e656382f89459dba7e15884e6f187d8addf05a1978a2692a4e518e1827263f54a21b72b86b4c0c1a0ca5bb76e05" },
                { "tg", "145959dd84e14aa08b7be8c456bad8ccc3294e43cd6cc3bf74afae0438a932644a1532d7da13dd2ab79a8973af4da1541d4a7445d6c85d7bdd11012ac2178bdf" },
                { "th", "44c6238676968fa6a14e865784cb2c14fd99750c45eb56e3425ae43f9108b1fb10039735d5d4a2b0b0a435ac6a59a098d0da4c843a899bc475152d2245026178" },
                { "tl", "663d981051028f8491827f00969cca36b08e95c3ed0bab8a2433754d9f0c4ab038744ff8462c120b0c19891f700e2763e669133fc457c930e10447b880150233" },
                { "tr", "1a314f95991488be95f73e15f4bd0da0cf6c70f630b910917c13fcb78e812fba466089291c28706ee3a9692d8d6a61bf6a45753fbb608453db91773abbc88539" },
                { "trs", "77104360fd2d870be877a9d5244163cfebd6c528a982e3b12f3374c77a2f3286728d34369d607824529a5369420eabc3f7f11f69c082d122f25b1f617ee6a647" },
                { "uk", "8a3616e7c39c7e725aabfed4e7723bf732e6f3d23e8711f1e72dec0424e74472bd9f1644867377225709d0492ff031bcaabeecad8a0acc3c277d7403262d6be3" },
                { "ur", "a1554cbbad91ce506e0ff7f42b7a9d395e65982b6194746e387b8cfb8e681f1c09ab9a2f252ca841a94f63a93b727615de5ef3869e48f07316885ebc499f1f80" },
                { "uz", "20a1b41171c219c012939774a2b20d909ead1065242d1fdc2174935c4316aba313a51eef0b33df003fafe3fb26c8d1a841f9e6e79823435e1c7287ec87d1f8e1" },
                { "vi", "6db679f1b76c46463ca8074debddf5fe36b6d06648f7b045f49d1c25f5fd43589edf35ec623b5ebf0bdf5fb158ba2e4d6bb678688e9b23afb43d11c90d55041c" },
                { "xh", "361f9a5c024b0638fec04e54ded9d1bb6870d5345062b6dca8de795aa0bfe695c8ebc9c3b88e47cb3c972395876ee6a52f0c99b04af88c5e5e66d2463cf6ec50" },
                { "zh-CN", "62e20a336085ec2701dca470cea73ce2fe9a4b87efd6e0a6cc99ef7ab0a305ab42f982a46fa9af5aa9a749e8375bfb08dfda4e7079c4ef1a0bd5958e48ac09da" },
                { "zh-TW", "2e281a28ad0f23d3034ea3971cd6b6a2f51272e4c40ef66010cfe0bc44a2d69f21169e0cc393fe3119f5785f53b5797b606059ab378aa7a0336f903be33e802a" }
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
            return new AvailableSoftware("Mozilla Firefox ESR (" + languageCode + ")",
                knownVersion,
                "^Mozilla Firefox( [0-9]+\\.[0-9]+(\\.[0-9]+)?)? ESR \\(x86 " + Regex.Escape(languageCode) + "\\)$",
                "^Mozilla Firefox( [0-9]+\\.[0-9]+(\\.[0-9]+)?)? ESR \\(x64 " + Regex.Escape(languageCode) + "\\)$",
                // 32-bit installer
                new InstallInfoExe(
                    "https://ftp.mozilla.org/pub/firefox/releases/" + knownVersion + "esr/win32/" + languageCode + "/Firefox%20Setup%20" + knownVersion + "esr.exe",
                    HashAlgorithm.SHA512,
                    checksum32Bit,
                    signature,
                    "-ms -ma"),
                // 64-bit installer
                new InstallInfoExe(
                    "https://ftp.mozilla.org/pub/firefox/releases/" + knownVersion + "esr/win64/" + languageCode + "/Firefox%20Setup%20" + knownVersion + "esr.exe",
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
            return ["firefox-esr", "firefox-esr-" + languageCode.ToLower()];
        }


        /// <summary>
        /// Tries to find the newest version number of Firefox ESR.
        /// </summary>
        /// <returns>Returns a string containing the newest version number on success.
        /// Returns null, if an error occurred.</returns>
        public string determineNewestVersion()
        {
            string url = "https://download.mozilla.org/?product=firefox-esr-latest&os=win&lang=" + languageCode;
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
                client = null;
                response = null;
                var reVersion = new Regex("[0-9]+\\.[0-9]+(\\.[0-9]+)?");
                Match matchVersion = reVersion.Match(newLocation);
                if (!matchVersion.Success)
                    return null;
                Triple current = new(matchVersion.Value);
                Triple known = new(knownVersion);
                if (known > current)
                {
                    return knownVersion;
                }
                return matchVersion.Value;
            }
            catch (Exception ex)
            {
                logger.Warn("Error while looking for newer Firefox ESR version: " + ex.Message);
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
             * https://ftp.mozilla.org/pub/firefox/releases/45.7.0esr/SHA512SUMS
             * Common lines look like
             * "a59849ff...6761  win32/en-GB/Firefox Setup 45.7.0esr.exe"
             */

            string url = "https://ftp.mozilla.org/pub/firefox/releases/" + newerVersion + "esr/SHA512SUMS";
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
                logger.Warn("Exception occurred while checking for newer version of Firefox ESR: " + ex.Message);
                return null;
            }
            // look for line with the correct language code and version for 32-bit
            var reChecksum32Bit = new Regex("[0-9a-f]{128}  win32/" + languageCode.Replace("-", "\\-")
                + "/Firefox Setup " + Regex.Escape(newerVersion) + "esr\\.exe");
            Match matchChecksum32Bit = reChecksum32Bit.Match(sha512SumsContent);
            if (!matchChecksum32Bit.Success)
                return null;
            // look for line with the correct language code and version for 64-bit
            var reChecksum64Bit = new Regex("[0-9a-f]{128}  win64/" + languageCode.Replace("-", "\\-")
                + "/Firefox Setup " + Regex.Escape(newerVersion) + "esr\\.exe");
            Match matchChecksum64Bit = reChecksum64Bit.Match(sha512SumsContent);
            if (!matchChecksum64Bit.Success)
                return null;
            // Checksum is the first 128 characters of the match.
            return [matchChecksum32Bit.Value[..128], matchChecksum64Bit.Value[..128]];
        }


        /// <summary>
        /// Lists names of processes that might block an update, e.g. because
        /// the application cannot be updated while it is running.
        /// </summary>
        /// <param name="detected">currently installed / detected software version</param>
        /// <returns>Returns a list of process names that block the upgrade.</returns>
        public override List<string> blockerProcesses(DetectedSoftware detected)
        {
            // Firefox ESR can be updated, even while it is running, so there
            // is no need to list firefox.exe here.
            return [];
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
            logger.Info("Searching for newer version of Firefox ESR (" + languageCode + ")...");
            string newerVersion = determineNewestVersion();
            if (string.IsNullOrWhiteSpace(newerVersion))
                return null;
            // If versions match, we can return the current information.
            var currentInfo = knownInfo();
            var newTriple = new versions.Triple(newerVersion);
            var currentTriple = new versions.Triple(currentInfo.newestVersion);
            if (newerVersion == currentInfo.newestVersion || newTriple < currentTriple)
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
