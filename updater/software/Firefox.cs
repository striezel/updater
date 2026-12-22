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
            // https://ftp.mozilla.org/pub/firefox/releases/162.0.2/SHA512SUMS
            return new Dictionary<string, string>(102)
            {
                { "ach", "424bab07824189ab461bbc15d5845b79f2885ef1184976a98226981f413383058eb4b22c8b7609785b953be1a4996eb0ac6362bb0c898faa18631fdffc52da28" },
                { "af", "3c44880e9d3e13bd7e6cd7103516c6dcd5f285cad65b338a8a4f72b757dfed902afb315d6a295e140c0116cb54e47c8a7f5c53cfcad6d5b90656de6331c85cae" },
                { "an", "d45963c1f41ae342c3ea9915c1c87aa5e1d1522ff9e937dfb2962509d0e6fb7fe06b7c6f21c0a0db1fbaf7c095ac577300c0c8031590ece2b2db953b3f7c00aa" },
                { "ar", "65324570b85759c9a7a7ab9be51905b875c4352caa912f3fbd2c234d4fec8a134310eadd26cf3e9b0d9dc05bac97970de7b103f9da96ffafa256f60f3ea5bdde" },
                { "ast", "ab311649600214b64f585d5d95b1332f1b0ae9e6d672db6b4c1764b259fa65ad7eb2e7eee5cdc899465e9ca4a9a6e5fdeeaee2bb068524ba01761a6d2a7878a5" },
                { "az", "f448e49d31272ef6046a3e7fdb7fa42d5a03f9695bfff73c4af67dfef7d6cb776dae2fe7d67bfc8ed4a9b00e251f26cc8d2bef2bbaea3e9d994e73e9bd63b5f7" },
                { "be", "976590901de79ba620e494a5c2f0a88175648d0ddec865475b5b2eafe3d9b498e4e77b3a84285b270850256dc7d242740fa45593da718ec46d04c412359fbd1c" },
                { "bg", "b2cc1e86ac2b2db433206d8a53b2e974f63440c9a3ee83858d067dbc51f2dc9d3da02911cff82d93eb0e0e8a1527265048b8fb06ee5f81feacb1fa33087c7c05" },
                { "bn", "b6c339b0ca94afc203da19beaa8a5465e38e6db6c7a67458ca3539de73c2a31995fbebb30383adff28a03e932b896809344bb6f35d72dedc750db27d34195a6a" },
                { "br", "38d8ade36f2c484c0cef12126a3c40fdda17737f5bc2e3e6b5331f93ef2ce7adaf5a156f655b7f9b11841fb8b35463756139e5695b3333d9d9d10de5347f99e6" },
                { "bs", "fbe72a19412324bc1f74db79a23942a4215840a2848d94cb4ec4637a769f213c307054cf8aacf17135512efdb2f5c198fe788754ca1db48226eadce9dfe2bfa4" },
                { "ca", "dc70f0b20f29f2c95c56bd74c650ef5753548ec6737e543ddc7e61065123048a7ec434b7e0aac9b358195f204abfd102e21421d744006b52a37fead049391a4b" },
                { "cak", "1f28992b4647b4f6217b73497a45f3b09c7bd4b6ff3b32e75ef39f85dceb1b1d4a193bc67077a3709211d2f59b2d7a9c8b80bbc2ebc8f86bcb268c03a5827590" },
                { "cs", "a1fcb657915966c7c2b60284932e2ea6e0683f83202a76a3e72ec9258b39bce058a418613114232a1ba147b04dd1c4bdf34c902b5b3b189180a704b5e37737ce" },
                { "cy", "7fd1f65947f6d9e461778d088271a2e6e44d517c62e58867417821cae581b4914b638ecc84a1cc37d66a81e0cf20ea81b5a17a034574bcc792b0af2068457070" },
                { "da", "1acf014a02ba882ed7df7c32d4026ecd872831f869aad684644a7853e8031a2a205c08af4525a5ce3282f19ad03ec3fe203e6319b01ec211eaeab2201faaaa1a" },
                { "de", "b9191bf9fc3ece92dd16a0b7996cb8262a63d3d3c9d710b90094d443465972d478d0ffb69fb5f3c998a27a69b1d2f0d90f418aa0656f24334110e57a88751205" },
                { "dsb", "7bc10b8f3ffdd88936f7315234b5f9995b19442e7139de40d8c9bf7186e2f3df1c49859467caf894d26bd30ad096c335f4cad1ae70ff86a4026e9c97bcdc2532" },
                { "el", "fa2888fd8e35f6514473aab9cf0c6327387efb4a22ee1bb05e33339ca05858baf906a0e88ca9c31d5711c6d559e15ca653bea4d316a491979564fb6a8d175c3b" },
                { "en-CA", "9cfc45eb2f63e28ed38141ff1290a96842e2f6573df7e55ccdb6af514a8a569dc8128d6f2f00e9ead46affad33a936359f41087b1afdfd0f70f04fce78d9e7ad" },
                { "en-GB", "7a9e520247078add236e816a1e85a5fa432942435fe3b18e80e7b48affe856f931f42d13424422b68e797dac5f678f68f788cacf68cd3500e1160a038af12d98" },
                { "en-US", "59f1329f33d0c18e27cf652b66fa0a8ae18c22de5e4d026cbe6119baaff8ee2dc89049a2b3663b14186cd649b721a5e36b5f66756c10b056b60f011126c9a533" },
                { "eo", "aa2f8d680a0c7abb05e2d4f8e8526ff05c9c283ca1b7abbffe5a285ef3d509ca861c9da1f01268da32f5c876431d8a1180e9cc05b7e7e82d77cbeb51d7ed0664" },
                { "es-AR", "27e78020f274c426881419f667ed59e28505ead6e13ee0477288f16cf0a0a356bf9379134a68f28f41dd9da7459349307e3db345ba86054f259e836fb0613ad4" },
                { "es-CL", "03548f729b979e18054b1831ddd240146eff20aa32918367189363055ab4e9aaaca8381442f6cb0ce46ba6a8d2de14ee6b2dbeca16291c52c7f508b7f92a9a17" },
                { "es-ES", "c1bcfc4d6bf18b1f0441e13b80b8f313084c04aa1c9c1e34b5bf1ff47e62df8ca5f5ff8b2c3d206ad9554d67490ccf9dfc2affbecb2e4927921ad7da97adfd28" },
                { "es-MX", "37c98742520ff5d062b2e24fead0412f197067afd423310c07e4634b6bfc14b1d2343ec4197d44ef8ce8397b52eaf5b167bdafa5201ed14d52013e895c0f11bd" },
                { "et", "b4361889fc112b26326d1cc693119f86ed56f91e63f41a1f93a21218bf633d32c61b4772bce7b7d540cd8ce77c6ef6379bd3e563725f903ff6442f8337503803" },
                { "eu", "47ae0d031b538ac8ab93bc720fa25edd75319b4846832a6061d811fdef3b6f335acb01a6c66aafeda58ad3e8d6cf0f955dbe409afeb0c9cfc34cf86fe24e0d45" },
                { "fa", "b601175a7d0b8174dc92ef6e46b6fd58ddb7e4d658ad9ce9e0d372bd7d44ba87a45c7eca50c801a0da6ff407f9af0b30c108fceab32367c93438bc65c5bc9062" },
                { "ff", "f8214f4b327aecbaaace784e6a2a0143ce3990149460c29d014c3c6c551af37c02bb8b7620bc64ebb254e4cc6bff08cd0890577dfb2b09d03eb61e9322ebcc02" },
                { "fi", "8b6eddccce4f831c48b5a48c419f2092d0dd09be02e9386cd0bf88916ed0e0da208fba6f060b7dd9d722e2e3ecb466b3a796dd15c1aa15d31da07f1af8911de4" },
                { "fr", "c6bdca6b09c977a39cfeb3e79b04a41e186332ac13ebd4016c4002f33c01bf105618f87ca741396892d003e9e1ae19f88efa115b5eb21b66a050cb7b2748ebdc" },
                { "fur", "c960094a4d8fc6593c664ebf101962f903cd350117c23726f95daadd42eca291c6725adcc145978231215c289be7f7ccb96477959d58ec38e84f2a60671d015e" },
                { "fy-NL", "c20316c120b2d3e062e7804d627c1826fc81b998c701aea80809df5c831863c137fc57f71b803a5869c3527b4a8ce46d4ee9421a4b56a9cd38f5b51d004e4c45" },
                { "ga-IE", "15b9e84a58495d53d7e1e9959914d5428a498e7590a0d2622faffab8f49d73a6723d0c284df9b8aefe985204b1c5c573779516f2bb2628e1a601d6892cdfab34" },
                { "gd", "686d700a8b4ea3c8e09b589904822484c77e123125f0840d6977f136c963f808348bc5f1dcabef5ed319efed6979619e118c84c65ccf297dfb3a0c9a55a1ed55" },
                { "gl", "a13d2e64a67e470dea879e54393536afa4656bd5ddeb950a5107db8a5b976d123bac334beec405009fa24f30a500c61664e2b90159ad968c0179c066f87fdc18" },
                { "gn", "0cdf0d4a29bdff09e70c2dfc6de69e8ad93802905630940e81719830e0fd4cdbca5f06893c6e8a28c4350546d37725845e7e4622263dd1d981adefc1784b08c1" },
                { "gu-IN", "8683a40bc2b1515ad773696837612c7a572d8d00123447ae951a7b300b959ec8cbc87cdd293ab790d069741393a40b3a048eef8a41773689ea5bb12c9b9f7d46" },
                { "he", "f38a1d4885604fe793a14640511cc98974ac5a6bc3b647efe3f621dd935e008d14b2d952ddd4950ba3eb9192ff2243cf868be221d5570400bbbfa955d36ca676" },
                { "hi-IN", "9c7bfa2013d3cc87c24553ebe2215a496f21cdbe3d99566280fbe79d9c4cc0da1b4f7f6ee56b993287cda3fab8a526361f23eb5e05b7ac2da1507f59200a0d5e" },
                { "hr", "787c004162e4c44126d99162b3ba339a5e2c899d190296bae298c0fcbf1ac5e1870c0d6bf87bf808ac568396574c48955fd5d3a0d3fae2ec4d06622f583f6fd4" },
                { "hsb", "15ec545ebbfb11d1afabf5fc28649fb21348448d900a8be829102301e842a83bdf8b016bb3cfbb4b2f8ed808c00442dda6710f37c6240f6f02b53f3fb3992e37" },
                { "hu", "d138b895227d4ec72347d30afb30c3aacb8bb25d0e739607179010161b9f7cb0814f4c00bb323da8ec13c461e596adc5314d85f27d4aaf307cabfabf6da81b91" },
                { "hy-AM", "e5a745664031a0cacf0b2afb20934fc03943483ebf05199b6e0325698e00421c4a32e35015861f0e427badfd86f2a9bad00a6db0f6b9e9cfd5c9e1d4928f2652" },
                { "ia", "85e4a65dd0969297ae8bf80edb54e7a44c0821f510c38e1ff02b89a559773d7ae4d45b0ab98c66ce90b7dad50bb2cdd8e68ed8115121836c1b974a26cb5ee259" },
                { "id", "2be3c9cbdcc625227fe8a1e5e6c9007352b3ed4caf9ae2147271c9435eefcd19ff5382a965ea5d3fe85d8a805fbf35d0fee979b97ee57cbbab8d5b902f234ce1" },
                { "is", "bcc6a718743fdf0023e8ca59504e4c89aae6b640c64fd1bc8ed92084325379236982256c096bfe523efd7a0ec6f0e61c9e364605a253edf6dccd4336b0a4bb5e" },
                { "it", "bf6fff7f8bb93a0f63698c9095a9caed6e832d08faaed650665d5aef0b4e69ce90a0708831454892d284e1e0f28c0b14ec1be92cda2221155eb8e009d1f0b9f0" },
                { "ja", "0cf73004175a822a71a35612972f36f47736b833b01889c64893beca1805478ca0ac0e03cdce0ca27a63d9ed2fcc8c7468c1b7ce9cc5b316ca4e890cca3825bd" },
                { "ka", "2defac75fcca67950833db4a643c4c690fb49f341dfb9c4bb2ff76b18ad75356f0dceff9f200f37e84284544fc4ff644631f1cbcb84dbe92ec10a32c68938777" },
                { "kab", "7e0625feadd2a2a7bc2cec82bc14e4cfb752f9d39d7bfa5a94cf47932e8456d8159f4a80264fae5086d0de68623f864aa3230efa1dda2e95d6fce40785318941" },
                { "kk", "77a91f67bb01f38fbf5e0f6f13e6fa401d4f4418fc0d5c1ce43465335572f62e84d90782950d4ac5d96a8f5ce1aa6a60f4027c27db508be05e64f113dfd17602" },
                { "km", "404708385ecc1c47e56fcb2ea5e1b8a2e2fca8151b98d25c205f524f5a7d097a6e0db829f6c959e32fb66d3bfb7a859f035d9c8bd3b631b273a9c12304819d8b" },
                { "kn", "80c8e366303e75692867496a17345d5f0d30ebe044a4fe7fa9429d3f9ee4ba75ce8b39f688f4bf6ce5a01db1f06602c02e34032dc4e4c49404c2769037f4c8ab" },
                { "ko", "0019980073e3371b6fd0def7f415017b5e14723beab92e431d7b0187803492ab3f34aec167e1ed19d61cbe919fcddf59e1372a2717fc4cd1582878ba60d9869b" },
                { "lij", "98ee34f5a46081ea8de090dad56a84999538501fc7817a34022d0f92bb65e4251244935b094eecc8321191b4867fb2e0e59516f328eac747fb86834e94f83173" },
                { "lt", "1e8ffbfd4cf7757b613129870588a80b818ae8e03ac7715fb0ac12bc77a17b413acc31fc1b7790d690df2d73d65f9a0d95119121d4aef711741bbe51d36e7d75" },
                { "lv", "77862a85a3c8fa5493ec7e93862a1084327da837b7abd27eae6163846eff513df332c90247c095de33eeb528256dacb643eed53daeba835795f66a134187efa5" },
                { "mk", "e0c25ff315880d4f79521d71c2ab7ac5c84789b2df4b1833e5780530f3eca7370f5246d1fe48442b5091bcd68a53d5ac9521b1d361de356c57d1732b4a4f32a2" },
                { "mr", "cb5c629d501942dfbebaaf97cd1cd159463240035c0edfe4160003f6b35efee3a3fc7f7efd093c3b77d965785b7567697031873e861c58822287cf35f29fefd2" },
                { "ms", "c3b51a20f6065908ea6ccbd6ead2cb4be2b36306b9b30a9f76185a8db20a31662799bbf4244ff026b89079cf5146d125515939f5d252e48fe203e83f926f751a" },
                { "my", "a4d0b04a41d79c18e4a5d16a71cc8b005b93e8d52c973458e0f5c0ecf4a0e59da6b51c165d1660815a0ae6d1e980c563a3560d5e06eabb0ca3185692a3306a22" },
                { "nb-NO", "d04f2f2aeb889edc36bdbf88cb4c1e63a430e105395e9877d9974a1a5a7d18f733bfb4038640bab4e71c365893db5e678316870b43d55987b2b469678aa194fb" },
                { "ne-NP", "a7992b34b7ef91732e3f4e5c1ad174932344415cdc0f145356a3ba14f18356545aab87668d26bdd40457db34303f161ce5e50f7585fcacd3a8fb8f69ef5b9548" },
                { "nl", "d7fb9f2fdc8c29600b7783511c006ee31d03e5c76ac85c48ee3b7c407869fb22b9b0c81638a0f6830f34320b7dfeb3073daa1157b37814a64ab46bb334ad80b7" },
                { "nn-NO", "db31223114a812553c516c729aaf83ccf70e4b535697aa579f62474fd72eb8d3a0283398342f820e8951a32b171b545c307cb62a115f97c03991a0940b8550bf" },
                { "oc", "13991e244fa78fcc613bdaa2059fd70c5c37bc082118ad77b9ba89e9dd4213d35039bf2d1bafc12abf223125d91fa4697110b8e92c333f74f750d7c583b5cdaa" },
                { "pa-IN", "f1fb6f2c08c74838b004c9161e2c368ddbc2915a3b11c5ecb878836df0a90a02f4f426937379670314da9cf6388dadd86cb9732516a6614727f76e43e9da917e" },
                { "pl", "ed514bf387272bdf775481a5962f880c5ca2fefbd4038af1ed1d5d123ebf4e7b8fb34cc7176dcc3d37050af08755002ecd9e5c89a1a28f1baa0a853557d9f83b" },
                { "pt-BR", "ce998abae089c26be78e5370b0ff391e7a7acc0cdd7ed08fcf0335c4342e2d620c774f2e0341dceb826dda163eab1cf5e5a8b74970f68bc9bbe7e3fdb76de3a6" },
                { "pt-PT", "b09818472895fa0bc45e58b85997491c2b1e300fd6d673e54d375ee67839a07588d67a69fa79e391df620bd22a879f1ff076ac170f1a8ac7974364443cee3b07" },
                { "rm", "b9a3464ac2cb99ec223bd6fbdf681a464c1a3c24bc79faa2e97ddf80f2c1dae455a43b0967bbad6d09eab321d6f9e35a75ca334dbe0713fca55d82a39eb1a57f" },
                { "ro", "5f5a9046591c50e4055d113d6e157d4588822b5cfebb209fe67de1c6bb74a6d7aa9ed0d15c7c106ca3cf730fe4920d169e2819e144657c2b347eeee5a9179ae3" },
                { "ru", "c20c92bb194725c09fb073a1e85a7779987cd79211b242060eb5209a11fd42ce4dac782d6430ec5de7af6a2396fcb39490e880a73cd5b1c1650f35c37420b308" },
                { "sat", "445b74306d0274ced8e725929721d50ba2f9d57449d8c68a3cc55914e875f29280d4fecddb59e65d8e706e5913f3b0b24f78d823f7c28f5fe07442af5da85ebb" },
                { "sc", "a21ebde9540940b92e86b8fb210229692215a473db5ddaab1de5b26cebaecef7c459926021b0942de9229bc74252b5a0799d8e28e39abab04e87fb81a78204fd" },
                { "sco", "204ce82fc0e652f40f667e8ff6e125b8fc34830c935ebf94b8973414e3947844924e3643a4e4de128b554bc003c10db8fff3f2aa81eada3183a4866186573f25" },
                { "si", "4d2af6fb3b73751914add8749a720a101f7816e387003a4df7c9c67a0d886b5040e5cd6ee6529937c4be68f06600c40e247e73e4aa1420fba48c6eef44448a9c" },
                { "sk", "1dc024d5bb00226ad259bd065253a6411f466a6e53319dbe987c137fa9cf75a8ba02b7f7367f8f1bb0ae776c67dd17b45e5c8ef602589eba0dc2b19597cb85c2" },
                { "skr", "e0ea7f26bfcd78fe812380aed69a9a40aa1f3104407bb70f5e91428269ee9a2946df1a66e7ede92f2a484bbcdfe4488fdeef14a83b53ce0cdae2f5440e7637dd" },
                { "sl", "40070d65b8016f834507852be5f0652c8f92ecb9d96865ba1324c51cf9f439db9259998773c779c1644e210651fd4fab836184aa743419dbcf8411e346082b0e" },
                { "son", "dcdaa280437ad8e76fecbacbe0ac4dd2cd07cbff9cc0b2ffc5effc314f76335e0039ace87797323e075a5f3c444c86d7998ea9e7958ee6862019e3705e17ec6a" },
                { "sq", "ed0d880050891db36483af8ca7b71db8e3eb3bda24823c07004111962e2b1c62bd206043c5f16a0f035f8ad1c0ffdc2da50a4572f3a0ae218efd826305abdeb1" },
                { "sr", "88ffc35170f50984ef3c31ed6b2de895b1ecaa778050e4176019ea46f937343368a54988cefc8d12663fb98cc31de8d13ea34432b6cfb34d93cf0524b2ca9228" },
                { "sv-SE", "a21d9098e640d75c88522714a8b6369408e1f791b93f6734eb1113f51f3989db08bbbe400b527c02ac011d055d9a3734ea7b7745f0c0645134d5def1f79207f8" },
                { "szl", "e272b9ed05a029169e7f64e6fb84b66037e34666ef1489d0efd2347ea93b5616f189289da73124b1eee50fd37b06f589e53af81f6fe461f0c85b48ea7ec74355" },
                { "ta", "703aafef667f4595d0c56ee190db6400f2b3ac7bf8f272b8d3659b85786a3553fccc0b6c007974acc756470580646c85de03095482e5deebc9ed7fabf8105931" },
                { "te", "02e1980ed2edf812dff5acd4517cbbd9a5ce20a65647897c990c61a31b2acf70eb266b3f5e09079f07e5cee955a0ace847afbb3390fdca7f43f0302d00f54f35" },
                { "tg", "a7ae09b394a7ae8b2ecd1e80795ba73a06a686a0291a726902fb24c8e46cb15dffb4c560bc008cca9f82481633779603bcc91270e508e4602394a440bfe4d26e" },
                { "th", "e71cb16e5ed23e18180d03f842555e78e9342e897ece4595d566a13e106a9fc7831a8e2cebeade45ff4291165029ad4ad2aca8365c4bd52346dc3f8503f1bde2" },
                { "tl", "ec902fc55b8fa882e078c699387038624827c4a09d1dd42fd92064e5dfa203f55753fca367ca04470fa884b946d3960d5d99e1de919f50318c04d46b0aba00cd" },
                { "tr", "d0595e63088daa2a917b5936339610b49f70618e7a422aabbe83205063b044beca1e7706c831d0d91930c4040926ddfe255135108486f4e65b3df57c845f3736" },
                { "trs", "57b38c358fcbbbe189a1093f7d7abdfb4796cb033b5523b5284d2e272d57c44ed15fb93b15b76c2453ef28806254cdf2b478a3d69404c1df65ee3ae2874be183" },
                { "uk", "0696891896b0e1a1a02fd2e2d3e4de9553fabc6a8a6e5ea88c87e2bf1fc6bb46ae9f59f56346bb68c990d742e3f31203f92ddc7b21d016805e3652d31941101a" },
                { "ur", "18e1e72c1acd385cb847b8dfdee0bcfa886b2ba0171ecc2d5a7cecdcf54fcb5e75aae4f1eef4efb4eec45fd0fd8cbd2ad88aacd4a31e59e8f241d53d6505aa5c" },
                { "uz", "0bbf506f9fcce30364ebff24c16563be6cdb2db966b96ecc961a3f5fd02dfce35b749999d47b7a06a53c20940ea158421d743e223760016e18325a03b1b519a5" },
                { "vi", "0f55b07ba12657434f2c057e083c6237521ed9256071b62cef1cd01f3f6ba7391f7bb1736510df9145af20bfcc5bf8ef42cfb7939343fed9b284738c786f2427" },
                { "xh", "5819d7078b2ba9fe7974ed02589ce74175a7bbab79b19225239ec734528885adbe4fcdb234f8fdd2b6214166d12889dbb9784baf078a8bde9593631a267620f0" },
                { "zh-CN", "542753e0bb15e5e5d051449ea0cd7e6c545079571d261760d4fd696fb8628b84f86f99f11bc4284c798c69d5b7d74d07d348ff5f3caf8e1f67fa03186e2f9699" },
                { "zh-TW", "f5ed484d9ce6f4fb72300a720e192019c722a1bfc0fe40f0b22d3283d5d9baace5a0a4fbd645527ea52a47a531038564327d65440009b70f8ac3a6c52f2668d2" }
            };
        }


        /// <summary>
        /// Gets a dictionary with the known checksums for the installers (key: language, value: checksum).
        /// </summary>
        /// <returns>Returns a dictionary where keys are the language codes and values are the associated checksums.</returns>
        private static Dictionary<string, string> knownChecksums64Bit()
        {
            // These are the checksums for Windows 64-bit installers from
            // https://ftp.mozilla.org/pub/firefox/releases/162.0.2/SHA512SUMS
            return new Dictionary<string, string>(102)
            {
                { "ach", "03418d9172c40d1eebd5bfbfeacfa1b4f188f90db78c64553c826a907438748a37e3adcb5ed24088c74bd7948778a4758e0019f39e781d828f804741083e7226" },
                { "af", "f4cfed481b740cb56ec7c9fc474179ee98248ad192ef2f6373df90adf3b9e37e4fd99fe440c5cf29ff481018a54f1f5cfc8b0e992511b3b88eb978b7990ed27b" },
                { "an", "0433f5a9d9b847a03bd994e138e6b7bbd7411a074b254a09a675fe5de77bf213c55f374eb9273d3084b5bccb46030704cfcd9c9919c4e4a1875448576e20120d" },
                { "ar", "3b05cb9244481ec3e4d215818571d2bc60cd7abe0d4e2061f7b7e7d4fac509d7c6788b046435c0f5e7f304e492b0b34d1a2cc69d9ee41c79c635ea308f8e7153" },
                { "ast", "cd5e366faa3b4ec83e14e287d0c7c3d071fafe6c9cad3930c206602962c73372ddcc88cd10480480edf071bde9b0e184bc1ca0832b45740f153f3b22cc507c17" },
                { "az", "c2701db52d5ede71164bc1d4ad5f3a2ef265401db116975b2ccb41565c199c93a1c88869b466cb72fe87f60c40efd335ff319a075dd6baa38582824ef23437df" },
                { "be", "fea677b7ceb8e14d92fcd9d76d5c05ad5df43eb91bc30687956532a3d52d1e63cf8ce8617b68608a28dafecdef56d16b04da399e9637bcadb602b183e06c1f7a" },
                { "bg", "c8d5c490f2c5682155aca130aa53b0ed5933fec0a4e3b67511ab57ac7315dc7159bedb6e9e0ac663ce8c97c44b62f66dd87b8a3f5238262357f09a7761916ea5" },
                { "bn", "5b3673c0ea6d2a2d9df0ad19a816e5815ceddbf6d390fdee48fecfe5e58764d141918aa90e6bcd332ed6284b0266349d201f577ceefc200ffc5388f7366f222e" },
                { "br", "5fc714b8a87359814524ac6a25777dc19043a7d60fa0d52e1d6bee414fdd062a11885cd0aae6fe256ff6ea8251570318d9414bf4050a367e6cae16949909c149" },
                { "bs", "c40cf91c221dfd099bc0791b0d435905f73e205c3945574bc4e6fd0810e6ce5ff403407e52cb68b5b7e5c47d3ce5bd00b314f7719d6e910b76da359b8776eb7e" },
                { "ca", "f346654ed3953ab4d1606ada6517a1214f9e0391cf2a0dbfa65906c730e1577ac223c69d0d33f6cad1f63818ac0afa2f33c97d00a9f865a3370b4b18bd35bf79" },
                { "cak", "f7ecfb28327c05311b09e80181b516dafd432a99241927e28810d8e76a9883f98abf1033d4a76be1181007b61a7b2a1a638806fd7ffee1efb614ff0a54a8b37b" },
                { "cs", "4d102ecb37bdba3adeeaeefc4f11cddda3a2ae5fb3f97f5d0ae02d189be96e01354c67d697f7b0c4b5f799785f5c4a7b25d23a2beee352a7c38e63d71780b0f3" },
                { "cy", "56d33d5e810074d906a5ed91d1d7aa67d6ddf7fd6779541ea4c88cbb92a805e27239b2b2197be745673971db5bec4868e531eb50a84a5cd62ba4d90b6bbe87e1" },
                { "da", "55029d437d31062aa1812133cc15ea7f7209e04e32383327c010b961a6533cda38dad46b36b034e6343f6eb8790f30e588f97187ee088469b2ade5d0045c06b3" },
                { "de", "46de69484fde405a9e05975718adc663fd3f34edd06dfc91a963b74c0fbb38d05cabf81d6c0fcc57dfae2509d3a588381b5b666b09037d261fc2f9e8c0403c92" },
                { "dsb", "43e00e99a2c83211bfd9cb345fa60c7b8afff32e0b5e34f5698781367d7ff4b86f14fba309d763d9903265b239959fc42a243ba65d335fc0a784c100f90d8174" },
                { "el", "0edf1f269aa71c100ab30916408b6e53166c5454194d7f657ae6a61fd8fbe515dce47671f9f630cd92ea0b7d95eb31030a999fde99db446936442061e3f2f942" },
                { "en-CA", "7046cd8c8c0c8654e76b8de3e0c781dcc127a11803983b35dc0d74812db42ef27910a215fc0b8dbc75c3b57f988c815b434c1bf7bf4b4e74dfb9a50c36873359" },
                { "en-GB", "6b5ad7e6c1e6cfbfa30d6178febe113752e4989a5763feb4a4787d87215bcad8450b039f21fc08224685d0ef790c5577f59485ee8bdf852704f2b425c4eddef8" },
                { "en-US", "c6c45593d5e366cd233c7eadb7dbd1a42d58a0a6fb4745f015f3be883500ec27f1cbd0f91e4a7c99a3ae0c34482140477720262319b51d0e41574a885a07bdbc" },
                { "eo", "6043c00e659e63a20c2d4098b3d58d24ae0521938437a06c1a2d50041081e4a2933952956ca16b8c25b339ae703b10f85f4265751578ef194450290904f9ed1c" },
                { "es-AR", "584a875e15b89329ecf004ff397a25c41d53c3f3991e17b47d128001406123a068e7ba73dbe76e80122126f058e5e59529064d0102cf4288c6e6bc63612a0c79" },
                { "es-CL", "64b6d63d75f57d66650a6e85187261382c91eb1afe2662e2572e12ac4d8c1c1d60aea3e2a99e2e569928a825d27c88d185f381390c3871784c11ff01bc01f2b4" },
                { "es-ES", "c0637ec7e79868c679eccf98f4d24566e1f100f7942154740fa9151a0dd94250c4a3cfcec0f8e383d7a6ee028bf0e365c7d8c55fbd4c3089017727ff029e5761" },
                { "es-MX", "14e98e8a31ba3b2ec78cd50a3ee102ad75c0cd9a0a9f04d8684a4bf431626bd758a0acea5bc00714c21647392d92b36fa0907f75994c0cee22811c7829de47cc" },
                { "et", "1ab7a74de01eb21af2afd38f0966935c17d37183ce18e65b7231875cba5ca18093143bc8449e961c10a890d30ee5329b117da52bbba14f857feb6c18d541f0eb" },
                { "eu", "2ba212004bfb015e34e55aa62672d2516b8a476de3acb4106e92399d1a41da7e9b756c86d87bade772f1607434ffc48297e0fa4d46f592404dad4d095c4f0ea9" },
                { "fa", "b34ac424490e3ca41836062d64277f6de92497948c8837138c68e0190790d1b78ce2095fe2c51cef9ce36a1105f5130b6f85ff9a2b32a282777cece02fb32c89" },
                { "ff", "e566bf1d83aec5228345bd16486ece363a72483ca76d71af82a09249af0c2d75d52d829428d6b4b95abd5f4e90a49baaedc4752c90d9b35668d8bd39e622d1a2" },
                { "fi", "e67763921b2f2ed7a27987a47d3cd8406acc49c22ed1bb87ccf50fd5e8ee7c41902c12abac5962eb33b85e048a48a23c08f5b74d7c0204e30500334bfcf2cc9d" },
                { "fr", "01fc120ddfc597db6df5cc8c180d28f47ab28a5c935660b55a9b6ad1957ccfab9a4fc49fe8e3936800f6fb83c153024c126d025d18c5bbf831d782fd45619b5a" },
                { "fur", "5cd2bd1d6ac8ec49a2b78d9b2b8c70a0983cff7053fcc23f2926060ec7bc45319a16efdc2f531fe76c04215b88a1c4cf76e7a820bb2077ea2cf26f6428c4e5ab" },
                { "fy-NL", "dfc8fc7b88f5d512427626e3f5531eee4d27f211d8a682b17716be32d5e173093d02319eb36bd3b58365cd07d4db17c201441f948446caba935d2984d4376276" },
                { "ga-IE", "46051991e1e379f7f0e2d926a9edaf5ca5728eb307d016243bc56638a770854188bc7ad32618762a5988487d54f005da855aaad20a316adf30f8d96ad17d4f60" },
                { "gd", "cc2d35fa9397470d819e7dc859cb99a5a115b214c835c142b76887e9c49825be70da07d07644b1cfe266f33f84f4519c7039a8859e496a72f18d7a9e4cd2844d" },
                { "gl", "190f83727c0b8a5614d935b804951e7a85412cb9230e43d4a7c33506a160940d131792dda824f9c8818902a2b7045c440d64391aa43a6f190f2dbebdbee7e780" },
                { "gn", "ace60cb49cfd183ec32eadf14484dfa87211c8ae7b5a3bdce71f106ad2532018d70370e075e271cfca8a7e84b61d2d33de346d3d6efddd4f75b699594d6ccc41" },
                { "gu-IN", "7d3c0834057ea0f108005aad9da85bd4447a0445a85e99cffbd0279300fa616695ca38add8e81477a50e3b71ee723d8c8769bb9a8399812cf23518de8ae446f2" },
                { "he", "28f397c828e4aa7a987baaa7f94bf03a89f6c1524aeaaba19dcafd03ce35660c19bb9a5bb56f16cfbc8c0e055912485fa5c2fabb158db9dce24b2bac42342e9f" },
                { "hi-IN", "c4c5c10f47deb77ca38e4c418b7201670e3a0372fe71929aa42490ee72e27d9b39dd1d6ddc32f5a1f5a3b5bdaa742182856748205990f6a7916e6b2fd0650a8b" },
                { "hr", "67a3352df3a843b9033273951c8617a74891d7c4cd628083e90a02de01dc56fd335b8d88e7559b5ab09effec673983b9d065779c8627f07a2d20ab04b16a7ba2" },
                { "hsb", "c06e3dab669564c2bc7fa3e7179af5743e4f8f94916c48ce05b9466903cb12a976ba97df3a0dec3bb012093024878dd8d77463f77d7813cd0bde30487dc4adbf" },
                { "hu", "50af27bf5e26b986ba1e0d9b3a3aa633599367be20698fc6a88daba48a70636770fc3e3aecec2282ac40eb020eaf6249d53c1e29d350f5a7ca54d7d930fc9a6d" },
                { "hy-AM", "be58df3644ddbe0aa7e74dbca7ccc6ac577c889a365b26d8ad53afe82b869e02ff35df1bf572ff65d321f44cb6182f0b6c9d8337d61dad54b58afb2605cc81ba" },
                { "ia", "b6a4200e44d3f0d672441b4d4771c9c558d7f005b0af59f7b8a3c26a159a7a770e85d079ea26e4c9cda10f7396daaf5322178ead85fb1dbdbe633f94346eb729" },
                { "id", "996a40c124c555336f909b07f6f3f3a043079a7cec7917e9b09fc2cd9583f42c79c6ece6fccb4c02c236bf3e659ac163b5c79e0fd38fc77072782ecf2fa41e44" },
                { "is", "d6705bfcfea3a43b324cedae89f4f01712b782d13a708a3b1f670460f6dd0346adb455bc78131d3e340a978583f3bb0873a4b2aa1378cd8478899b83b9c859e2" },
                { "it", "8b0b5d8cf5d6b41592dc40ed0d0a93d978312f75b30cf5074204892289062d53bce8f0fb64bb3be420ad7846583d05cbc423b4f1b2cfa579f1defa7bc9fa3990" },
                { "ja", "30030a3410319428dfc7f1babf4c42fe0548b9b5e83855d044d5384b4cee2f1a79cbead105623ffada60ca720e916a7f6b67608fb9b1a8e14194b3ffcc8de6c4" },
                { "ka", "6ed1857c4150085e894c33e162e36e13b89bf7d6f2209aebfa907162050f46cf33b4b1aef3af077e123b2c8365b0211f1a5d3fa1ed16f298aa1998f8febc0a2f" },
                { "kab", "c02c25fdb7600bb1e76f5164ca3712376def7b63cbb7001b68550e65b6e6d94e8ad7ed5c2cee88a0ac79442784b226343acba12b77b41df06a73f38300ff2f5a" },
                { "kk", "ee58b1a24c9882092ab310ad116d4e4c8a94b66d97e692a9ea559bb41a7f1db5ad3cb7dfeba45dc514f1438abadb7c67deee494483c1969e4a21fd261df24034" },
                { "km", "5e859e20c831f43563b27dd61a240ead09224d1ab4cdc29d98482a54d964fbbdca913fe0878de97b390158b1a658d122a0c24fa5106409fd1cefd0cedd7d61f6" },
                { "kn", "4a638002aa514014816f8cf1394b2d439809d3dffcd7354c328b36e14f56d53fe238450e4b9884ad265224b8378bb4b28b7c545ef06f8737666f65f40920843b" },
                { "ko", "232a660d49479ff019d4c094a36a1a8799f40dfd0acc9e34a15b25c858aa37427f1bedac57cdaa6edd4073bedcbf518daefd430a415625192ef1ef13f9e335aa" },
                { "lij", "6edea4f87cc3e143ca9c85e8bdb278b4187f93b272194b434017d3d7b6785308bb65d559ff5e3e8c696c0bb5ec2fd22b0eb17f87d08412ad1bfc996cffe03215" },
                { "lt", "2b37dae44696711af8622caa67d336e75c9b95c7be5728168bb9eb9533d66d46e953273bed7179b9ac08f520ba7873bfa07b0bfa7a547a8217962f047b3f6c09" },
                { "lv", "4bc549282b937f5b11534a60f19f141dfca271dc0d5bfde818399f6fac514f499670b30ce43de99fcd82d93a8c088ded4e567681802f4ce4a6fd5ee2e050c88b" },
                { "mk", "33c3a089756838736d3e9897e5dc4afa4bba94f5a69b3b8947caa1efa49f54f1f96df9e1604040ed46ae27b5e7711b8a723a21428060766976767f03b47d56e8" },
                { "mr", "b0d3a1e180400bbd53ad02fc3dc5ca019f915f9c17de7586c1c83337bfc0526e73349010df54ad8fb52536605c2bf961183c6165f75256bff46d810df87c6556" },
                { "ms", "8aaf59ea7c8645c6688720c7e9142831b77875780cc85425df3157d4ee7247df7137558c5fdbbdfb44d40bb017269b0783298b6bbadccc8f6044ca732f6b3b59" },
                { "my", "a7a986af7b7edd020843f78a3a55d9c520f87b98c8118eaf07094223257ed4edc6b7372d98bd2a7839dc3c4a389e8bcf18823ef97ccd03aeb23c2b6a1802c06e" },
                { "nb-NO", "40830c556033a936dc0744ac4550a665fac57b490615603f299e1d93e129389bef1bfd1f1866b05c74ac3cab2fcc1950e57ea6b93eeb76becfd2748dfaa82444" },
                { "ne-NP", "bc5def6b7dd04c1908b73debedf734bf47a52329368fbed09743f0e49644bac8338c5bbdc69a8659ed5c74ab852f1ebe6cdc364fa19ff79a5348f48aae020cb5" },
                { "nl", "da0f1d2b735418e05233ff2fbebd32eba7a441d131e1e74dcb6dde3f36f7ecb4649a0bb7963f8277a0fac1670667bb9a9af389a99df721de2cf923165556667f" },
                { "nn-NO", "4c88854a9e9f66e16307f25cc5303a1e63314d122d9176559d771faa10782ab5eec8621fb3c13373789841f373b9735d733b69ad7bdfcb86c955ba225765e3ad" },
                { "oc", "31c45b9e8a677707dbf4405c19928a7515a5901b3304208f7c0d2c660e0806de6407f06991e6b872081be1711f2322eb0f3359ea43fabffa2cd0e61eae539421" },
                { "pa-IN", "b3242f1811644573c6fc9620cae5d8b6ab979e47013c9aa8c65b951c759c25fff3d3540e6ec63f11ffd77909487d5bd61fdc039cc1c0eda5f4fa0a38fad58a4d" },
                { "pl", "7f03eb007466ea112bbb4c7bf496fb038435338db491cbdb2c1b2d548630f2dff4a3c1f34df16ebb07f0a098eeb12a48c3dec352a71e482a5f7360b6d324adf2" },
                { "pt-BR", "1247acbdcead0b8e64888e9acab27b18d392843150b1c11f71b426bfd9c12b67cda098906c28e42520e6fb27ad8ea542438adb46b7b7efbe2c367a01f085d801" },
                { "pt-PT", "fa7dcfbad1275dd43e54248145cdaea2105082788fa42abe41ca735dc02d4033e33452b95b51d5cbc96f9d9ebfe265791de540dabd1475eaec9225e0587a266e" },
                { "rm", "0e376b4a838f0ee1984d8f04f0175072bc2d597e479f4e3b3e63295c551279d240e7aaffb849b306bbb8c8883c5e3c8c78d2b81c6d32d206bc1f08581ab56a9d" },
                { "ro", "2a4b54f5d22ae16c9b87e9711e110aa6c3433145dc83851077270854647ed23d2a1b65a91ffa7557da3e6b946010dde9b56120bdadce34187987babccb45d76a" },
                { "ru", "fc427c78e42b66afc4f62c44fcb26bd65a1b65f68305232db3267e8e986d64c771e7485110b9b8ecd0655bbb60563e35024679aee010279e79b3be89095f2d1c" },
                { "sat", "3303524a1bff55bf81eeba83d9660d8febc97551d6516ebd14999fa712fddc2e47b9490f6a50a526953780858a0679e5b7274da4ab513bc9964abb940097e33d" },
                { "sc", "8a4b3543bbbed7ae3739d195ef4ec9bda29435c8b88212996793f4b35aa4e411863664d6563192725480d88ab1468347bd2c4b1397a1af51bd812075b021e83e" },
                { "sco", "6852cee228fe0c178e6ffe42f3f777fbf735432ac90dfe7025bd359c804148c9daf87c161bbe68686e2ecdf330e84ec5e85493ceeada57a376f82468465dd0f8" },
                { "si", "55e836643eecf4063db1df560d714aea2bed1c12422af8d16691edb60366edecfce0624c507acbcb3db8c92c5607851ac1d954e4094d9e8b46b53a0970ec5a1e" },
                { "sk", "9bb29b781e6cde541b60b95d3858d6b1bc4c3fe0688bc738ec3f5d9c8815fb6c6188bacf42d86e43203176f60fd8850b946b99695d6000af6cff0aaffabebd34" },
                { "skr", "7e923619f94ea2a4d8119117817f3dc9f3792e2b25d23586a97bda3e0bd6b92c1955a43779b8a5eb815d9bef55384748b96103053896b9b78d0fd7cc04f06c96" },
                { "sl", "0d045f8d15dd5ec976f54c580165c4f273c04e1b146aad254bbb66750561d8d4fbe0b8f7995328cde0222a8f409640061776881222b6dd512d323f33620c5767" },
                { "son", "1371d97519365df2bd77b258e074b572c6e09e19d43df961431cb947711955e1ec1ec7cb1e0ae2d7a4b7973cdc84cf9a9f7406134a881fa40a3ebf80045e4dce" },
                { "sq", "ad24ce4ced951a6e6600bbb0bf013d30e27a30f517b1a83444ad203c5c1b900f503983ebb0674ec51265e9f8d1c4912e84214d9c3545c4a1870ecf166bd00acb" },
                { "sr", "2f8d5851272c83a708c7d660682afb4fcfbbe669a26d1319642ad2f0fe6b91dfaeda3485bd7512f791983d6243f9d167bb4d6b876f2fee0cb74199c8455f5cc7" },
                { "sv-SE", "c2a849234814152417e717527d9a24fe677d2835f176147f8f43bc1a4ac784077e0e8a222b3e12aa9073bee28582e22dc0fc9ef2d8b0c4203f40794024288df7" },
                { "szl", "d47768eeec6ac1c20cb229b6f0ccba5dd740b953651d4cb78fe0718e76a23d124004bb75e94abd54e24c0583ce8d62915158dfc85a7e2d9410d11b353cd62279" },
                { "ta", "cb8309bd17650f8b029772e69bfd4fafdeb55eb75abd06cc6cd0c1cd0f8d96e8728ae7b3d2aad767b46fdb83a8af30da1e1108808620b14fbcd2b1e84ebbca3a" },
                { "te", "f583312dab2f8c69941cad34d039b2c712cfcb16b6393c58195dd6b1d8df397fa33cd8d4f1e4cfe708836558bccd97afe4caa998e2a68685134a8980512ccfa7" },
                { "tg", "197ae9a8ab780d5cda3608b5b368c77ab1500e96b0132e9a2ed1643f9cb5d06973bdedde9bcfc8b5c91e4d60a37d020e3951ce59367e1ffc16604d6d703676b9" },
                { "th", "8992bf835eed827ce9bf79d8da26c6e73d01faee6024eaaf5628160bd9c0ada7d8bf54458c14c0117c165f0e57f02843287504aabfda1dd658238dac110c4f76" },
                { "tl", "89bbea25931173416beb79a233ea828e395cabd9236c7c1a061213485e4a3fee250d960606044dc56d47350601c8dfae0c868a6a79be2b853e3afb6aff80b672" },
                { "tr", "9d464239e029effb215948ed49895379e868b66ccd32228dcb0383ffabdfa10b336515c384a27f25ad69ceff5701520c5cae8f20ed7555424145152e65b778ae" },
                { "trs", "c7f2115a408793b884ac4652eb9b8553dc45755102c2b9e0216cdf4fffff84afa703bda9e86253e3ef34722d5e11f8118a87a6efe648f5883c6a4d2bbe367644" },
                { "uk", "2c39f1e4ccb341a84bf38af08f3ee3645de2223c426bad8a91f6bd5621abd2935da84aadd5c2ebda980743115a7484e6c927ceed0b7e1a9d4bf113a857a4e4ab" },
                { "ur", "1c386cd6b5fd89a9a7860ea74d78eb4aa7f90fae79a40bd628fd7373d3814d4d2e370f859125c9db3cefa32a20041f9b6e2c9ddeb56ad16e12b1ee8491743f4a" },
                { "uz", "efebaffe996087fd1f91c6bbe9f72859515759fe0d535c59a5f2d70783a7f0b6412b5d86801111730dcbc069396a2210948ffdd713202aea827b9b03967f67b1" },
                { "vi", "ce0515f784618c5c103ddf73456973d2822ce5ca1af63a3091d50ecf6359c855aa4728b895cc89890c349e0336eb8bce32d5df5e32fcfb6545beddf105b55bde" },
                { "xh", "f643adbefe25670eb98eb37a5aeb87cc1e3a38375f5ca786b7da668d1215039a837591851965bac7d3f2f72f3f738e04b1a56c7fb39992bfeddddbde86fe273c" },
                { "zh-CN", "7d0e3666baf468cabf3f3d89606fabb33e4ba646b797b5442a53acd73a27e58dac68c199ba40031a83eaf7d208969c8cb5410f9dec47be16ac24896f952dccaf" },
                { "zh-TW", "4dbcd10b2a62f11f6f1b6c6b282e25198aa5f2e929780fd27ed88be78a2f04959601a4ef5871cc5d7342fb6f7f9dbca18ef69f59498079f636bc1fe9fea9b4b2" }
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
            const string knownVersion = "162.0.2";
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
