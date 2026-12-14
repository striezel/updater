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
        private const string currentVersion = "163.0b4";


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
            // https://ftp.mozilla.org/pub/devedition/releases/163.0b4/SHA512SUMS
            return new Dictionary<string, string>(102)
            {
                { "ach", "142d3df1ea60ebbe90cf2b57c9574a17b4167f3b0021c287b3e7a5036a6bec32449b7593e747aed40782d253ef390383f5883c63c16922b6179bf3a437f1470c" },
                { "af", "4332f97bdb1f9ac510b10d0dbdaba3b8c2fcd232403737695423ba56a4a762b67e11ed39f7eeab3655205ade8b372ecdcf51b258309c97fde2f07ea269b26edd" },
                { "an", "fae4c326697d5572aedc3b24842b761b69d5a7e1fb313fbb061af0845e29348ad478dd91f283ff07a8ba33c2d006f2e4865046516665c997e5a1c0fcaef86013" },
                { "ar", "2e4f16fc9ac80eac07b15acc41ac87f7c247cc5e56d6e272f2a4625177066a42470712a19dcb45243e917219a04a5dd2829937b45005b3d27693aaf4104e23d9" },
                { "ast", "b9b9d4e9c5223e0a54d8689cabca4a07315710fc7cea8f0dd2b33251d4b9186775fe981dbece2127365e74cb18c618a7eaaac9cfc7f36738b0209e96ceda0061" },
                { "az", "250f549dbb094143451a2f147f1e0c629ba4ad3b06311febab52293f2a351e6400607e05eb802632e7e134239951c7db7f953fbb84e0b8dee01c5d62226e92c0" },
                { "be", "e016141082965bd1b852207c0aeaef5dac505ed2dda689ed7592a5bca25652ac1bf15bffd60f2e05aab24fe747e526036cbdf8d4b33c0d3a99a4ac88e93fca23" },
                { "bg", "4cedde1419652fd931fcf28927e1b537ada472d9d930e4813c38bb66828a0db82ffdf244f38f12a7df053ef4e8ba213c77687421fe19d184758ebea50969fcaa" },
                { "bn", "cde1a385abdeda5065ba9e8244dec3d41aa71ff1ae7a0aa4485ecdcbe0c9331a4e453f90619f24452e8d02419ed49ad53f17224057c03d80f71a7ef664cedb73" },
                { "br", "a4601d6a2d92492d43f5195c6fb5e26cfd160d517e2d0885e6649fe3a43d8740359131ba8f8e67a9aad198dfea6d67ceb9199011122329b471214783e0cd13d0" },
                { "bs", "744518c5a2774ec97fe9c494737a7651467bceadd92404139b4b81b18c0a0d274c33000d4bf73b1a8410e974b41f6b9f798dfb2334e7554e17d4f604645e6dd5" },
                { "ca", "6c201709e887af80830ec2f6bb4f06d8cd1a47e6885f84baf87c8256598cb81541e558a203ccd06431a38321a04471dbe6e8590456ef8e781169321dd4d512d0" },
                { "cak", "5616f94d0a88eaabbc1f29e4483b87298d752993566e145eb02d5c7b7f156c81a54965f09a13eb2f3eae16dae358c4e2a7d28654f2d38450321305cfed5db23a" },
                { "cs", "9db017132a1f9daf47dfba94aa58bb148808aa9f5aec7cd56d71247954554be5617f1ea2fd053ae4e3bfba3516236e8548b5ff539122090f557976d6a01e76f1" },
                { "cy", "fcb9293c14dfb2b8b35e5711427ec616f7b6fce5b2910266005fdd3c997322498fe8d945c01f0cad764f88ee428256d4251a1cb9e2fbd3af6a8cb984845107ca" },
                { "da", "ff31cbee5ddc832791dfbfe27654613378bcd751b1be245dc4d21e3a2643b33259a782171e28bfbb987940faabdaa82bd65b256776fefcdc8d58d37ca80e5bfe" },
                { "de", "3bd92523f210848bbe21bd70cfc35e7f99bf34cd1db1bfb0b6d36c0de7d59ac3b0f0291992b637618b5ed06912067c99f0c63fb0621719671a4914198423909f" },
                { "dsb", "61ff62cd5a48785a891e56566093216a1a87965d6fe1a14d10ea8a30630809dbe7f948f824c8b9f55eeff70f13db4355764055f46da1ea3203729c5a6a142459" },
                { "el", "db7ed5de8ce2f672a0acfc77e199b90f5fa28cf72987c6451f4e0c7ecc31d04f653433a00ffa9cc02e959a5b262a837dca66eb7d2e4f30cce967bad8066de2de" },
                { "en-CA", "9711b54227f3070144ca19ba183cb405b26700e71864379b74377091c2d8d03d8c9a898bd7af47a90ce5169f3159821a14fe921e21f74d51bf67dbc3e65c9c3e" },
                { "en-GB", "8edb7804f85525665ec16e89db351a3bd26a7a61b12bb2fe179410ee0e548f6df7f2e1c31050cd14b0b54a3e4e550c6f5b6fb612a79be133fff58e682e4c9771" },
                { "en-US", "44b6e5f870d2f1af299075989e17588dba34fd78f5ae71fc9376bac91705f0a72f8d3c7d613524c935925b66723f3216e808e8ebfe4e5251bf7c33693bbb6465" },
                { "eo", "55a7451728e20080d282234669c67ee1bc29e0530442d54abcf458afa7c3fcd20927ff0bd7b4aa3de016c41b6f4a42a036081ca00cce9a00c9872c5419f84819" },
                { "es-AR", "5a74b19e5c7b2213c18a489fd6fc941664f3f22f6bfe288a22087aa8af4297f2e147c4377d492bb6bafdc30a960bd6f5a75d8b3c9915c1a7e64fa4639c50df6c" },
                { "es-CL", "34f62fdd662babbfaf6acf505e76234c530e8d72ab6105b8a70044bb6d41daaac521cbe72bfdfb375f311ec0c310eb48cca089374472b636af6a6715664b2cec" },
                { "es-ES", "25d7db7e23cada91fabd65a514635c37845d351b2d08d72aaf81dd12f68f6cf1e604bc6a1f3b69b6ddde7bd33945e87ff061edc53016397adfd6d2c5bfaedbc1" },
                { "es-MX", "0a0fe2fcfdb333f835bf4b0a6b70948a3946aa877601bff33705d25e858de4c8bc3c8df1f62216e98d546b68b890891bee88996f0e1a71f4289364d07ee4abdc" },
                { "et", "a0733617396bf312bd50cd22f80a36b5fcb2e4acbc52d88378a60ad9d797f023141f710fb6bc1013bfc120cdff3775cfc60a32d69071a7538a2f12cb2d8aa35e" },
                { "eu", "e9fce88ef4e7c6f06f8f540ed139027ead8eb53977cd4daf2e0894eda2278eabca8c5bed8d077382947c0db49cd00edefe5beee430427996127c461cf8e032ca" },
                { "fa", "fc0e15eb19ba67a16017454d771e675f0253f12f0fa5af66385ed9c3627758a929d83efaea7b80f112a2dd8c95926c219a40e52a82bf91b8095503908e406153" },
                { "ff", "15a13b906db5f8ec832267ffae6ec036c3a4a76352a9a6a7b3767633301919e8334493ea532525c342101e13147a98e443be3deca9c692e40bc081423c9c0491" },
                { "fi", "2d37e3969d429abaf5b678b2940c3bdd8f087db3de6df55a778b0b28bc4d428b88952a701d9dff1090bcd97b39cbb50c8ab7c95171c281f1eb34149c44b99d05" },
                { "fr", "590351bbe4fbb4a0dea271ab4dd409441cb22b51ba119d0dd08a25ab172774d720ee8015305060a4968b25c5a1e21ce712981f6fe849656c2392d737258862cd" },
                { "fur", "c72cb8296b0089412cbd768afcc416bfa9ad948a9fcb1c480b828625d28d5c408de4d12c3ec4fb08fa7d3df2dff39638e1a826e5df20282eee2405dae2bb91cf" },
                { "fy-NL", "308de59d605e712474932cd0620c782c3933b3a5c226d1e87850e84d5f780e4f744cf0c2787919b9c46e3654738fd0a3fe55f292c6498e49600eab547fb27411" },
                { "ga-IE", "6d9eed402536f78074a59c326d330528c2abad3c4140dded6bdf3cb2e79c5d39611f75c879bc68295acbd9899fafb8b166fda05144fadf86d359d98bc04ff4e8" },
                { "gd", "a8c1904a8f359bba12b55ffbe2b875d15ee4fc62675e4d4e19891ff59c931cf062ecb15bdc1b0ab999fbb404aef5c57742303103688b69240b6878963c07181f" },
                { "gl", "cdb3ca94e6149d28c2afc4ae97b3d67ac2e3939ba01f77f4a5ca90d4ef4000d3dba5faa585bcdb4596d57804f2274ba84380891b011e4997f7b2d983d18e7a7e" },
                { "gn", "6bd0f46f3b624d47759d977fff069c141846c892c506ce053d763b5236db108942615fa8f633c6a27a5f2e2ab95a06fb580738175f739f0332c820b170e223ef" },
                { "gu-IN", "07dac30c43565176e446acfa8797347de10d56f7b08a16168dfcb3fb083dd06a5c0d6e0438832b25bb8c2be62a49717f8c611d36a44f83829520878ff52215f7" },
                { "he", "877eea00369e1eae562d17b7b44a646d52cc696cf53656a4eb988573fe977acdd8635d93d22693e855bf5f6eaf647db56dade4ed8c5f4ffbec0ea92dab4943f1" },
                { "hi-IN", "38666e4de310e0f8280be6f58f8d1ad9734b8a718ef916009518e9ad2b7bd7874ce3708ef844cbddd04018e06f37b8788b177da480ce34e1e25f58924f2d1c86" },
                { "hr", "a46ace9cdcef586d254eaeb3f2e7097d26f6f2868720dcde640f073e5697a170d12078cdfa0f550ac63ba803fea3f557992ba899c770a08f2e6fa4f31a7a16a8" },
                { "hsb", "dd92fc5d3bb8ee5dd402fddcde797d39d750f1cca5659b4de85ec8a82bae545d59ffb75fcc940f89fbc81f85aef02562d78eb4ce392670d7e193b18ee140f60d" },
                { "hu", "8d5f69933d342ff6821719b9fa6ee340c818743db60217c77b4cb8ef4517e28ed230b32de6041e7f62bcbb3f056f8d31e190cc4e98ca25b6ad6e173431a5804f" },
                { "hy-AM", "de0afe4e45fb3d5f7227d5574a92a2ab755de03baf086901259b2256321793aef66becbbcd791a01a7c083feefa71c2aadb0833581bb31743dfd7ee78de136a0" },
                { "ia", "c9943444ed30c1c675d4cc397e1515d752d95c885655bdd93c2c496ab2b9eb52e8e5a87ef07e8b38ded68fc3592807397c04fd085e4a7c4a7b6a94ec4a3a9dc3" },
                { "id", "2caf10871505f70a53f1cf5bab5723bd22976a9b55cb85fc7340c7c2304231960fc54824d457469533b0fa9c9d7067740355e6c81eeac98845e836ef568b6025" },
                { "is", "65b5027744d29c2dea731e53088cbe9756f0f0f84481d95e02f0cf5323fbb5a89a434e026d57ff9b3c50000e6e6be7cebaca08ae62f09728930bf5c647c8e155" },
                { "it", "ea0d6239ec284be47f95ef41623c422eb1dfd2c6a27ce96c7b1e873426bfa767491564b10a9b24553e23a6c55730940edec91d1938294244fd5d7af6a60bd8b9" },
                { "ja", "f640ce2b5024ec91a539246f0b09868a50c1794afe2c9a5aede66b1b9b5f667b2617e7059f8ad0e578c9a62f2b85151258c15b418c6e212877cb0ffc488b44ae" },
                { "ka", "0bdd0979bd2ee3d1b9a7804be89c8070586067c9baac23f53360776a214a1eb90b3f651ae6d48f3158a35af8cecb3e62eb8bfc3134d9226572d183ada48205c3" },
                { "kab", "2d3ee62ad87845928428529bed7faf99f75ed5a8dbe4fa8ab5d5afe755eb79d01dcf3fe526773e616fc45f495bc9ec9fefb343f3b71a557e6e714aec5ff10cd8" },
                { "kk", "8307747d6794b20267d566526d39e8791410a8f224fede5fa668614a273170630cc87b6c9f5012e179eea9f76db0942be4be83555bec14684f7eef942e441bbd" },
                { "km", "7215b9198c7e7bdd4aff2e78c81626eab3f75f8000eb6b350e9c37c4555a6a4f69fd7aa9165e9fab1c19755592ccb5e584d8d473af80fe7d8a6133aefa8a3059" },
                { "kn", "5983851adc173dfbf137d564998ff572017cd0eac5fa5b2d0a9f876f788d9e2f62198503d8cbe04e8895aa2d93e5e710af36b4ec3f2a77965c3ba0651d339424" },
                { "ko", "a47e43d415ecba21370a67de8fddb1ad09b8909df8ca43e141fd6235c00b5246ceaf06efa628b7db23a5c9e6e68e6c3fc7fc2fdd1d1b1fd919a753b1ec19533b" },
                { "lij", "31dddc7af2b1409286c2493580bc2bdafe7b8648bf028fe5419a17109f0297a871cf00b9d95c3a5027961d98c2b2ae71e05276107d005c88b17138712355f849" },
                { "lt", "058779af09bc95954604f33f5d27fc44d2c16a9df61b309a5ba495b06d17f01fa5d1e499bc6067fe65aaf6464fa8ca9f29649d3f1f37a9cf3cbcfe6d54a752d9" },
                { "lv", "909f83f46f00c5403e0608f67093429d297e860758d5e981864d21bf4202260a4f93b50f64bddb6f8d07f74d58fe755b07d2dd555d85191df15a1aa1c02f4368" },
                { "mk", "52a29ba4a016ac4a76bea2b3b035635e9b57961eb90651ea8760fffdc9099e235a1e361b0bb684677fb3f2717100d11b6a88fe683920485fc4195b61fea6198b" },
                { "mr", "da4fb7ae6cb370ec4dc4e855f5f507ee7b46e2e5bb8e8f5310764d98849e940a55a226a633598c93f26bde92864d563cb364c46b24e98277fa10b2b55c8fd7d1" },
                { "ms", "5dbe1fe15c30e6532a7c4f5b4151a36124449ff3de013f5ea35ff3d2262adb4d1d1ea428f21cec014214b8c125f21b6c559070a06c1b8da4a1eeb51142767482" },
                { "my", "a000d973fa0bdc9a55f6400a8fee4936b836fd431fdaf4931ca72cae148c750484dc6415a1bfc1a8acec6db56041fee98e3bf2b34ac18ee8f4f0fdab7f62cb28" },
                { "nb-NO", "6efe7579ed370f2f974235a6117a09b243cc3d8acef1c2c1503e9aae4e0f58a319a1c592b5e374258a12f10b59a426a9df051fbdbc9363c63957d2d50f7b8ae0" },
                { "ne-NP", "93b6ee00a0f9b04d2431dfaa940baa3b33e69a1316f9c55e63ad27c8299985df7ebdabcfe62c459a89efe5a17c32d87a04b3b51d76200c3e25fa89b6239906d6" },
                { "nl", "aedfbe9cfcc49717a3c35c76ae7404f650586073b8eb2f590a603ec3c61228511089ad10a9ffefdea1caddfa5a29a7af29935f01af8169d37878c33e49fc5939" },
                { "nn-NO", "3e627b0657208af94166bd5ad070d32c4daab476b79acfa44a6fc5b2f32f23d78e30ad26e08859b3ef52fbadf15051164fe43e198c2def2390d5bf01e2e534aa" },
                { "oc", "6488b6a8e6dca3fade52e982f6f382beb57f3e31fa666c1c0ba5224c05b709f0e7573284b71dcc3bbca0f61d4b551e845326396e9bdba467b3639b52f8f71b6f" },
                { "pa-IN", "5c7862b0bd1e8f900803523df470fef76c2fa49bdcef4a61f3263d97c5ee8b68b0698a12a0608255d1b7cb04cf5d387f09bba71c3ae95622a41a64d24c556014" },
                { "pl", "bcb7afb88af7c39b59a36838fa71614d522b0f27cb76f72e6323cf1a28339a3446c49a8da94679196ac204a15d68852385b9c9557b5d8d46a38fecc1160ee6f2" },
                { "pt-BR", "32e6a2ed315cbc3ee33b14fec4176d18489b47ef8b5b354527ed5fad51bf7d0383e2fe465fe87220fef007b4bb7df6a6c9c5c8712b3ea0333ba1ea631829ea61" },
                { "pt-PT", "f8ccfb2530c7d8eac60e2c0e8b7d0e00efe254364e55d733e3782d2270dceaa28cf894e8e474c42bee16adff20ee428898914258356ea3f95fb49f57a78b87c9" },
                { "rm", "3f9ab6ff848f2c89111d1ca9f50c6561e1eda8d50292b8544c5268b45ba9760d45b4586e443b498dca627e0c8ffbef0af4cd935502f3b14a1b58555d4dfa744b" },
                { "ro", "5d70b8369ca675de178ea10083ece5a7ea4fe547834fc89f1c30c7f36f3bd1e62fcddcf3f7c88ddca60a0654f487483ea4f6811b4345d2dbf6feba7b2d560698" },
                { "ru", "b07b9bf397adbda8d56e7152fa33508a76b3b9ac9395e05ea79022a5b651b60e1b97ab2726e299a61b370eb5a33ae5d12dcc91e09ae295914dabfab966bc8637" },
                { "sat", "7815ddfdcf0c252eafc33157011e78a20b194b8d89fda70456857ee5cc55afa2fe3e7c374e9c52f44e3f0c0de62e6e83031a92ffed9cfb34763311593ad1b80a" },
                { "sc", "8d484b0324efc169d5d70eb72ce4421f38b84cd1bd051deea70cf6441654aa8863b3b577a6e3d8c3134d69a8662242073645f0a2d920bd20352c3b12e4c714de" },
                { "sco", "f7c6d9c854b6778e82b55b968521e791333b260a94fab29cad0c3bd91fb31b041da4f78d4506b7dd1fc26eb15b974b19fa72cb9cb6739e755f4cdf0e9f71fe0b" },
                { "si", "fee1fb63b357d34e7e3efd122d8817a002e2f6600d51a8700bd4013858dc2a77c9d1fb3da91fe523c803446d3c4d2e78e492e457f591654bbe256782ed4dd504" },
                { "sk", "76fcc8fb55c3c99233dbe615d346f7300216e7764af96155297faa0765c42f543af4f30a4d44def13f00e5e1031f5abac3e5d4f9a2ce62853872d0be7bac148b" },
                { "skr", "699f1c9c2615e8d0ddf1fd56d3e2a1f6c5988482430e05d0aee2474dffec66fe3cf528a6634329c9c8799df9c98357dce98cfc6ce137dde6baaefc88ea68bd2d" },
                { "sl", "ad9646585d801cd033603351ecd62fc19b9a05af6ca55a2905eacb3a200e77c58b66e255a0733e64a0add5ec01f63e0e878226ced5b088e474c1f3a10c6fdecc" },
                { "son", "352cb894c130bf31be727b963cbce20fb37ee1812ede1dbc7db8ea4cd5cc8bd44bac2812a25ee05e31d3ebaf9b69d191fa03c51104edc648666b41a03d4452f0" },
                { "sq", "ce0490dceccb08d7d5162c48d1aed8dd0c018150bcb0e57fb66a5b2e8122dbcec9ef3f71fb194622873c11fc8e8bf53dfd1a509fa1074b22f6499e2f70834152" },
                { "sr", "f9fac9da6510f7c95214c96bd4fd19f0d7780e0f0090ff20add929ff852a884be703412ae311d425185907026d000e150a03b530388eaa8aa27c3c4f643fe349" },
                { "sv-SE", "fbd49e3c200b761e00dbf98f2a483c21ad1e7a63a79da1f42a35212fe455d7426d3a910f6c946c93a4e3e91e916b28c978905a1fc162b696f7566786a408643f" },
                { "szl", "39fd18a8fa807df8b3d3c8a32a5fb07df936175fdf0b70faeaa564ad667f6bd152dcae40a8c650dd9354666b1af6fb408f7070886b8b11580d799633adfea2a4" },
                { "ta", "d3fecb52c243be34b477d1b19e9c70b790281a9b735aa36178134b9686f4d38ed8f593e7d46ba176bc8a5932c1a9f221fde71f1cab8cd5edb66575b9d4ba36d8" },
                { "te", "30f6a4dbb4c48486ea5f9af8f20ba0fe4e2eaa128936e958772dd890f856884b82550ae1422b8e06916ad2bbaadc712fd9c2daa16e6657cbc1eaf188aa9c86d5" },
                { "tg", "c982a9fb74a5f48aca55c4049b56fb2e5155d1adfd5009155c206ee651b254ca8b3fed274f25bd7921baeffa98aa77f55cafcec01c2245968aa2706cae1fc54a" },
                { "th", "d0641cfb878ce4cb2197e833ba8683a3bf4ed248b9d207df3c218ee8f3a32d608090c2ac2bff3a78575a81d5bc739c322e4d40d09a43b0c337b0ba27e526a55e" },
                { "tl", "61886eb107baf661bb0f8199c0b0ef302b85b930dd1d4541dfdc11c597fc739dae781aa449a257702b89787c0c971ab62fb5710dde90c82c43b0554aeafa214e" },
                { "tr", "c0605dcfce3f3cee07130cab6a0e7dbf00bbb9f63dbce12513d474848704e28fd1d14ea5ac0b3c8793142a5ccf5863ba6feff19f6525a3feb829882033b6d66a" },
                { "trs", "8ace8db3695c6210918fcec2d435da06ffccb1f2e4bbbf31b8b5cb603c073253cc423ad6f879c7003907c90cf4199443af75741e3ac9ba401917c0bb11876372" },
                { "uk", "5c34dc488ba253005ba03c6826d1686313fd39e3c0f33fd3e6ffe8b17d1a7d97e5c8749d427727dc45542adf4f7f05702ce8301878a451024c8f4206e2e7ed94" },
                { "ur", "18a0aa6cd555c2c7f1a0fb0e1a812f448d58258088360f2643d7a2ee93c0aae3c0fdbe4d2be1e8b6b51ad180121974f198508f781c94d80d20230f5f804267f2" },
                { "uz", "3e96b2b10ca96b52b317917b3e60e90fdc4207ce44cbd394be30e2e37d5f9f35a9dff7482ebe7c920fb5eaebf82631d78cddc5442bd173c553adbb4db1fae478" },
                { "vi", "ba29d196b22e9dfefd10c9d4369797b66ddbc9934d6c990869d14040337b3ff6a7f6fb127a42146f9c546c7556f9fdbb7253ae254619057031cc454fb4879542" },
                { "xh", "7b87fb652f16e8b8aaa4046e049f5a7f4d8e51db12454fcb29329727ea7ceba7e575dfc4b644b9cbb5b24d08fb1b5aa340c7231c27a71c26b5c0c4971de302ae" },
                { "zh-CN", "a1680541f1a1932a09f337d0612a8f6ed1298ebbb1467abf48a00ffac753480565461d949f91a426f8221fc90dc7c37527f955865eda05d4d07756dfa6adaace" },
                { "zh-TW", "4dab37eb29f338cf9cc9144a7b560d3f9bae53691c59d11272e2162620290134edeec7d9449e58aaa2645e0205e8b7d9906574a7bb598ff5312733c87f60297b" }
            };
        }


        /// <summary>
        /// Gets a dictionary with the known checksums for the installers (key: language, value: checksum).
        /// </summary>
        /// <returns>Returns a dictionary where keys are the language codes and values are the associated checksums.</returns>
        private static Dictionary<string, string> knownChecksums64Bit()
        {
            // These are the checksums for Windows 64-bit installers from
            // https://ftp.mozilla.org/pub/devedition/releases/163.0b4/SHA512SUMS
            return new Dictionary<string, string>(102)
            {
                { "ach", "1eb1719a290fc2ca2a5ef441c192e56f51c1e90db2c6650486bbc42854ea0a3f546c284808975bc262cb8e86b928fc0b831b9851c84451e5a2a4cd600d67f186" },
                { "af", "4da20caeeb1492512324660ec1de8f29b1df0d7e2cbaffdcd31d083c63fadc82c1db1dd481d268c5ba8c605e934af092715bb2760d35d4409cb72821186a2125" },
                { "an", "8d1425838abb65a56a627ba5c8bea7219c59786c550ef8161806ff93df4092852b2bb37b5a22ace78ff0d22f6c9bb05370052e3775b5e06eac4c13b38ee8bf49" },
                { "ar", "e6214b74c2094cdbf432a146cf48bb7faf929d94daa86d1503247f7ccb3da49ea6ff6a1119b5a34f7778fdfc62b50016485761d0811c1ad03bda835af70eb3bf" },
                { "ast", "1de86c178887b7ddafd5303696aa445da1a0ebf3636311c73175e137da97b1a85a64f03383db2abaed90d3a53496448a09103c0059ce610f08f4edb2e10dcafa" },
                { "az", "7b19da3c8b5171d5a068538d162f770f7de69d6153123a8f3d79f7621289885a29bd5b9ac95b80a551729d8de163dc26b2bbda31532ff0980b602889895976fb" },
                { "be", "adc4f0dd216fad19941bec36c92ab9f990373f564ede374f5a34d728494a3aba0d9494f660bb5dcbce0d2cebf0479f30a612330590a5ac7eea5b19a300500dfd" },
                { "bg", "6f645a9014ea62e4a890990bec115fd951a4489686e3b06e71044ac676d51189df4ee791bdd8d8dcc9ca45fc8c852fb8dcb04852449d963cfae582dd865b84e7" },
                { "bn", "acbfd149c3ac6cf47203a19131b9bb3533805fab65f9a2d33a2c3042bdc23d53682b9aa302aeef640798d25e73c328d855cf6535608015f49e5d11ba2dd83842" },
                { "br", "b3f3cf42d4f85357689597525e223f8eb1a347f61ced61415d52de43d785343c9afac3becd66bd58cabeea55c1df04cea2c5046681e16f0263654f2de7a12d46" },
                { "bs", "cef77432bab11a85910938a9e743edb16a06a927ff818ef4233944bab748730fb4c345449c4185bd910ad68df2379a0e5d18d7d63ce27eeb09014eab78932033" },
                { "ca", "9267f87300ec63013f4e132a6a02f5815a00c0440c40bc7398dcb0fc6a4f03796adca0b91f6dbdfe52d84b9c80292f8274d6e714ea2f40a4ce19dbd830f46fc3" },
                { "cak", "6e1cf83a07053454a9b5ed622071dc0acdec2a41354edc6982febd4204a9ce016c0253038f8a1edb9874eec70aa830198d2b5b0b10851fbf8d2cc0eb4a5eaca0" },
                { "cs", "5d0e153a2147c48838b9b0ed10dfe09f7f3a016037c2c80474cab2c366a4a787e27a7a08aa025abbb901e21a122e5c339e4e0878fe45733dcbaae6342114d6f0" },
                { "cy", "6e1cb0136f7488f87a3f70df865e2af1157709524716cc12ee2e59cf6bcb7c6e4ecd627227599a9ec263a7eb9f1ef4db24aa7fb146183d7647e72f8215a940af" },
                { "da", "5f173524e9341be710a5ace9b90451c585683cb8c3436a2d60546802588940dc7ac2d00d6ab3c3cf67bd64c4388a1ca611e3ae6758ddc65b18512edb82404f80" },
                { "de", "78d030a08a811dd616cf18826732caafa70957132541a278d64a6eb7e4b64801da2eb83892b62fe1acc26b28d266ea808d309fc31fb5677da518dde9874c91a1" },
                { "dsb", "b0fe68a843af91b21407c26ccb5de018e4c77c3deaf958ea7ec714a17a1838adf4141e612b58c50d82b2aa21b6562a08632076afde81a49ce10422919063bbde" },
                { "el", "70e825e84fcfcf9e1fd6265dfe4f108b603833e9776a8ed3c74424b8b4f9f2ef842f43d6aa6b7be9331d2e8e3c8390fad06757782c5d143f8a1418a956c86a9d" },
                { "en-CA", "8dbd40c827e2e1e1f05b8191d563d7600fb8bc54f6b932220401b8f361c6de9e0f0bd4333c25921ce1b3d966d6b943a2276fa634993794016fef0a72245ed59c" },
                { "en-GB", "9599de8dee3a97876ddae81c19ffa77dedb957505dcd58f001fba39ca7cb8019bde9cc8697533543ba4fae19f26072eedb157ebde74770597f4f0b753d6ad028" },
                { "en-US", "9780ea5ae6ccdf6947783cdbd0324aeb70b29c926e14c1b169e90e3fe8f2f4428308d57187b1c0f533b6099ccd3feb333f102c75b5234657f4ac30f21a1ad713" },
                { "eo", "8caaa1b87253fddfcffa9c2182277a9b04ad483e4621ab51ff2e33ed073c134c4795ad54fe7645b2cbee91b574c6f32b7d2f7e037fb93b38354ad08863ff8f07" },
                { "es-AR", "cb7ffbf0fca8543bd5187241c57ea96a4c35c6390330fe37b8e0c78a969b245c1e73e6a1c6f645010db0f7606a2d2803e0190e4b632c902db0b24d314eaa8231" },
                { "es-CL", "735b2fdd08727312d7db8f0beace8ac590ed4d19c5efac03df89cb898ce40c9c6a8fa5ff5660076f06039d8aaa2d24392a3360e24a743fb0ee969bab94108bc6" },
                { "es-ES", "1cdf515dc0dd20befe79d7faa8d755a52b7cf31b9b44d782331579a736ca0f0980b33733ff7c38fff46929ae2c9622c4d105b9c7f76d08a6c2567ae43c726331" },
                { "es-MX", "141aae8ddf475fb78069fd92bbc46681c1d494d1c5c379b9b01423aded5b8456cfc68b11b314893b8456c6ac6171bdc60a6dcf9c8eacd0784a88bae5ffa27f38" },
                { "et", "d2ecd5a7e601192bc6ba5d0c820253083661e45f6ef86e796deb71a03c2a80cb9201897765f4902af609dc25db1d7eb8321f144b2360d45d850fe16d0e90e1e0" },
                { "eu", "e94c8ff5b478dead97ab582d97781db86814753d93c44bb71caca89c59f2668e5e334535569939eda9952014c6868063bdaefa48a0d3f30b5314b1ec4d8d5c6f" },
                { "fa", "45b8dcc321b2146aa6a54984d47d08a5dcb5b2f7ccfba20f2ad7c0a596b4f39f885c70a7acd76d45a8eeca5460a40080319ce8836eaf77da673ff723f382d5a0" },
                { "ff", "399fd853d7546c548b859ced01c9f7708e8e523758cafc16fe6f6db2a8eb4166bc7b1c4106f1434b6d91c1b799d2a61a722bc49230c8312055b2b25557f049d0" },
                { "fi", "d6c50951c414a632b08a9d2db938157b9acf2de4f825152d55279de6d85829eff9a4f4ad37cac741ad21ec140c36edd1786c2132de1a4a33f9262ad2b866bdbb" },
                { "fr", "a44ddb00eb87634501a25dd2114d9caa776181966eab8e9b7367ad72dedd146c2ef0637c995eaa4a1f36cfff3f738d4e5e8e3cd2918e1715845f32e5ddd7b376" },
                { "fur", "0bf8c65db2dc0f86e8b2878ca3f79dfbf82f8170677fbbc23ed98f0ee07b7d1cf64004146d92eb19b48355e32a9a214eca1490a5ae2baa12015acb42c6124b71" },
                { "fy-NL", "b2c30a2ad30abed2735c84441f58eba15fce19366373cea16cdad854c3eaa51cbda1cbdcff6dac9ed22521dcf8499a44df82ec44f354196b7c8847541fb4b31f" },
                { "ga-IE", "1ce1516c15565adef5db7f149efff6b56bdf869e3397ecac5cf0fa7905865dc0b52f7e3b12ccc89d1a68fcec83fbce953b020527ac1697ce8d7e5db598061dc4" },
                { "gd", "497bf1613f181cb046552f01baca957539dc808c150526d5275ce234bee128f935a1b01d3505ab4b46053cead27c83f097b8e1c5fb4465015a6e7b07739dc224" },
                { "gl", "fe59a674ec26138f24166bcf394bb15825f5aa85d1ecf7102265f9234b0c654caca07c144b5cbb6253ee8379091ac86e42ea4b75f65552d64d0273a6a3776045" },
                { "gn", "d2d69f092a57d7ccd00a15082d5d45c32ba88beed366ba2887d5452ff48d1e91d4460eb16bc1a8ae49e7a818aa6be3735a571f7c4bce8d128409e5df862d8e1b" },
                { "gu-IN", "66026e27f5906e733bf9a6ea45c65199cd78440a8145e8194c00006150a978c02bff39cf5d5972bb5a91874cf9319443d234b8aeab3e14c59efd922d670f0410" },
                { "he", "99bf0cdbe2398c384b15a47cf46c88ca9ddd1aa3c38aeb9668bd24a436f2d44a95249eb7d0f0848f27c9ffd1f5d834832020dc85ea9d522b02a044289dc2c794" },
                { "hi-IN", "014236f9249922d75be565df1e54a015cdd22600c26bc2ee4be05d680b6342236d6d632b4bdc7aa1baecbdbcd075d5910f6d61ef90321b7d83b95ac7e433bd0d" },
                { "hr", "cf19078e04758abfcb6d28fdeae54943dc78f104313339cd7ea532f4ef7e8a899f0a34029fd219c1ce1b7cf5be883184ed6590a44bd062970eceee83151f18e2" },
                { "hsb", "e36fae8bf25b0857d4445f0b4b612bbeeb265b6bd0171c3a7d7a645eff54c69935bcdc6084446223b5f7f578c30ec8fb22a92578efe0c690d5df2b1020498897" },
                { "hu", "072076100875bbdee67d4be196607d5d17cd98eb1e965beb5cac8533cd39928dfaad2845635fab4fea5e7c1b9ddc407110dee7cc7d0c2f3f4adfdb08cde8917a" },
                { "hy-AM", "9d4e7b2e3e7bfe72fdba9cb7949190ba09615d06a5766aebeeccd16d5ffd55cf5e264fe7e5b266fbf709b9b959c95a5ea1a0233d6cb4c1c032cd0575a9896f5f" },
                { "ia", "5b9ee4e6adbc92b34db9710c09551ef14f1e5b5fe9af8b6ed602fd2428f50b46a5ff6d145dadafca0b99c4af081c44d51b3f79daf2ece9996322dc61eac4da63" },
                { "id", "8dea6e14dd605250d29617036e5797705dab168af6d57a60c3c42d8ac12fd9af8d194cd5c8d1b92af3f98400f90d123e763671fb5f7a98155a77bb219a5ed2d2" },
                { "is", "5a17939dd8a284561cb42a462e22e9c751323842814861e88e9d4caed5386ae7e85b4a301ae371b6ac57b63d26ded34ea06aa88ad935be3f142b83d69e6faa9b" },
                { "it", "da98495984e91f11ef9884a31ea2089d0b9f7ab6d6da9637d3b5d5137be2a3f9756895b4575705b6579b94a4e4a0140a1a5c522962218f763e76b85caafe027c" },
                { "ja", "f1315cfa289567b08ca3082f33f5e412449c3f088b3dc0211298d60e58b36be88b8101ba6ce74e8898fd6a29f8430831471631a18de21334db4c14b0b71f7d59" },
                { "ka", "845e4277f13e8bb8582d324b482c8acb21efd35d2c0a0200ad11a4331edd67122a576498d4029295e57e9ae610b712f9e4b0039016ea326050841fcaf3142e00" },
                { "kab", "7c30a2f637f8879807a88b83819bb2d27f54b1e14718cec09a32e53438de8f954b9d56ac529475f118b8d3eec6a66b2335aaf18bb2967da84b302b7b79ceec1a" },
                { "kk", "53418969d91b97d046deb90a938fd096697938f5283c7c0a68df8c6e5a417538e6bdf40a9e6b69ebfbe2226c985831c51e43ee31908bd57f999e7995c7f25325" },
                { "km", "6f0950f4f1610b3826a254e46d3291766dcbc2ca51263ca91e4a4fe8b1fea7fd1c42f9c4bf6f19701cb331e3adf62fd2bd9ec18c2cc685968985de6439eecdd4" },
                { "kn", "948ec024e6b29be303977a9411f23ef3e74bd55fae798b7a8a9987c885248b127c0d3d1604cc6a8e2527320ed420c21181acb46865736073d986c133003a5acf" },
                { "ko", "9d8e454f11d5c0aca934356ac69f4c18b54941386886f41f9e7ddfbe1a44f759b9805501e00ed415ccbc1432088045dd7e8838f43c266eefc55e916334fde91f" },
                { "lij", "90898174244294a1b2c3122e7773c61fbae44a80e5f10692a1af1a90cc0f4ca050cce2cc1e92e9ebe8bcdb6bef4d8af4b90c40d8eec4b0688fe90fce0f37b96a" },
                { "lt", "038d2e160d8f282718e5346794e1297e501564025e21ef588ba1301c2259909088f1ce0f6de5cc15ec72a86c4dd59b3adcd7935aaee6d2d4bb0964cb5502e393" },
                { "lv", "c6bf91284719b40c6bc9d39d05bd71af32f1a392f3e0335335abf0d77cf7c9357aba749ee2c193d91e0a54c572fcbbe43918fbe1ee1249c0a93f246765b53cbd" },
                { "mk", "1318f2eb638dc02171df2bd6db9a78afbcdca9b868dd7ee40f64b497fb0c69b219cc859a9e79dd63be0c2b4162a1596121676a74cacedb292e79b34c4015dc44" },
                { "mr", "8ff9602687a84442a0e7c401e58297aaf390f12c5821d3be775b601d07e9def6f486f87837948c0333601d8c78300765872eae8b8a365212807d044138f3a115" },
                { "ms", "0f563160816bdac5a8ca919bbcd1e87d0d5755fd031555ef4dbf94c2cd6e4b7a57b413954470019f96cdf219c8c3f8b9411ceaa77e1bcbde53dadc8e39599f5a" },
                { "my", "d4430e098cfb059208225fccc52da42fd056c56e6f31fa92f2cc3716cb877a3da715bcefdba3616a8ed3f1b02d01004d3def7a5c24af510cd55942131cfcf2bd" },
                { "nb-NO", "d32c69cbc5e1ba4ef18487f34f76c0de32eb2fd3e605b38712491df3f7918ab8b865913b5fc1a45707b1192ae082cf23390097fb5bf90782b0baac39a02c39fa" },
                { "ne-NP", "85c1f97fd35e20143d61366f0bce4ea666dd41590f99d1902b85f37f08870daa24d298d0bb9cf5668291f95e42bf886db922d7892efc4fe93033388895ff6612" },
                { "nl", "9e45212a077594a886c01a1e3bf81268485f2c51ef253d7f7c5a80ecbedfb7b61ca8f96af6f59e14cc68a8d9fc19fed2ba94f479acb5db7c80fc47aac69cdff1" },
                { "nn-NO", "bd8d47b1f9dad8d432dce0dbd104795b0ae015c9492415b42fa64f3d7b9800e560d123bb9e2e299957ca0af35b7b5944ab7b455e748592e5f9ada50f7b8725d1" },
                { "oc", "e094ea09c0135e504516f5646d7d62e979d3f9fd8d15b22af3d5cd1d42b282fd2bde2ba1c1d1e3f594c6d761686e933805caedb660c0a9a30dfde86cf193deec" },
                { "pa-IN", "b2ca3dcdc370ce931e26a5c5d97e1ea1307b3065dfd30a7866795c8ba4a3ab09ea31307728a453e9ae5256f0134139f03e9e02319de89bb4fb08e052886d1fa0" },
                { "pl", "4d5d121f21ea26ecc48e2b1485bcdaf721a076ba4b4e9fbfd16d08df87ea01015867612713f5348bd45f786a84bc66e40d06bd2beb2f0c64a3eb915dc22f978e" },
                { "pt-BR", "027fe23dcc40b60b4876226756ab7d3fc628f77dd12de6d8d04429f66e9ac8d75c56299c37e7f94e6ed191e862218eca258a1ecc16025adb9738eaee506ce621" },
                { "pt-PT", "a9b7d00441683b73c74306723d382e088dd2b0dd23ddd2460f9a7203e86de01571bb38c077d53b77b7cd6feeb3cb783e318861c64d5bed4b2d3d63ad8bdde23b" },
                { "rm", "ebee9f7f399c08a258bc4324966c4bdd4d9be9d3b3c92c66531d9c4ada18cba9c6a0c4015fe8bf5015a6007e3d639409b838a011e9d5f761740bfdf3b94b11db" },
                { "ro", "fd6c6f96e8b6af3271a586c57c2cdac2f96da215bc23bc0a1c0ff357b5e5224fc63c3cc19e9267e18f56d9d91dbec82f5fd4ae37ff99fe66c82b8f44806631e6" },
                { "ru", "66ebfd19cb6a4783d02194bb3041b88767d955eb07176819ea04f55eed13bde45e96df5f597b50adf9576da2a7fc16b64fc196f93ad02cc305e1a5f4eff901d1" },
                { "sat", "840cdeb5cdee8689cde928b9e080b96f9a70cc7c448b2ad6ead6abcf8b046197402b8359db6d110d55267f6dbda0728da2a6cb3aa3bc7e49a09f2d9d13e90dc1" },
                { "sc", "bbff6578cf58810409fad64170f12a87b4b2d2477d5c845543c224d93b38c579cb6850735fe6eb4db7af0d6f3c6b71926532e7472437b3ac821566f4bbbb76dd" },
                { "sco", "6d1b862cd981a9c234558d601dfb090b8b0f7d0bb55a975c0d5871cd63d33db17483fa3309e26ebc86000187f83f5aaa3c2b33b84baa00ae64b221766826549b" },
                { "si", "b03f90cf92a994ed533de48cc0fa14b03c2d189636049a6d0b89e557c7a93bfe1d5a714fd8b8b1e484756f7ffe4653aa7b02dfa6ed8a559963ae4f82739fbbfa" },
                { "sk", "0bd0c6747ff5880fc91dc68debb9b5b1e31ed0a1efc076d7311399a226050e35b0fa53af82883a27a0806c0ec161c061cddd1936007ead14a80772d8af675fa6" },
                { "skr", "ade2506c7315c45f196a4f68b801550684c930201bfa666fcbce3aed521c6bf6c4a7fa1a1cabc7dc6ea7e17ee3c672346699452ff9076ff2648e73aa6fff5a94" },
                { "sl", "5b0497a98e1783ea7d7a190230b603b2df0e6564d6418345825e66748624fabcd11a334981f1440acb069dca09ae50eb48699d10fdfb4128f8cda10565857493" },
                { "son", "ea4c6ad51dcae96307597bb037fdea2bf446f6d28c692cee37dc6b042e68d266f9393719583828cf37d993f137286b1cffbdcc514e65bf63a4a4ea162a71dd2f" },
                { "sq", "b08829d132804beaf81ae213198526e57beaa23248fdd31adcbfae8004a6caf975b7bbe87b2e7c82a403a161092c85c4ca11f59c16edaaa177e280be464a5d72" },
                { "sr", "67b6405e638677a18b90363a1b29a92837c6f5f23c7ba9258be413904f3fd225ebba4e4e494e2a7377f04d81c8ddd5d217c3942dededdce4810d0397a3d03d37" },
                { "sv-SE", "f400b1069ee489745219fcd2e72bda36959ea6ce9361209475c4bef43c698dbdaf77bf97a759438c1b2955a49ac71ae3e67bd89ae665d51190b5165ade7fc013" },
                { "szl", "fb137250c43b049efabc8931ba92c5617f9f778760a8a0f5d1cbadf793b9fa1c2118140b990c66aeb33f0ab14a1d3f19fc2f77a6f914d7d59a0b0cc10ecd6812" },
                { "ta", "946e6689a1310a6769a66c64aa72be94c676568be74a0ca88769cd888bbaa3decbaf9065f67eb8b652dbf2961ab9c2403cf244055ce4b69a85dccab0e5b95aec" },
                { "te", "1963f331c012d3d5b73bc69990482b50f2c124ce897787ffa8ca6e4de07e62e592d8a40ce9ee4831632135506d5c7d6dc0e2806829cb152fa7d16381e9722e2c" },
                { "tg", "5e9f8600ecd7de229fdf3bd90d4dc88b9d4f5dd3a1fa621337c5ba9014657bd37d6f96c2959dc11667171c7d85256aab7f90568d7662ec8f684005919bb7d3c5" },
                { "th", "0de39dea8bf5c04ae4371ecc9a524dd7c92643d877635657880855caa99d984ef30543d29de63660c01ddae5b14650ff82197ab4f5fbe5b1c3f1d816c116306f" },
                { "tl", "31328905e358f51d7797de86ea915b37dd5052b610a8c2726d726a0053a8e4f3f90b575955a9d9c61d58d75f08ed54d8c95d0d3cad4b0e9f6ac4c2a307e82eac" },
                { "tr", "234affbeabbf23de5dbc0b2231ad7b9bde6ee4880067d289f9715d51bafc40a45c6cf0a4305c83bfbf11ccad0f9f52016b362a5ae490f4aacd9815cadeb15f5a" },
                { "trs", "d88a250bee2dc334a54583b82cc3ad5512da2fd53491e11329b6a28b816abb293f8b48d11bcfc6d2a0ebeaafdd12d8938a151912a0b2efaa5a4b75b0cf5e73e6" },
                { "uk", "0261da717552929b004003114cd60d796e42c7eec509574dd4d975186f288e753504b16b3aecb9ab87036a19e8af49ba233db2898ed197a2953ea08d946c23a1" },
                { "ur", "32c4ceefdefb8e9b43da9dd522c5b26da718f4deebae61637c4cf958707c4580dae898f099b6570643011c6d38ea7973cf2e92c0d532f3a58c1c466a8f1ad6cc" },
                { "uz", "115d461a765d9ae76ed8c9c5ceab933d0ac66783726118923edb0b58755e0417c8ba7737477a218c71d72c6e94eca4b6b0d5b06ae0fa835373ed8bb06070afe2" },
                { "vi", "bd85bd1f5f81eb4ed36ed099c6427822ad0e0419246ff7863ae43ea97e0d830a8e97a19debb23f848f3c2f3413d3c3e132c9220d65291da4353a1d900d9f9163" },
                { "xh", "09b670f55918a8250235d72486f6de5c09eb2644564c39007e7fc162ac28fee89ee3884bee693f7d28f3e4d7b69270afe64173896a7241456486ad85601371cb" },
                { "zh-CN", "346e581086fab98e2e5e874387c553dfdafe7866f467d8be42d7c277e0219aa2bfa3b8f81415a4669f150ad8f6eac65894d1a3f21538308e844c8e3a4341e0ea" },
                { "zh-TW", "7cbca369de8e136d40d9caaab67774bab8fd05edc2b3c69a3af2a5c9dd039eb6ce337973a6d270bfba26bcf4d32e59060bb2e05fa5608f10cb994d75b2f8d44c" }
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
