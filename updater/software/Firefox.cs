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
            // https://ftp.mozilla.org/pub/firefox/releases/162.0/SHA512SUMS
            return new Dictionary<string, string>(102)
            {
                { "ach", "cf0e57d4ede0c4ed8935070783de94a3569c755c3519a9fa84cb59334239bdc1bef17a648b7cddccbbf755fca7d91d23738043f34fa73c470d77189f4df1a36c" },
                { "af", "dd7d6fc3c5abd6df44ea629e6bdd86d9e2d051ff6d652ba004f3d6918793e43e77a96b01c78c7254445283d7be4ad63d606e6c64e1d6fd0e46564a01ceeba225" },
                { "an", "883244d4144d38f4052df05b6edbbad0340e921438c0cee25206c102a9c7bda262e54cb5557024fdd82ac4f2feaa8410e36c5002e659027e20714cd5b5f72346" },
                { "ar", "6727daf92baafdf4c2a9c219c7e0b12ead8316243e2dbd4393fdc1f28e6c689f5c79895430c5c60b66feaedc779cf0025e04080b46675c03b9c738385e01577f" },
                { "ast", "90a3c8460e3247913755e9f6b162b19995ed0e782461369f7699a03a5a1a36867a04392159c8408aa8f54a0cb70c58c9afd04d426a11828f23c0daface598c2f" },
                { "az", "e2ef7680f7c4ae3388745b2e8496ba86fdb4a5a9bedc927ba19c11e41ced032fa8107b6d241f98765e25164c08c4ad68970485e23130b56cf2ed74db4925dd7d" },
                { "be", "54484d459ca60c61a460999051256a36064865eca96c155ade18ecd4a555239e39e4824b0436285be92d06efd95b83f6e4c1b521fbed671da75d8abb1406eccf" },
                { "bg", "a769db3477e95c4042afcdb09d17acf9884a2f0dcd4cd2a3ec5c65fcf08c99679396cd97286dedd519207c41a3fe8cad3b4fdc9f3bdd24303bd566cf104f2e0c" },
                { "bn", "92f86a73b21a46d6c2653fc1341e66afd248f31dccf6c377f35da9bfe1c6b8ac80443d05bf87d31d7799b3ad837e5399de385156a680f576a2df706aa9325161" },
                { "br", "18848c53e2a4f1afdb4b88757aaf933de3fab1c8238467ca79cc36499bba4e3a131525c8a08df5f94e312a2a9fc24c531fbfe2b887dcc760d3e0b2dc6f3d3ce2" },
                { "bs", "fa99afeea6682399773f52f564309ab632a404616673802d88e2a3e3854ac2fc85352a9ac8aabcbf2b63d9ce1936b7ca5686cc3a0be090b1ebee4451cea15f79" },
                { "ca", "1bee0d56b4b73284fc85bc96805044411d052b90f05012a9aee6719f4c21677ee4875ffb58f8e44178e29b754750d8c05c454ed1df2815eb0cd8bdd70802bd0c" },
                { "cak", "27c04d80f36e727f95997b33174bc835380edca3d3d6a75cbed54448a06a1d2144ba7b05464f20988ed1c913b72a4680db07c5184d643ee8fd1600baa612225e" },
                { "cs", "6bf4e670482f5a4ee92a9e85e5e90a34f2c1c0e71aa681fd485b091e6b285889bfb4a1868ab8bf9530a13d267ccd78642851443d53de7ba79ed9eb98b53a4ec4" },
                { "cy", "b090d9e54a46acaec46b49912adf86ff2b05859ab712ca820a9240fce89d2c03116371e57748a8f2dd37b0eff3fbfcee11189565c8a4cb0ca4eb93b3d454ab98" },
                { "da", "aabd7625fab838874a1b733c2654021d904b3498e7e69acd7ebc8a453434170c09bb87efd1d46a329c0c537225986e1e12b1779483f1d7403d288cadbbe3a9b0" },
                { "de", "b0daf10ed53f822615da360f43955d67b20a49ad67e67d3c01e2d1955a463eb7dc38964b496709a25b612a4fcc35722209176f22d7d10c8840b91f6ae21a4c61" },
                { "dsb", "57bb368b9bf44028b106cfa0062ab728f5e2b80784096ca3209d8cd6369d04b3e0076aa8f9acffc63639c16767274abf1ca1789e9487c12ac82ff543bed47f23" },
                { "el", "94a682a3fb86d6951ca36279f78b672452f33424efbe68634ca1d00b76d2568fee39eb4525e5415999b442e1cafe2ad1e1432d9da246c465ff8210bd73761515" },
                { "en-CA", "3b1b55f3b287e2d146d663b8e3c47233464002e9e9c6202d6a95cd49f9b0c3d0e0ec92a720b9c2c9bf7a00c3b9b55341742dba77974461eb482a7360ebb72ffa" },
                { "en-GB", "29b741198922f3e9a41a718616bcd6654610027b7e001ecba383d08b020152b208da7969b3e6bf8620f82fac0ba48ade584b31cf693a3b0976cdda6aa549c9aa" },
                { "en-US", "0ea580141b65479e448ab1bb854bdeaaed01246f301a812f109c10bc60f061cd148b967236ee47ed16d6dbdfb666038bff15934f64f1ad8eaf045f37b6d15719" },
                { "eo", "d3779601f4cd5bb8a01840e5ba7a8859db7f8c7c4d4271cc0af80bc973473df74aa69e3f642a3b2658439a7d66183d12795d6439ef8d410f201f2bbcfa1ec7f7" },
                { "es-AR", "c90896fd2eda831a28e5cfe677fd7ba642910a0ad387fd281f357d57e083e9f010e96b2a9b4a0c22d8639025c960579eaeb9334ab2a8c3f56e74c46df3a13ad4" },
                { "es-CL", "1f237f76ec8b25dabd47a0e2c5ca7e9d3cd3c6ed188846a5f0a9833e15fbe10a6ec49b9ab4e81941d97734cda5690507fc658bd6efc19e5b1990354726194a0c" },
                { "es-ES", "57d9556b79cc05d18bd64c70d66e951fac1c1752252161844df36f6fd62d0635a52697b7000581652431fe701539fd9cd68088c480eeb6026638efc859611b3a" },
                { "es-MX", "0f5a8e2554c3ddde817d7d80f6072ea76639638b7bb15cfc0566a940730fa19c35a42b30f65b177588d0057c3c739381b82f71ab5debe9c7033839290b33280e" },
                { "et", "44b6b9a0c939fb026c638e917176e7b59480f1e18b2a6b12da64a3df4be949ae2bd4f8913a7d35f90cb018f29f311790e59b425c10bd710223a5a2a8a87d5053" },
                { "eu", "857eb6385c2740868ad0ec3e5db1541a3a6e21d0ac8e0bb6e6e5ad778fde130a31d90b5edc584563fe1e551a3fac903c16c1c2f0c230d6ab5e865fc621f838ba" },
                { "fa", "22a1bdc96543c97f3e2ca8a0bfd6af0777c52cbc3f628b1647fb2f6ce97d3d6fe2127e57f732bcddfdafa43354dd1a8ea5f52cdf2d5e7720c00e0e995b375a3c" },
                { "ff", "260968652ae5206996ead7611529b5a3cd2e5f82e839ef16af991cdadeb8f53a7e54093c5234222f5325f910cd79f480f1fd9ccf2ff4e020071bb6f3ecc157b0" },
                { "fi", "1e4bec701bbe145e53054e5ae08e70febf9932928d28b759671255faab258b2924737c75d228282e97657e7e4959dcc1b63769f1a993c324bec1b54b555cde1d" },
                { "fr", "1a8101377d4680516b649d226c1a27557625a76cec6e33a20af05b3085ebb60b2e85c79ee1f28ab5c1a751f42407cc866be76bbf8e047d51e046ca107fb4bfbc" },
                { "fur", "6abc1ecc699460d4da0b0a9bc6cecb5bef9d13b792ae91a2a14fa5550da27f3d6ab29d4c595a96e2c2a1b01d698aa37ab1ca9527da843f6e1b7673db00ad081b" },
                { "fy-NL", "2e44e269ab736e8a796bf30488eb67923187005d80bca270c7cd8648a0f4b211ce6641f1e1625bc521f0c6023e6a9a1c34c0d9785cb8a2bff799c86a389f367d" },
                { "ga-IE", "4299805b24dfab8ee72666afb66143a10fc01729a64095c842b76135f2b40f34ca5eae019b9b520c56a3603963ef41c8a08c4e183edd2f2abd520ee4535ebb2d" },
                { "gd", "8123a9ac13523dacc5000b73644eaacdee3b243940cbc452b79a967b60a015c849fc8f9b3158d47e860e0ab20870008c40feb01213ae6dcecc774ad517bc0742" },
                { "gl", "d8af74014f1cbcd021d7f41483933a87b044880cb135e3303cfdc10b639586f59616e7ce9bbd77116fe9da6921be02176c1622388502d158e3314a80f739da1d" },
                { "gn", "76503dca6fe6f76a56a1c3226baf937d5bbcdeb1580367658d829c706baf21bf7f19d28f575ad4a56d6fdf3baebd76c0013c7e37271e1977a7452ab6b7a16f88" },
                { "gu-IN", "372714396184294b7fdda17035a74ea6b1a6d93d5050543ed2b09f9b1a1ff487ae0b1a8ad3e332ae5cbaf1e982d095a9c07a27b6dfa88231bace8c128505f8d4" },
                { "he", "eaa67b20219605f53721fd3a908620847450942e2b54300c45069b6a16f639c804a4e93e95b424f28570b2dda6152844bd5ec879eaa8c3576011c75a2738288f" },
                { "hi-IN", "8dea2bd4ce030ad039c37da527b22e86c0e7f823066ea00da87af117fb869e4ad43ff479c4bac84b5f81d8f5f800dcc6b41e667b71423e2fa2b4228122f8460d" },
                { "hr", "4a990c20c2c0e1b817361cab4e38d2429c5e9054688bd7b1b1fd4241cb264819d6829694e0e28d4e47d18d0e3df4b098b2a45e61677124bc85827aed4fd5cd0e" },
                { "hsb", "9eae20bf71084855f2952faa078263829aa83d5df7d3d36ba9b6e61584f738bea1e9a8a462b0b40344904d0fd416c6a7b99de25a32c0440d050e207d83468600" },
                { "hu", "5fd1cec1813bb3aa16d9052c564b16c60970dab64377a17be60e4114624debee0ba7976cab360cac74a66afc4d1d7b5df494e6fdef98df15f92001291769622f" },
                { "hy-AM", "d973ec09b36d1a0abeccf45399bda25b824be67a9c45a64f33acee611b817516aae7d6ed64a312594767bd3b60af5166648643807938772a02f1ea866700067a" },
                { "ia", "af401a61ef0131fea4b06e4ea3361487360353e5d0f00473c9a9b6b8030845564b4b60bbf281810c7f2653341ba5c10a78ff7ef23233109a0dff8bbc4c408aec" },
                { "id", "1d8f374bf4eec58a3a397468136a9d5f9dd70c533a6e832118fc15de3c6318faea46422052f27a23811ba312bfb15273189ae7a499bcc9612f5ad2e813c09177" },
                { "is", "5a868c35fca8b2f65242c172a46cd400454527500b992418fb3310c24da7b8172be639644822d532a2a611afd35837c9e8c0591366c97eacafac7632ff69d070" },
                { "it", "8015b951449b0090dcf8eb9d24d19199b23797fb73c79ffdd9a2ef41d9e13ac237f8d588c06ecfae8d71b19e57fa04418975f142b31c32dc94be0866a27d14ef" },
                { "ja", "1d429b3d0dbdf54332ae58cb0916d3db18cfa98a9d278fee33b759f767dde7270c0e7dddda1f2801b6241bf14583dfcf5e11d6d2b5e8ce034c1ffe305f25e5e3" },
                { "ka", "da0a3e39fb36086036543d4d059c569cf206d4ad597a84f527acbe9dcd923cc1e6fde7088b1fe815d7af1328cfa5f3d8c7ce0b6c30275e0e2f3fed3b589f342f" },
                { "kab", "4e4fd30c6f621dc153add7f08b264f10bcd58153d4e9bf668498a658e6834bd426f62f592a220f5912a00ce71ae30c82321378072c436f8dec0411a33a4c7069" },
                { "kk", "2fdc6d1afb7ca5f2c31d472a2e561436da72bd6f5d679e6812dcfdc865595e269b83f57ed39b81a6193bd76a2d0f33c2d3a573c86cd1df82b16532413e28bc5a" },
                { "km", "84b6e3d733da3fb7e74ebd702290c0a754ef740496483f83e0b9acf3487a78055ffce6d4c5a8d8f7979b81ef3e089ef6cfc6f5929514bdc54962de2df2c8d507" },
                { "kn", "2d0b59f925393aa9a781faed2ad73bb9407c1430a96fb45bb81404518369ba68b95be9300e38733b8c0789a678e9e826856e8ec894fe856263e94daf7f2ee2cc" },
                { "ko", "e91791d28a52911f6a9ea34c624c24557447303674a3ded8cbeff64dad961390f03362afd2ee086f35ec2c80efb90335b949a5030fe9ab05ec32d5b6aa6a7d8c" },
                { "lij", "bd3ecd264530ffeab14e1a42f234669dee5296964a0bfea54a20ae2267b810742197f3f5130fd2e21720fbf05a8e09512780a0fec55597d09b8657107398a8ed" },
                { "lt", "b53199d73bae375aa8dfddeca179c2c78cf51cd6ae91050093b60b2053f42393f0431478e844421c816f5fff8e57d187dd70ef5b9c1c302e1296b83477e158a1" },
                { "lv", "dad61894f80be245e5d251e03fb01e820522b0e6272847c62f7452fe3e465ac025c99417bb159c4da3b71dfa233feff237164fe79b49a5b6b6d490087829ffb9" },
                { "mk", "715c53a78a5193b43cd26b6e6e136408b2a6569f2b8d4c6d97f2a17cf0213ea95b13d09bf771664a450dc59daa68925b917828f76e9623a0921f2e23a56210fe" },
                { "mr", "830e4bc88431d693d271a71b2daeee58c0b50a899f32640bd5c9b36f78812627e703290a7acd6343b1d110a405dc1dcd22e7c4669cecbc874e6252fa3377b6dd" },
                { "ms", "18cf0d4ddd9d987cfb5dd598fc05795f1d135a1d4f506012f31d01d936683271f4db18d08448ddd1ff88ff3be573039c0b68e3f5aeb423bc46b81cd7bc3855ee" },
                { "my", "71a71f404896227666094c89d86cf370cc34c1f6a6ae9158e5c7ee55fa44c2eabd3137a1c4e293e9d6973a96eddc2e8ad1039acfa560f525a91ed7953cbdf0ac" },
                { "nb-NO", "31b9ff781ad88ea63afe6b846352677792819b9162c59cc810dd6d9d3e2b8a4a336c381fdf41f2bf7c0eee027592bef4e6e9523e7d22f9ecf6846ba7a091fa69" },
                { "ne-NP", "df5c35fb7fec570c10526dbc2e1493cb0723d4656df832e527149f93273a36852de5c1fc80e572a82803d9f95e32379efc33b06a1b615099d5736d518012c347" },
                { "nl", "e117c5b089a211f2763fc169f9bad641b490d8a3fbed16fd2ab09f8dd4dc663775b9ae82c02a98ff50a8fe74940ff2bdca7e0ee1eb0c7c1ce3ecf4174a530b6f" },
                { "nn-NO", "a490035ab0c76b629b34a7e53f2a95ad4567cd10583697340e999191302c7c6c5a2964d613876a4c0e60eff034f867e3ba6a578a844658e05bf643ef63e4a589" },
                { "oc", "74be0749e8c640b1a1396bb6c2f937883282fc6bbd52cfb1d85316ab94f78285df699f8d089bc1e29e22da45913730dc16cb10d292ba5789e107b740203367f5" },
                { "pa-IN", "8171c437d92959f99577973870189aaa301c2d4ab80357a370d2f9c1f9afa4d6a94cc9ca708e704131a84be8435b5524e0eb20d1b145d6f654d4deb400c56ac9" },
                { "pl", "1a11027884876a6971a586fb8446864416c495729484ab760a5e24893499f734ebeab32152c8c43ffbd7a988ee7438801eae87387a45d340c01ba44e419dafa5" },
                { "pt-BR", "7d4c6da626bc06fa4da300f1db046ff17d97da0b55bd3a58d84a61ab525eee16639757db28b5a3f6a43db7ffc03c809ff278ebe005a287993715706eaa1bbb3e" },
                { "pt-PT", "632159aadd8b6c49f15b6699def6e7c4fc7ee4b43c1243fdff82c40c8eaa1bae272550660e168838878eeaee6aac3c4de7ed8b79b6f1693690ce12bf67357a82" },
                { "rm", "5c2223debf2fec00c1bd7081254b8adc692d0ad71b7a5d6f3425114df58179a5da7ce566d5c51cd3bb79f9114ac6b24d4b3ddece1112b8a12a8f128e3d31da51" },
                { "ro", "e413a2ce585687f5de0549a0f52dabedd6cc50ae9c7403435d2a5c5419a0978166900ecc33154e7edb258952bfd96a62b93462f945449c3bc078dcb9c303a5fd" },
                { "ru", "74171bab6881acf10820e3797533c93e6abc94df77665a463c0788e00774561610189df17ca679e7ef2129d02e37856d1630f42327e3a27c7ac1796fb69cbbeb" },
                { "sat", "85443135e7a8c39f622a79b0c34c43300f8f02bfa864ff2c3e6cea461e236378acba64ba017938577434a6ca8fd44b7ee974b4a972c304e3b95a97d1d51b07e0" },
                { "sc", "b7a1c07a6bf5c3059b725f14f2c232fe5cfde48b09ada1a1d01e414def1607ecf0efb1172fb35d808a6b7d81b0b369fec08e73fbe1f166cf983f7977728699df" },
                { "sco", "21ff76b5e40f38808f2ee921df05945818bb16e5f421ce5219a81c406fa9b973b47db87deda2666d802f58bff7d2e62885264a849973be619525d188b3466747" },
                { "si", "8b67875a3108a162c07ff136b7d4caf5b900fa9ca9ac23427dcef5fa4fc9ce6c36436079a455ca9353d9af4804397fe8bee30f240d8dac6511b88dc5ca125e3f" },
                { "sk", "5238675f1f4c47dea8fe1adb883cf2de08a38920031e1fccb2ac1ba6dc4701c85492a559c444089307d92d5b3c8c8e2fcf48ae9329162ea64f10dfcaa30087fb" },
                { "skr", "8fd160c1a1911bd7859d8587c431b386171dd4dfd2394ae0044784daac99d98f779df6189126f8eb79b0fe3e7e37500fbba9ca4250ab0c7adb448ab8fb2478a0" },
                { "sl", "e81e8601611bb3b7e7a229fa2bf1f480016fbfd53a94ec583e17bd737fd98a0942c40e3d13883bbf637ab78a07b0476aff34025b94e39df632fbda8fc96f706d" },
                { "son", "3c6b49a72332f7a06e5b76e38eb1bea7ca023d9495743a21de8e7a658fa5b30ae672ee5eea15e9c47b7afa096eaf5b4af843234357890855df5ac3d3c8e0d8fb" },
                { "sq", "fd55f699bd17beaf62ac1424cce8193c12411c16f0db349a168838b4f501056627b3a52d5fc3893fedce104afee1d9190ecb5e28f79102a7b62dc3289f9a9c64" },
                { "sr", "472ec909adcb1133c5e57c1bf06160d0cf2b4bf7103e1d5348d8954a7ee33a41ae8256f3286ab2d5634b41d2c9f1150ea053e9f4d422a2fac2fac09f75c7f9e4" },
                { "sv-SE", "a29562d1b4496717e60713c4a7ac1b67bc548657b70f00a693656a560b1c1a6f31ada4f8d31554f41b0e72354b9c430a862aa0a186dbf0422bc98c8c134117a9" },
                { "szl", "27f2563460822b0ec809bf60148fd69270062512f1ac048e1379cd8d66c13a31d3c5135c0af898a9fb76cb72fa93c2864bf57fe80c86e5b78be976213fb6402c" },
                { "ta", "86e94e757a2384bdb2100c4c14fc342a8f44fa75e053512e6c0fb2a31f5bfe0d1e4f42495ed8c45e6f79dee68223f7a3399738cea01f6cc303ff684f3368ca4e" },
                { "te", "0fd4632b50442e5bc76d5319b816fda48ebb16ce351585e0cb0eaba7e5d403bfa835f25d9a3c8e88554a86f1a7587a3de1ee31d03b1fd6d27664345e6a65dce8" },
                { "tg", "550a4c32d91985c19ec4a532ba7530619e76556dd1ab191c2f4867421c633b4dd69ef9bbbeff24aa9806db76e2e78a1b5f36c83490d031dd3239b366a56975e4" },
                { "th", "7acbddc787b60a2e6b7c218637043876f64b926440d9142b559bfd5a03190e70775d15c71b0aa7753c195ad31324aadfec0285e5ba6e3639e87079f968781efe" },
                { "tl", "ba84b8cd8bdfd05121e5e0b6c775b007d1b839f594aeb951f92a7b3ae7eee07cebf9f71985457dfba7885b1e3c7660766378d2aba385b3c3af283bf7a7c8a862" },
                { "tr", "352265c837ab58f11555e6dcc81d87c71a4c5a9e43b66520a678f0b3ff6265326c897191acada6f1ed69a5b0b92f4bd5d836f7ff23dc5b03f3b24ca3de5a34c0" },
                { "trs", "d9d4bb818a1b85f788971620d2077764ca6a6efc8fd90f15fbe1120cd07119cf01f4f24727fd6d8e9e2ee5a6f5a976e186cc4aeb1939e577037f31311f712c03" },
                { "uk", "0474fc316969aa3f948fa5f1f65b8efcb3a47be2be308402f303d3dbf7fd5a52695c95437362ca47ec569ef3b8b14f467de28304df21e91422a43391d512d548" },
                { "ur", "d623b6b14674d186589401c73701cf6e2b509ccf442d50a986aa2af0e8b44a3efb04b676d1168825e545b13c610c46893ea3f09c4ee3a8f14fc3037b42f18334" },
                { "uz", "a7802b6ed121786a06282f45b6f610da0d90b28df2a8699ed57b9c2c350ec7fb9afa474023afc1c0e704467623e80af65feec0938f8b21f93d72159d9fa7a9b4" },
                { "vi", "e18046b19345e65078f9e797f309457652c39b3450cd35a80b73a8f24cd7e4c17b4d6cb397a0fce7eee2bd5e9ade892fc797c6990c5e66469bda4ad0b1fb3606" },
                { "xh", "ad369c673a8bc022dfddba9d2ef6a1de8d7d1975ee1d14620590c7dfcef789526fc7c616f202341cdbb29adb9180ac10cc5ccc3afb8a144412aaf40490c2bb45" },
                { "zh-CN", "96833d40d5097d8162319c2ad3fb776b2fa8e66bfc6bc8e6bf764fb4623dafc0ef36883a065b10d86402f403284e0e32607740c0ea28716b23cba8f8d016c3cc" },
                { "zh-TW", "1f678181c84a4ea2b864afbd0f8130a33774d83fb50c5b3164a809859d56c849c6bb94c4bdeaca8b5a9e949ecc61c03b08382c576d3cab19036ceebb944f4e82" }
            };
        }


        /// <summary>
        /// Gets a dictionary with the known checksums for the installers (key: language, value: checksum).
        /// </summary>
        /// <returns>Returns a dictionary where keys are the language codes and values are the associated checksums.</returns>
        private static Dictionary<string, string> knownChecksums64Bit()
        {
            // These are the checksums for Windows 64-bit installers from
            // https://ftp.mozilla.org/pub/firefox/releases/162.0/SHA512SUMS
            return new Dictionary<string, string>(102)
            {
                { "ach", "681942e8c7f01da0ff5931faba91f1db27ff636a30d05929f9868506b3702e642a3e673da378d2fc3094a87d5d4d30a890386e6462f5cf2b34e733c4a6aebc74" },
                { "af", "b199a698c914953de419d018df96b9b8f3416645d67cc6be9b49b42d1c7767fe5004321cbd8c2922d9d169f43ed74221d4e99db3d7e9c7cecfa2ab973c9db346" },
                { "an", "3c8467967c34a7e23ec3cf3d249fc7804192a4ee38b7e26e47ce42fe38305941ac37e5aabec01909514affd96ac7c3fe7789d5b5041ca13274f3e89f764af037" },
                { "ar", "4d86ee912ee0b2f5a8a921536ca69c8b97e2ab2c4716f905fe0e8bf7e0a6c0f1929874786f8a586636a0a7f0e96db17e2337cfebe65e9ef721b3b945a291895c" },
                { "ast", "7a031cc8faf2d4a87f1a770d5a0a9d1fcdf6ab84e022ff764d992e278e0b01963056b817389bbd50e0e4d86b18ebc0f794a37f3b07533be269d7e665fb3fd7f3" },
                { "az", "a3532f806cc7276719825f4a7684047030d0022e4ea5926a053c7df8c2b1b9219ab845e35b8b6a266a0b4ff8f5b9fae8717bf1870c361d8368ca1671530613c0" },
                { "be", "c92ab1f76bb4b183ed0d4515097d10c046aace583d916fdf58bb80f33238f3e28bb33c789b1f9efb2ebdff38bd426d93a60b623bf1f59168295f444be1c14e87" },
                { "bg", "fd4484f88c1764c6d23bc67ec86ecbb8ea4a1e3946dfaa295953f654155c53a06dadfa9299644be658ff86792c7ba2b0ccaa23e887afdfb75025e0a75c126d23" },
                { "bn", "dc3d55d9a9f47f3058c50eb6826b764623c7155dc274071c009897b3905430925b36415344983de8ff4fe25a0bc7dcfaf5262c3652aef954007740712565baca" },
                { "br", "a491af8fa0ab8bb817702300935e9026c9a431afa567d6708f48e48bdc3f3913c7773cb36ed468c369f06b04ed51069fadc9d3bc97a9d5343edb34e0653bd645" },
                { "bs", "9d96db35ca12773f2a79e77d28b5a9ef005d7173bd913f3ac6753635b097cbe62a51e6d5d08f528d413e8b693ab0f207aa3c6dfbbf655bd9ad4e34f6b9edc6d8" },
                { "ca", "611f6feac75a2d68b96ec60acb6a69c288c011ce43a638a6c59eccec88b699f9fe90c3cc7a75c5b970bb1b1a0e9d5cccbcff7ee947dbc13d4b977b7229baa18c" },
                { "cak", "65d6539e85f11a2fbbf5f56874ad4544f1ceff981ed8cca30c47439c9bd0308bd832b5d901942231ce926b1c3f5d1d3ec107ccf7cf2f68131aa325b71729a022" },
                { "cs", "237d7a7365a34b4ac23df67b3f5601da1e1ecd6f1d29a3cdfc23704ad3cb556c7870af3727f13b90e55426ae22a2b5681cd927badd241003c67de717b5732140" },
                { "cy", "22b8addd8efda3f1b29da5ffa7c9250a9df7739ab007678bb0a27e9b7ec8db9ced2f96a11a49153019d199f122fadc5d10bf243ec54b34c9254c6dd78d42852a" },
                { "da", "0c757f2d448000e1b393151722457ff02173eed6ca616f909ff7559ab8e7f7e72195cccd9aa763dafc603aeab42f27c25fadc981e550f43f56029a325ac3398c" },
                { "de", "d1a1ae18ed30b63165afa239486559af04f6c54674eb7c3d6b5449397a276c003eec868c2e9fce433bbc1699528be235f0977d1845fcef8884bffa15fbf9fb19" },
                { "dsb", "c5e9948ce10f0547e28fe6b55774d2ad2aced02d901e71e3ec309dbceba56a94426fee225d2a1cc4e81275bd8bfffa8ea2aeab378321c8137e00a83d7599bb09" },
                { "el", "030088c58ae12ba2e43bc178bcb2f675fd4f6b052eba736f9ba731989fc11296923bb9973ce1a0803ebe5431699e2120ca8390b3daa2c167fef3c0231225c0ec" },
                { "en-CA", "2e4b0b8fca933a5417bc5a66c1ccba1d9602d6e40d89efe8a79c54ac05382232344169eb7856a527e43032e99a450037dd68ed8fb31f1bcdc3c1be1556495386" },
                { "en-GB", "feef4138528c86d3e3b8ef8e73f5237ea032b4dbfdff79d0192ab7f4ff85b3144f7a35daf7cc753ed29e31a06df7f2c98133e46bf707488cab654a0eb5ffe899" },
                { "en-US", "0094791865e5431f186158b7d3641156397b2346c53fa406d28d3c6d82086e658c3e5dcf8893b9b89f1302bf3063879e11da6a5c45f927e24bb85d1b0be20970" },
                { "eo", "1d4fc14f8ecf4ea112d5b7067a275b78ca35e6eeed3914b044a05199dd35f77131259267bb74ac625b851cf4a95829de7b7d31439ef465c6feb3a0b4d27fe6b9" },
                { "es-AR", "e36ab92bb44628786f792e5fd3729659b106c7515a1045321cf1566c873576cf26ce86ccaddaf290ae580f207253150d4529e6d8b7a08ccd6c8e1bb39909cbce" },
                { "es-CL", "8726bd9baea2bc0ff5aee3be82bfab7e108c7cfb6cb81d35f5a3b2f47b80d5a23178ffd1972fa4779927cf26cb2798983d0862316c5e63b8f1f0269dd897bfed" },
                { "es-ES", "a2acad2d2c70f8bbaab36216bde12a2df47931fc82f9764fa07ef6180dab930f62079ddda2826abe5694fa199965fd6cf17f45a82cd5824a761f7e8aa3791bbe" },
                { "es-MX", "681be8aea7bd4f113c240d9ce3cb914bed911c672952b81187d3ecae5c1922b6e725808f918e7ee7dd7a443203c97d58012df0151a44add87812e3a859b4e1b6" },
                { "et", "d90d5ba703e048e96a4e811326739e2e0df1ded246f8d813124c45c28dcd096c87fc11c258677bbfcee725eda726f02046c4e9291040608a2d071b3d587f649e" },
                { "eu", "7529073534b9af4eb87f48c6206a86e9a3ae42a54905aa842dbf6f8d06219de2ad02ea5bb21f81abbbff3ccef8134651b144257606b0fcb434a1a68d3f941c1b" },
                { "fa", "20abb4c36f0f79b1e61252956bfb98b367ce01b4312d56fd7afdf584aea5c5eb2ccbf066fd06f20d97683608ed50131dcf004bbf1aabf76d1eb251ea1424bb4c" },
                { "ff", "af386e013c2ffa7cfd40e20fedadf69e9e9c7876e251fd3132c86cdb4701e76ce67915880345e4c69604252c700ab4a94c52e349b0b94054af20f31803467c63" },
                { "fi", "525088a7da541460d6c3186f1d48d174d3723d7380c24ff4bc5379bfdab75d8184e43c0722ec5f917fdca37bf134e9bbc5fda805019a36fbcb868ec690a2eea1" },
                { "fr", "854b648924cfc7f35ead349db4f183dee23a00fe65301dcf557147a7e6dbadc929c34897e7703de205c4995f95008d85b4a9c24e093730f54bb827ae71e2ebb6" },
                { "fur", "d5376019b69d2d0036f9260e27707d57d33c8c8ffd50e4b7cb90f531ec6a956cb1080217fd4bd7cfa8ac5b7bef5f90a4560798066e61e3976342c005f6414304" },
                { "fy-NL", "caff711dc928bd59106257c5d95c5e479dba2e2fbc0e3d7494287361b1a4e64b2c24a9e6f729146f471898d4ffc5f93c5a64a5c017d5d2d3dd13da7cf41f3318" },
                { "ga-IE", "45d2c46238642a4929008f174797380eae22a953e7ee6502b8f287e97ad602ab2d7818404664146f1b180d8ce283d42dc945ec85ef0bbeb56605d6c59fec261b" },
                { "gd", "6d17f8921b12092e116ea8008df313dfd9e30c6d61fdcab9e2aaa4dbbb3cfc409ef5c2a85a61ac6f54787141b23dc2ced7c1776d94b05fa25ad5fcb22afd09a8" },
                { "gl", "ea927fa783b75531c0e96ad8048a4b286f08384977bbd34b813bc151037f5f63f3cc53e992da2bff67994dada8e54e3b2e4e0c844732bdeaae10c49474c112a7" },
                { "gn", "49af727334f5758aea361ff6e96a31acfaafb33e08739b074cd8816f20cf862c3d7facd5175aeee3f653830e09ffe5361dfecfe5bfae1e588871241980e5c648" },
                { "gu-IN", "8d2bb896f5daf1bd1f97c9912a46cf0b4423a726a4927fa08dce890705f4767e56e2584123858557b502bfbb5e5703cb04f2f480bed6fb0b883a6ca078314ab1" },
                { "he", "8d9057629b5defc97d09e8cbd10d651af5d86921247e1641994d59d9cb3403e09e5a8887cd2aacfa7dbea30cbadcef4c5f74b6504450b48c7546d0168dd3da89" },
                { "hi-IN", "41018a9821c3376087b2ab6c70045e91383e29207febea79bfe07f1ce36d7847bcf54ff7212a5c15a28bebb7396dd5db973eb59a7c71a758eadd4ac941c90959" },
                { "hr", "2589859fd4fcfd9e9de73cae9cb01ee9385be3f9a5685d8867b43f05d98b7b6266ba91cb95e77f0e5daf004257d1948b2271d46521503006d53d026b2d2492a3" },
                { "hsb", "4170c58484e3155d3733bc32dff1abf6cfa8c2462a368727e504abf7ba6fe2b7ed8b616f8873e3edd99f838099268deeb1493f38c14d63bf361c2bb73e3c7329" },
                { "hu", "3013f540bdf8a69b99d44f4cb32041c539e5b4980c95f8ad5481635254b910b71f9bb766facc98219b372742a50b5404ab2a56c8d3b6851c2e9f08f06f8522cb" },
                { "hy-AM", "80ac71292517c9353a5f527f3a38163dd76b360ff34c149d67fce48d1dd9f22ee69b5d7ba6fe2966480afcb40a36e8755b4cba7e548c76320187a0ac6bf3d65a" },
                { "ia", "f0317c346fb77c2c92427450afa28d838d7c768aa5c48aa77e320a6a1b66f00b936994725dc6fadc8f7f2bc52f88f20d54dd09dfedc95bce2c4dbdac11fe0e71" },
                { "id", "e1cd5a6ee356210f3f645d74735af68666e3787024dcfaa5da872dc80b6a8342e5664a75dfe73fa7af1b1b7f1217a0c7f1aad953410b4d151798e39d5f4a4531" },
                { "is", "2a301f4015ce41617625e766b6bacb6366ca17cedafab304e88c698b39afb2546a808c22e358c476235ed913f7ff910f3e0ed2c3a5c3f9a3e696389af00c51b7" },
                { "it", "3c5a3a8c6ad01867e47022b36698157e6e270f872c1d93d90f9acf5f60fd90e9c2f1a2cfe9d3054c012b90e542c88b44e446f40bea747d66f820d931c972c3ea" },
                { "ja", "e15dfa8de74bea5384f9d23384ea81a3c95bedea7ca8ca5ee2ec3d6f9a232eebb747af002ed9fed331a95c32e000bea4168cddb3facf7dbb973b0b5f5f120a71" },
                { "ka", "bc0eb8217d569c3e4e1bbb7fb8ec461cc5a2211074c6d503a5cbc01a1b794bd216b5792e71d39d378215549a3da7cd7c4108cd83eba4dc1671b93968e44db722" },
                { "kab", "cce00b663274f25a9598e8fdd4fe879121346c468c0c53cfca18d0655b2eb35fbc2ad1e6318e150d67d9070cf524441d7913036f526365e725c7d280a8103850" },
                { "kk", "bca835f9bdabc34c902a03ccdf7bb4f7ef0503ebfdc8c6e3c5e97cf4a37007eed147a31df876a4b8e059105e2ef5c3b58fe8e0b9015542a4f00300df468435db" },
                { "km", "e715b971a0f70129b7ee6ca14708cfaeda87eea282e0551900f91bfcbdd09e63501b0e98ab34870c83877701627e62f86b221fa11562d0dff19039b8e3b66f29" },
                { "kn", "411015b2c5bbefd0de5cd50b1fbf7ebbda65909a9cb37bbd69750bdd4735fbd428eacc022b14116b5bd8ef2476ce8922abcb275d7804ebf98b5b72b89fbfcf9a" },
                { "ko", "fd6d9132c861be80c0ae0628df0d2a61c90ce75d4c0fdab55e8d01d4bbecc9bb0a2c486871f6e390f251ffa6b836dd4532022837a2e0d9d526c1dabff7bca775" },
                { "lij", "c3790729cac6ebc79ce95340f66772dca801ad1295e65714d2cf9b2b80b95911f78580ba71f5893ccb21dbe59788197bd90844b70e9d5aca99a40bfc1c429c90" },
                { "lt", "e18a5c58076aa00b304a9f093784e6faf5964953fef010068fa7db91380e7da7b41757375b25e734d5fe71e26d07ca2e6d5ca96f6088aa96266f16e2f0cb3571" },
                { "lv", "43f73dfd71c8a3f91b4eabd9858c45d77dc013af5fe0fa7dd7c4ecff6ad0b157976c41daef13c62b15697d1f8d72c51dae684ce75eaf3744a7da80c6c69dcc84" },
                { "mk", "89550d0f5920345017aeb1524f67e454f263a106831279b890de92d24cd0234d352f7b699475ac2e46c3dfdd6b877f6a6f668b5b8b5e35f66099dae9c8729dd2" },
                { "mr", "ae950d06f6a5f9a36f78769435906467967c83774697fe99544ce0431e4a183e288b7d793c5b7c9584d6a668a66b5b1b87a5838b3d184aa47b76b23c2d6c94b1" },
                { "ms", "1535c4bf8b931bcb2f4a130f580ce18a2ac2b749c8b72149f40c9e89e6261fe5cc988a75be3a898116289d2a3ddf851f010a3fdda438cd9f342d8c10e0292c14" },
                { "my", "b768027ad8dd049f1809a3681360d7019072ee6ef06cd2df962cd5b6d27d4b9bc43fadff5f4b519a298e92fce51e02f2716e351d4354950dfbaef80176d5dd71" },
                { "nb-NO", "c97c24074a7039b681290102d3623370677c344b71b4803f487a186e5341da2ae8c60892415e2f9d256bd7d6e2bbeb671dc1f5cfc325c46f8f2caba53aadb5b7" },
                { "ne-NP", "b5afd3a6ea485b70ecc01c91a271ad01037b6bbc84febac478fdb44b2f5daece1925cd671d68dc080f11390f187f565b0d090cd71bb1951e6f0929709dbfe99f" },
                { "nl", "003c2887ba9a3de9b543f7d4bddf198507188afeca5170a4f475920f29e085436465dade058b2f2d88febae4aac3adee991d401e661465521fd4d6c0737a3d36" },
                { "nn-NO", "b931389f4d72865061a4ed68fe20b6d69b181c406d703c88c528f0d2a20d76e70d9b7a0108cd164623c30d49997bd99a99ff97db36e9e765d2c251834e774fca" },
                { "oc", "aecc9e6c7d4d9dd1ef7a2fb9af803d3d69f9f08a649ddfd3319d520a226f4109e6937e797bc5274d102fd387238d9acdd29bbf9a36959eedbfc040b0592ec171" },
                { "pa-IN", "218a4db84032742b7dc13946152c56fff789f0ef985aeb6053487c5e6d06fd8fa0921c68bc8b5c70336f61f8911d1e82bb67806ab56f6bc56fa29f275d21ed8a" },
                { "pl", "cece11b3b65f9d5cd8135cbe4ff00f9ebfbcabeca4ffb5df5bd92472f53416a4d024a810efb9af51990723e6dfe31cd1974b4839541651620e8533a840a13a2e" },
                { "pt-BR", "1e08716a940d5ef46c279f07c86387cd3fa606d79805709d80dd8697666c24bad311a050d92f721622e8ab0e0a03c7cda998c56a90965c1ed1082ec7a4b6e3c1" },
                { "pt-PT", "e1430302b21427cdcf14df17dcadb5ae93d42848e8dc9ed4dcedc6f8add06c48598a1f40e2af780f32d0cd88994431513d6ef9c8dee7c4b179f7226ab2b842da" },
                { "rm", "658d7b79c144aaf0e336b9f088d845234b0e2a9e38c17e3116ff90a7e0f3cc895fb1e71483ba8ff94cb3bf84972567708d3720d897ba0262bf76e447c6fe0e52" },
                { "ro", "ba66c5e0d13b6091e4899acdcfe3f78c83f5f7cfe7657ea601d8960ddb9f205e79ccff04af360d395d784c59211785a4dbeab0945a466f65438313a00a3d41cc" },
                { "ru", "b8cd2480435fd4e7e1c671ce7d8c08325b2229867a0e4ac6306ff26c1fe036e1279b77f6a09ecc7911a05c1bfa2d9f31942aa1770376bbd10a625b8ad4e4eae5" },
                { "sat", "681115277852a82403e56b002a42557e725bb354a69654af297e6e372da16d1b228c3877f2ae3fef5c46f9be75d44be7632799acebbb450a3190359fe9d7a172" },
                { "sc", "c5334c97a1b3ede66afd8ab51b2e6ab13b8a2bbec09860a95abb3b00a0b555665ec600d35892c1a71ea3c1d0f38a30dbde4b4e77677edc17f6ad81c583a6fb00" },
                { "sco", "b267914ffb98808a40f2a19533b2ee1ff3e7910789df24eb11ac41d23009404e2ac1061b64ecf5cec87da38ba195930203c68582b8f15a578c491a36c28f3e98" },
                { "si", "19ab7c3b583dd50263fc23f787e57d66b0a00ac99202adc5e65b6bc3b31a9f5ba7e8702c72f1159510071f5ee68e481c47432db4f64205bca575a27fd049b843" },
                { "sk", "aba7915bdbe556e11b402891582e7b32ad4f2177138ac6c8d5100994a725ab3b3568c21cf437b1596db9eb2c9bf4f7af1e2212cc5e15e07ad582df8e76e9d048" },
                { "skr", "98b67f4e01d4a77b78062ab59ce75c62ac09317d3101826202b24c7abdf323b451dfccda97eea83388e730a154f148378f3a1d0ae3733afa0947a86b0ef14b20" },
                { "sl", "758b06f8242734a9e08f8d1fc57cccad803657e0b1adb8293d756dd7d2a07bb818b04e63d5aa5218b87dfeee35e33e7403ff73de35bd65e75e24e17074f79458" },
                { "son", "12f5bed971822dd0b2f70e6484d9672596da0ba21c4b72599c9d5aeadae1cbfed4e92221d2f139f554061557de37d9a8a1bd118fb4fd48b4526f3665adbd2550" },
                { "sq", "a1bf8d3a006798f3ab8c383b1b90a82452359921905643d0422b4e2b94558076c5bc1df86825c9b3a72806b25a54d52c01cd07cfb987cdb9a03f9cfc8a526f9c" },
                { "sr", "a68956fd30c0fc8f0950cae329ca86043c33aeda91f918e271ad595967b7c93b77710a3b90ebe55273d1b46c4c9c636fd2d2fe0cff42ae59ad01f23a0c74d954" },
                { "sv-SE", "9448ba0a108e5cd42fc05278bb5a16a480005b46c8eb7322d0c03e60b453ebca0b7c7d297d3b756bbfe5c1f3b4d89521ec5625df971ccb32bc097d70b138de8b" },
                { "szl", "e83c5b6a432ce2554735b1a48486944f398bf6c94432ce18802afaf12c949946132b6934212474412f814afe2befd0ebaec2c064329f32c76ed2bdfd23b00231" },
                { "ta", "074a18a13ea7b6d152b02f032b8f4c32ccc83968e06896ae90c2b6e21b387c251a4fdd998eb607b735b9b8ce72909b9075e5680ebf4e1fe85fb32e3680c034e1" },
                { "te", "db10398bf93c8c287aaa37864a2864ec85267362d0d0493e3347af36f46b3106eb07bf2ed16bfc8b25b3026a6f46e31607e174a704d988e2ce81a2e9d0799ae5" },
                { "tg", "a5cddb02348961ac2d864f95d86ad304cc8313d314bb3e90531c2a52c4436c6aec5f14143344792ba4584f620899c198c80525d6c763b37e6cebccebdd9890c2" },
                { "th", "78b2ae49e96e3d79308dbe0b3335f90b15d697dea796ea36bdd53fc88643c0383ad3b69fb57a1e7a82dd1ce9619e49f17c8df1dcf428dc506f94eee9a89a44a4" },
                { "tl", "afd94537ec3b1663af5f5299f5f50f249539c6437c1f061d78b979fa5bac36042070938769c8b87c356690e102374571da0062bc8c23a85526884bdae4df4f72" },
                { "tr", "aacbc9104058f47f915dc9799d66b02812dfbefd446a70e241217a22e172d359465c751d762230652650f11c78e3ca1c495e115f6291880047a20ac238a92ea3" },
                { "trs", "8ba29d319ae1a4898e30cbea9c1a2d13c94da182dd51d2af08e366d2ba1727499a88669f1745fe69be77610f756fd7dfb79b21ee6fdf6da5ca32dd3c7a512580" },
                { "uk", "788a7364778e5fceea29c2af68d5f347caf7fab7bd415678c9a7b20e8cbe456551d8c396ee8a7e97cb7ed28699b01920f9d864a559d193ff71e2e6f862fcd379" },
                { "ur", "e3dbec4e9a11aa1c22ff251e1c94b3b7ecc3f9e364f849245bc0e3b62ff6e505c0db04022a17ca66afa473edf6d5e0ac51f104e5e241d708222246f2c2373a51" },
                { "uz", "822bc2d09bd5f264e065c68aff6ca45f326b87ae7eefd380685d5ffbde3c21458926ae561f9cfaab5310527e8250d1b492b7a639a35934744b7cbbc2504cbc72" },
                { "vi", "26bd47c43a709ba46c9762c70a0e3c5c7054071b4968a7bfa2023e25ee9fa7afd1f2e501203993adf3d384ba8b98921d3517f9d62bae6da067bb22754e003a5c" },
                { "xh", "99b6229482e3984450dbb6ddea0f90658f190ec04370807a28b04bea7768ba9ebff8a41916adc1d6dc27e01b6738c54677a70505986a2fca384a068f4d9a64fd" },
                { "zh-CN", "adcd2ee28c138fbb399727d40786fe918afbd897ea220467b8af6562fe43dd23ceedba2780a31244d95bcd7c3d3e88739d650e55a7de57863efe8f60dcd7b43e" },
                { "zh-TW", "5437e7336dc1e673a9b2217e7cb880d88ef600e43749126904b7cee046296519abe82691a886efeaba57dcae36af932966d5c6ae1c845053c190a0db1dd57cae" }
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
            const string knownVersion = "162.0";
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
