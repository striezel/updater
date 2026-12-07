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
        private const string currentVersion = "163.0b1";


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
            // https://ftp.mozilla.org/pub/devedition/releases/163.0b1/SHA512SUMS
            return new Dictionary<string, string>(102)
            {
                { "ach", "52930d49284ea69321bc740e3ff4a775082a360240a14751694ffcc5fb400b2305271878f879ad3076cd8eccfccc26b5c379f868228312b0d3c2be49cf7f89a9" },
                { "af", "aa19e16cd85403c519810ca921305f9fcc1820cf59b6156ca38ba57cf887d0fd511e8cf86a951115463c72a3adc836f5d90284c51c94280c9fbf1e756e11a24f" },
                { "an", "cc5308f10b2d9d6c94ec9dcd155b2c2f0dbe380f3f658341784a82651592798ad22329095e77401651923747bead3619d0b37734c05cf05f6c26fa89e2254ef8" },
                { "ar", "794ac308f51b06090471da03cd24b821a3fdf8812ffefa71ca3a92951e9929d1858c050f8816c6993f7a64dac0210ed7dbded354da7e8ac5210cc1f18ec31fbd" },
                { "ast", "91f91fe464f77add1c708c1bbb9034af8614cd60e1bb59ff893780769ac2455ba5e385397835feb4c7067b4150173fda00b021d47ebd28566a6d7b93571cd4c1" },
                { "az", "77fc05d382b6f0ae3f5760810a6d23551441ab6009aea7b4c5910149290f768e6e45899b1a5d492a5ed411939adccb4483cf93cfea08f2024a4b1f147c2e08a5" },
                { "be", "bf55b5603446da5ab2f63b85edfff8ac0050128754292b81ca8271e6d5e23227e91c3ed1e57b60878d9445e7bc51b6c8dd1fb670443678fceee3cd1d30bcdfbc" },
                { "bg", "7c0dae62cd33af5f0a039e712c655abdf9798aa6ecc4daaca8be9ffa2d5999baa5aa7d98166fc9eeeacb51ee954f8fb7ae46e87354bd3c90c6beeb1f8838fb29" },
                { "bn", "cca00117a3a779086afe4a91aef0d4b3b2efa5d8706d822b3a2d9f141a8668ce47f4502e5ec931521891945cb2573f85873fcbdedd4aec0d4d633bbcea4a2b54" },
                { "br", "97ef640e4b268209b6630539095f041a2049e2f9fbd9ccae9db6b965fc737d0991a1151f166067a0e24118c0b3e101c3e0139792754596846d447bff7cef8779" },
                { "bs", "aa06edb50247a8d2c896d347be82825b668a7bdfa969a054b6fd1c848fdbe4bb9c3f2949f7e0f410475dadf799dbd58c1f0bcb41074921e306eea2a3f48ea456" },
                { "ca", "ac2414e74ea6290b752888bdc7a458bb3cf4ba1041cb918d65967f517d064fa4c36d5985143c4ce69088da1da103e3471612808445eb225d4f332782cdaeb13b" },
                { "cak", "42cf1a3e5260d3aa38a1f9137421b7c11c149ab74b0daa2cd154df12f24b0d0924f6bb0fd785263555bb1297f4291b76af00161f121a471ccc0a142e76ad6adb" },
                { "cs", "54844d59ee550f869b564a2ec9c97cad393fb93b71632603b8843d69a050461e69f142ffe0269199ce127a0082262872eb3c9392ce3c2835fa92106af34ccd80" },
                { "cy", "31d3d50b17cf035f5bd343b513d2aad93a991892de9504eb688b3c61df19aca3ca7996cc8af795e8c3e2e79c58e8416b1fcc3e522aee6a84785bf173cf52d6b7" },
                { "da", "f9ebcd4e25fad541312437ba75c43c46a99e282ed19a020de9bbc94e2a7d0fc21491c1a7a48c53ac2719acba6e13e3ee7d7012aad6f0013d9366a27bf946d43c" },
                { "de", "09f103ecff71928952280e408e7c461be46d5e230b574749e16bccd72adfbe0d1c674c80a56cbc4446eb470e2d5f4de7d64a26f3e25b48b79514053b0f532ea4" },
                { "dsb", "d30710144b8fa1e2bbf94d2c3c748ed5852a5a4bd47e54684c39ec65fb3daeb684b2fbc743c304d9af9a86334ea4c5d98f437a0cd732cf9b5a65582833d516e6" },
                { "el", "fc84e4bce81d3c71d0043ced718604cbd28271489f20d8d8af94702ebffd340489d7eecfb19b9408e1a48c56ff4736b6b77ee7cba1b2d5308936fb53c5595882" },
                { "en-CA", "2c248bd89e57528d85aeff15ed732ff42d8ff383c2df10c2d9d71101a134c41eb182e316053a5b86fbc5c4481f084966259442dffaddd82e80c0cfc105426790" },
                { "en-GB", "81ed75ae0510f5451063f54b031eb8a192f03579a1d92f1e68b6fa8be1f2856c63b7369722e6549011edebb45d45db6ccdaa78227401f666ad6d010be9b4bde0" },
                { "en-US", "3f26f65d1b3f825c26276e58df31b1ad7eb3dbad92e6a67e1ae866a0e4fd9da188ef73e77a2dc12ea6d34682421d7d0de4f1340abf31988f02d489c6c4001329" },
                { "eo", "aaad15f56595be8050f3857a591b0e5a721c3f860fc21b07d30a008208eab7ea369dfab8aec602a558f79d2810c2fa0354ed12d483fc38bd8cef0535e8960542" },
                { "es-AR", "f36405a6a07b84eb7d3415a4da8db69feb58ff02ea9f202ce30c1d0725e442595f562bba958cb347ad05bf792c5e5d36c0bbf74fdea4fefed3b7c4d2322c3a52" },
                { "es-CL", "593a3c59cddecea268037961ea93f232cb431d80a033a2496cd28934617122a6e60fddef359accf79df3d96e765edaa4efd2bfcebd384798b7804e7d635a1dc3" },
                { "es-ES", "9fe2851499e9b974bbb3aa922563f8d84af2ba1c09803c042055a53cf7e5144d15518aa0363dda3f3151a3f26f6a8ff9a888e9018d23cf1f41906984bce031cd" },
                { "es-MX", "d64d0725584fe275d724224c88deabc73f9b154ee79e8cf4e482e289ac0b9ee970c20eea6a18887198c1595002ebba076933fa3eb477bef0bde92ea3fd6ce256" },
                { "et", "74393520d20092e9c00d1343a6ce2c7b34d0ccef02733a71699eaa168b73d059f631bcea1449131cace0443aaa1f47270b32be376c25617095221f4d84cbe1de" },
                { "eu", "b9bb9c0498044d25c13d8aef2e268dde8b43027b8c3c3a984e2c96fb3e185a86fe68bf27caf66d1333cabdc2b68d0183388233f4d02e7333885fb1ee7f03d336" },
                { "fa", "8296505de320ee2188d0fc6fca3d2730beaacdb6a5ea64aea58a6002a38114b492eaf8328b290621d00d36566119843ebf76002df935530c093c52f85c2b988a" },
                { "ff", "b557113d18b7704cad511680543cf1af3af814e6df1a837f33417384943f252fc842185de6e5523b3512b47013d3721b30c65e3d0a06bc0af09561f9b27693b5" },
                { "fi", "671e31fd14df01e172ffd8b7d3061bd7d2ad2fa44c31408961de907edd5a332321ef3bad95d7fdacc79f7b9b8ca5cb91a39379b4309feff7d33904cb08f81fbb" },
                { "fr", "14e93555fdae7c7eca89810f04db2ddc04cbf00c2e6a329ccea3097527febd525f7b8a2b97336178d94b8e4274afbfc414bc458e7e2ae3e7c159f5c83f8707bf" },
                { "fur", "ba9bc58743b22922fcb969f2aad14a6778e1e0ef2eeedb4646107315c728c6e1cc5f2344384ac595b2cae2ee7ca4868e45a88505757b79e51af7d55be044052f" },
                { "fy-NL", "8e986c5ecc6f8369697da2f99535b7a49e97e143e8985c4a947a41659f5800770e13db4885ff4c54231e05bdfde13c9b0cb78e757d29b91cfabde28b27d1f5f0" },
                { "ga-IE", "9a9fdf2e6b71f9b78d8ab476ec099dc7c0de7727d3671d7caff3e52aae950e96e971ffa40fa879ff75294567ffcc1ce61bd13ff711daa372f464129490890bb2" },
                { "gd", "001bfc501baa9f42567afbd5f966e206d3d17dec709647a629b3118455b253bd9b2ff4464f31fabe56c20f525b8dcdd4b0d20c193a646cf4bcd2b64c80b12e1b" },
                { "gl", "f0afddc4383a62129943ba65a5a051debde35419bfe6bb2d707f5c8e60cc7e203788e026dfb1846fccd095db265897d048a062b9f8989c544a586423e4d99143" },
                { "gn", "1e4f13662e7c365357b691cddc86656caceba138336b7fd55fc9a27366c09cea394cc1afafe7554ed6c0fec06533cd3f77ac7b8247b182f1303abf21e98f4e73" },
                { "gu-IN", "0dd989dc2940e0384f8b28e23ff4e925852b0fcbbc3a9086b70d269b9211fb2f6b13c2040ec3a13c8ecfbfc65110743c417c4c8d6b4d64d359ac0096c44d8db6" },
                { "he", "130cec39f7ebc51eeb7dd5956adbd524ca4f9c7ef35d504f92797d8f2272472b2eeca99729d4ca1c1a1aaa628e3c0094be3b736afb1f796569eaca17f089731d" },
                { "hi-IN", "7c988172d4ef1ae4ee2f68b35d20c6a91cf758a0242228018d6ec58528f662b9de011b5df0a3365afdf25a0f5aecf91b6bc23dd173b06387da65c2b6da3507e8" },
                { "hr", "702ebdba8fd3dd29035c9b9707a35e6121a67dc9f87c9ef6feb174ea11fee394091d72892eb8883fe4e985efc3e9732ee2b42e800e4ba1a3a0ff699d15d21811" },
                { "hsb", "41218dfe2592f9621649012077c5a43371d0bd00c98272db864aa308bd31f265a955530ad19558b89876927e4e45f01f940c2b95a1c9a6e0d2382aae2f492a23" },
                { "hu", "b5dbc634943180ec4eaa252c06c13e18d14883dfac90c75d3cbe00151529fba3105334259d271c78b290ab88c06047c55de07ce076e7558636341eae8f38d76e" },
                { "hy-AM", "fad93f0157f1873455bba970da900b2412b607e9e3cda1dd7091d4624fd16967e8cf3d32fbab5bd3f3e3f5900b9e08e6d11abe11b22ad40c3470d7d52a39850f" },
                { "ia", "ff063105ce7c1e1a19044f168b03ccabc1eeab86374f35952121c449876d3d3a45514385c41a572a93e12a884e508cf05fb31f067c403d4972d929dda574dadb" },
                { "id", "b868bbc0e70be5d28240bb4d5d0a4eff3cd2aa873cfe0ee14ad72329d294475fbff165e8587fa97d5a4e13f51f3bb756d4946448937cc0d308b5928b6297107c" },
                { "is", "69eff2ddb7be03c19e8a823d657c0d0368d3f324c306cf4bc63f6b147475ab288a9be302f5b9602945437b885db6a6591b98412c218786d204cfe7e4b91c2aa9" },
                { "it", "9e05f93e6e02e9753e9877def6e50597cef70d5da15666e392591516984a8d250e0bd9dfb9123210f4dbaaa036471cea525028974ea47ffb280d9f3903e9b1e7" },
                { "ja", "666cdce4bace4f5db478c4d6e359fe7b7a3b7c6d83817ef8721eaad5c0331ffb7ad0642f85e9f903d6587913b8ba1db2ac92a77eab353bf980dabaf5051c9df0" },
                { "ka", "317ca0a1365dc730d7cb632c0e80df18340d71487a4c68f65d50452e9760bb03404feff1db8dc7b2890612681cb397ec7fe3f6c7eee3907b3bc011bed8bd954b" },
                { "kab", "597cb1cdb202cb94f439ba44c9a12bccd0c1351739bc48cae83ead123c3b6942886989dfe4a23f61a1159e3864ece03cc6bdaca85b261aa2ed7624d7cca9c93f" },
                { "kk", "e38befc105afe5f489d8160fafb4c4934b08a0ea00d096aa048f9787d04f7fcc1587454d16fbd1f7c3de17c89c35a1efc09d0a19de08b80381195bb3b96ee45f" },
                { "km", "88dc564d6ad9f3e8eca8f6690070f38265e6d8857439225efbadd132d793ccc5764b7dd25fe3743a40084ea11839e206614b5bf8cc8c8c3b983cac538483f389" },
                { "kn", "b280341d044c796b402b472506dd5f6d069d1b5469cdc8d109be51281f90505fa4be8213cfa59f32fa9cce1966e36a29cea198e31cc16b3e4508cfc624a6b681" },
                { "ko", "a2a380846cf42e4694b3b1b3518a005b2161f49f907200c136fdd2ab1f3d029cff478159869ad41682ce382eb2130289952b83f66ae9b7b2fe386b1ca0d11a90" },
                { "lij", "ded0f44602f1db64c3845b3382d3b4afdfaf6b54d66d819149b918dfe44d45d9cd0d7044ccee947d0cca97ab79c5d8c089ec86c0f04e0536024173f3f67df1e7" },
                { "lt", "793f26db24adb18fb9b67d2828b61b9a7954b9fefd9b98bf10f5ef71cedd7363341b94fa6b5a9cbf175be8a73b7d5369e6e7d5943bf44661d2371fcd855397c4" },
                { "lv", "b9e52e4f59d1c38440dfd68cdc97a5e69d05e06923dc5da580a13379d20f305a2c732d6b98e661838f68f24d69fafd99bacc68b5f6c29105c1d51a0633a36b7c" },
                { "mk", "bfc62a67e5f065554ab39dca12ffa2700c13113fba1b095b296605268c3892cc600c7dd6606c73933172f9219ad9ac118a86bb31c59661e0a72515be2e3b0d73" },
                { "mr", "e66ef497889079a3636c66022974250329597975a0cebede84d8f053bb573d00a6f9960d61354bb316425571ddef3d74a8bb0a85a975dd5abca6aa1ba752b8ca" },
                { "ms", "576fa6ac81b784cf5c4c96619e5a894d4eea31293d6f8afb2ea9f87b4bef39cf430411319ef1626d5c3b15b803fc7abb76d9bdbda7b060f2165319f36bc6591b" },
                { "my", "32aae8c743fccab3727767c24543887678e0c7f38e16d141563aba722571fcf99280e67f4503ce3d209341a6f6a0eec2929c65cd3fec4181c96a7512326da16d" },
                { "nb-NO", "955b18d071077ce491d2b10a64d22c0ad2646233c300522a07765b4fd39228fb7090983d21176e40d8d4d237d34a44e390bbb55b0dd488c677639e89490d98bc" },
                { "ne-NP", "4170d0912990f64ebb8698099022c5ee9a8b129175f2c580194a31470f5f03b2e0a3111afdfad9704258f7b286c176dfe706f5ebcc8db6e9905d507f1dc6f4db" },
                { "nl", "41ab79ee50c267a8f5df28676f093150e5bd9e8950800e49d6651a67608be1f0f427fa14f39573484d9cf4d5e2c6a297700a712cfecb15d5fd3e49134e26218d" },
                { "nn-NO", "b5f3ea50b68823dcfae638b1d7fb4211774d0b95567d18cb6d494d5a95e9beead78fc7c39f27135c61ae3aecb581016449bf42ebb032bad8af9905bad67391a4" },
                { "oc", "47505936366fe0a79844443870dd4c0ebfff8030ab7e95c51d3beee92cb7762582689fc27acd33bc4bb03edd9876f04828edafd7423375fac5ec241d2dc1e898" },
                { "pa-IN", "66ea07e452be840633229a57e09de0fc6e461fa6a71c54b42d7235b51c07fedbd4c5f79cab05a9ee9f20094e9ee1f7ba39ffb607989923a974e273d228c31903" },
                { "pl", "c6a0997bb41dadc6e0c3a8f14fa19d2ce6f48379690fefb36bd69b432566a348a675c6ba3d60a5b08ca64df7a6138561516cb74d4a978c3f1b44d1844184edeb" },
                { "pt-BR", "a5843528f9eec886d16f91eac6cb153a4373f0d17b2e12ab5a64f27bb763dd8ce8e5841a6c7159cef97d6c3122fc340498ad0be3390a37125bad0d3c14abda31" },
                { "pt-PT", "5bbf22d819dc03635b8a8b7cfd797b4659ff20eea632558a05e00ad6118ee0fdcee26001ce176a040e98becbc3a78736efa4871336b7da96498f1f860f1841a1" },
                { "rm", "88ea10a381e320671381ad7fd89fe0908cb570b0e7b92d9bdccaf4e60d223af0c36b1bc488d31bcb7430d45726191991553d4c08e5391013697fef08711d9386" },
                { "ro", "6abe807887ed32b24011995b3ed6780c285f51c83849a25ed8138f15dacb9454229bceceea99c8320357f9c65917daaf445d00fb582e44ec49b99ec0394f2ee2" },
                { "ru", "06a4e63c7a33bfa73b1c4a105e1e1e98d8e6e4c429c8eb53695b39c4fc18d9ff80d25ef9459e7bbabb687f4ea46b93154e1d6248471b878fa729dcfdd9c7b46c" },
                { "sat", "350ded16c3a5ee6aa4736dd028f4d41b99db69548b5710aa5ae807c68026b400a2561abde415246245f3fba760251e6bb5046647c5f84beee4b6dd3c131b7ffa" },
                { "sc", "391550825d27fa5e5b02954991f1ff2e076c2cb1dba838e1bd10c63e66f4b4f3b3663fac908905545861986a56b6fcfd7c541cdc08cacae701043f2e99ad8acb" },
                { "sco", "71a3b9ce299720759850653bf21714388ee0d9499770357b63066f9c5c6935b184ab0604d400a483439d693c52358ea504bf8c785f5343ea4dccbdcc055d43f1" },
                { "si", "f1892f68b23baf6a4ca895528d8967ce7c64671367c869bbcf3dcd2e38b1439cc07b303b6f1b9a5c2007b5b2f0718838636cb9d9d205d00ceca264d36f137b42" },
                { "sk", "48c8f444dc063b60f39b907e22249836c9fac7a101af6335b5702e64f0a7147c1b9a9cdb404d6e4ff61b370bac05d44931097e45fdeb9cdede8bae5e92eb0317" },
                { "skr", "b92484abd78cc66147ca648d4a28fa3646bb770e2764e6c4732fed0b7eaf1d181305ad2768ab56247aab4302463d71df74eca956a6bfc6ca3f73a1e668ffde4b" },
                { "sl", "893b4b23da05d0da1b115651b4268370dcbe89b533cce030985b383ef07f246917f26bf02770029d401c4b4e2f118472056cd5d17e3d6b87db9e6d29bf0b70cd" },
                { "son", "3c5c7eac976eae2e5274dfd2fc1d922d589f681026ef33ce9cd3f5b01fae60dd83e9e07d2f46a9ee3189ddb9afe9dc61b59cc202bb4c8852b07fcc893a9283fa" },
                { "sq", "c43c3801ba9c9fce2e0495ee09e775cb24d7f830c46ddac5d229e9c3b664774463f5629d7f2985e4aab8eb4c4a888bde5f0910c0c7aa4086e169040c215543db" },
                { "sr", "c60b45a8822099737cc73b9b565c606f9a68939aea971319d03b5853f055d67973f94e5e0122f211857bac9e3726d1398b782da5be8db84fba2fed8f007fbbd5" },
                { "sv-SE", "62a69ddd8c5c43af5b29bcf0c71df510a8aa324dc480b97b4d1f24bf6d7ce0b85420bda078bbb7ffaf99d501cb18f8b99272cb0b86e0baf2fd1171da77de8eaf" },
                { "szl", "2623a49127ed8d572825ee1a3627749ed243fd90f4754917f11cadd6609dbc8674fb292d726a812a73d224e538e7494d8767ded55c414f98d1a0ad5de122451d" },
                { "ta", "6560c027fc147aa6324eee44a46cea3765e31b94ae59d9392823cabfa51e4537b19e5cf40524fdf5415a8759d307762d9ce58e1fb8c29794de49eee4ebc83e72" },
                { "te", "d1dccdca81670ea9eae8a1eb95275bb42f800a930b8c65aa9afd9f8e7e887978fa870d06e0fe3393156d771eac1739e333d5508498fc4f473c472f19b2bc7f41" },
                { "tg", "851e8f8eac77624d14beae67111931269e2c2a5f12b91f1523e13371da5e11df12b68bce13cfd0efd3f9be81e0e3de56031d01df787c8e60495f320d7c7908f8" },
                { "th", "909779d27f54e52cbdea47bda4c4435d59b830b38fbfb275a3ee21bdfe5a1339002661eca061acd6c6aa44b52beb93c1a86778b65c8083ffedd744cdc6d08038" },
                { "tl", "4fb49cb1e920b81cc2c7f30e82cbf9f258e9a0719bd2914d03cd0c601a483d037b7cb748d2a6c2560dfef248d26a8af6cc492131a442cb475be2853d064da081" },
                { "tr", "f28b6d83facca47f732134b5088060d715485f441d71c11538ece5f7ab39f08492e123d08282a9ad648d7b06dc86d3e07ffd4ac142024b9fe30710595ce906ac" },
                { "trs", "4475de05977928fcd04860874824a382f08879e56d15354a9487bfe5d7ff9803ff894d9ea9ef15dd510b92e9665bb66de411a857cb3c04494a3dd8512fa490e0" },
                { "uk", "61dbbcba2cce80f43b27599cf43d20f414ece97ef25ba501c1d89ddc780821346e2b675576faac005ff848d238fac4f9946501541a98dede3f0e97a402f9b632" },
                { "ur", "2dd225e3bf0f0c02d5b964794e49d3596ad8cce164773e63cfa1ce0a2cdfbbda028bcbc0b49c7e2faa317b49d16a2d295c72c9c07f6152de95f6d790adcfec6c" },
                { "uz", "c2b8068528dae8bd2c1122b8b9e31553376a1edbc38a97dc02c71fbdb614af0ffd9850bc41ac300359e49d4cf78342a510b11b23545737ce00679757d0c8cc3c" },
                { "vi", "cdbfa16e52ae0fa602f24f77bfc1fd3382dbcd7841e964980c364871fb6dfcab077efc234d8c9d68a311d92b76c4675a504e2e357e77693d9b262b72e9898623" },
                { "xh", "a94b8cfb40feada84cdfb1b540c1ede1368bc94403544b96bd1dbe9d8410ed690380393419dbf426c3821b377de6bf5a003a0bf73f5d1ef4f78c94ea24324738" },
                { "zh-CN", "e78b9255d4f8d998a4ad56fc9766685912926da59de61056381cdf5bd89c0c4197b81d17f96989d364f484a33b3da207255ae59c341c4ac168a9ef496210ead2" },
                { "zh-TW", "4b2e714e813eeecf84de80221d40cda1bd7a4f34c09b7a5c5b716cc182cb7ed031d6d2f5da8731c0a2e97d0a9cb3d94fe1f10ec2d023a0ab90e8cdeddf2d084a" }
            };
        }


        /// <summary>
        /// Gets a dictionary with the known checksums for the installers (key: language, value: checksum).
        /// </summary>
        /// <returns>Returns a dictionary where keys are the language codes and values are the associated checksums.</returns>
        private static Dictionary<string, string> knownChecksums64Bit()
        {
            // These are the checksums for Windows 64-bit installers from
            // https://ftp.mozilla.org/pub/devedition/releases/163.0b1/SHA512SUMS
            return new Dictionary<string, string>(102)
            {
                { "ach", "76ec3327059003f64d238e7ef4f0f890d39b08f9ce96b9b07a41f91eda2b6942d26c60cbfcee5e3cc9ebf9ad5e771a8f3c421d1a5b8bb2195c587ca0174f6b9d" },
                { "af", "20a04ee340b6fa35418dc2c7fc8956d81c9b87ce7bf56f28a2c9703c3ae80895b9855a0e7452eb3f6ca6b82aba309acc9563a0b401a27d40a21435e301f5fad9" },
                { "an", "1b53d725408eaac63e154dd6ea2ac8d34109be7ddbd501383977b827f82ba4d7c2df47933fff198cca76d74f4a1c5a42d57e62bc15a2c054d9a9c591622b6bc8" },
                { "ar", "9f502990bc9a7928e304ef09f8d7987f3124f73e7b4c3bd33009c62dafaa9257ebf94e72cedc4b5c328f8c6fc34028cfc2785775afc24293a571ee346749ef8d" },
                { "ast", "602a4a462cddf5f8a9959db3ea98d8f3b378a3bb633561294b5331c90a8894d589a5e36da9923590b237172183c9558157d5ae79f0ed124b959f5d9974aa5837" },
                { "az", "6397135cc684e3f24d14c3b573cc4ff3ebd5ca4ec149a3380d0184f8fdd4c5125f170a074ff02c429b1f77a528796ae247730b6d093539aa9098836538c09612" },
                { "be", "4545349a6b208b1b800926fada8c1ba2952708ecf9d8af316fc7f874582b28da37e400e8804830d7f04f406432e1a9ca84f99577954976bab0df1611a4fe1fa5" },
                { "bg", "47f6ef44e08b7521d9f0da6faecd1f9555cc6a88474b0ef1c64e6f0967faf41d13fa43238f30f6a19d8cd48c58e1f9f637eeb94e3da96599fd3d00cae4bc612d" },
                { "bn", "6646133a1b2d428b0e0ff4725221cf6b0cd1cb2bbaa82cda23597d5184b6acb4d8de54e76447077f2f23b27dfe481583286ef71bc91315e2432567c6c7b46c06" },
                { "br", "c19f71e5b52dd148ab3d9e71cd3c61e941a8f859c2a548d00ff3404511e6edcced92feb70d09b807e4fecfd1a1c0e719d5a6ce8037426e55e6c47262dbd8e438" },
                { "bs", "58aaedb8bbb8378bde66ba0e65a1a605fe9683b47d1bd9a4021e47deeb8d9baba3753f7575a90a32cab4de9c88f6c5b52f6b8de98f7bca281c8a952521d2ff4d" },
                { "ca", "d16f2603d9c3548f608ff0b756e24efebdf5b710d7919f23042f1cd3d2ff1aa9af466d3b3a2402cdd5d4e3024d72d6dfb3b453ec204ead64e7faa1145b632470" },
                { "cak", "70d2b1fb5350739ab49292b7de15cc3d5b9bf5a79f6098a52fd5cf46ff76696eb17aa79b080e4ddcb8f7ac1d73a952ab0b883fec6f4393396fd33504f960df05" },
                { "cs", "51b7f081842164a24a53369f57aadbea1275536af4e8c24c4731cca8cb0b57fffc69ae918d6fa68eb830725e7275d07944176dfc7714d54b4a75c454840735a4" },
                { "cy", "1376fa6ef2b88f57e15c9cd987fae79837f61c9f177f3dac2abf0533662c54279e4c3f7357b320a565db40c9a0e085ed9e1757b8ad069bc9e71d26f50e4b29e3" },
                { "da", "2136a4a8afaf686d074c3a81f3e02efe67a44abb9324c8cebe0bc6a295d806167ed4886b1ed05ff35d927818a3477a078d0196b37f5fa557b4f4c66fa1e14171" },
                { "de", "9048f2142ab2527685895effcc1b7607a21910eb068cdc2af2d8a1d3ce39d99dc8dbb826890e2d3220c3319ee4c177237a8dc298ebcc3376e28c97e1800daf4e" },
                { "dsb", "3771917cd9144288443a9245997edc3e26c1f940c69669e2bd1b4f34ef00fdbadfc48d0a9b7ad95496d10eff9f599b94367256f2d31a37967539448baa956b4a" },
                { "el", "a1ee00ee755c6197c81858e3feae941eebd1aedc42d554fd03fdf2a83866172f33b20b9a0d7630fff23a4e69bf8ffe460e1985a973788b480315ff36f7ead395" },
                { "en-CA", "c9111a60882441532bc94b53fcef317fa1a285aceaa4c3178af95735337f241cf719655bcc7bf67f8368f4b8c6cbf0b31708b7a45bd40a153e7763170b0ea70d" },
                { "en-GB", "247a0e265e9b1a285e2c680838c422132380351dafb2a03e4e4fc4b918fe1b1db5d1a1c2013c7811d224fbab02f39c359b3851ae6de13cfd3574d3872c3a15e0" },
                { "en-US", "bf0699630525816c26c48429181a16b9784b658b825ba9a1cf2a036c8d2cdf095e07ad1719ec02360130f74a1a65751acbdebf28b8e17109b2a3d6ffdde40772" },
                { "eo", "ff84428655356ccb77aac36884ea5b6aeecac91362a689623bd81fcba7c4da8561cce1b7ed2b59b732f2cd4a189c9414fc67adc217e07cf422010f4bf66c14ef" },
                { "es-AR", "1a34ae853b56e904edffdfd6c7051bd8b662719bbfcedba2cdac9f6d714eb07e393c85819833d15d38a7d066b85a54d7c9e3ec80175b688059bb90622b87e57d" },
                { "es-CL", "3e50cf4ce494ce3e47aedea28e1cb6faaaee5f0969189b18a342bf48aad629cd6dbddcfb9f99991d936df706b558dc9326a857e7069d29881494f2a9a414b81c" },
                { "es-ES", "e6f0e48754e012efc0c0d1ba8aeae0fa9a37fe613c573efd5e47b4d75925188f10203554de89670c649cdb6326284b6f1e9f26d8d5b339ca815dcc4e7aaa0b41" },
                { "es-MX", "8f60a913f53da79e748c25c8fef08b8b70fd8d3c4cae231821d517f79f65e708e144eb826e704d2cda9842e4f18f9cb0cad5dabe18c52d6a740343db5d09d2ea" },
                { "et", "ccde17e6f6ff5a383ab88611e726ac01c8b41046ee679e47854ec1620f35bfdbc199a7433678f11965c5bc44df2a968a78497f99add3792f283d8c32d197face" },
                { "eu", "28b930a5b715114a8259ac3bafb7db591cc21ccdc7ea9061acac2363544a55e2aee731898e53c48c22d2727b3589cd1cb44575339088a02ac38817de919bc77c" },
                { "fa", "7d2e42c234a339f7b1d27189578bd48bf7328baddf18840ae34d8eedf6b09d07af6be3ac074000620a15be5d580717f6bb4c76922283d92a96d6ce7b7b7e4265" },
                { "ff", "a5d2bf84a8e445dac166abb3491fc3935726e5de37b403500c946ea4de7291f55990886602ead33936c6997eca1113f181e65cb9fefa518f90a11258822eb31a" },
                { "fi", "f482a88b501f9a9e86ac6656e071398993f5581dc89dec903abef9afd1419a57675d1a7eaf8de78c88d444043a4c9ee8327d74c2447e0f6c1770b72bd0d1cca7" },
                { "fr", "89ac6fe2db12dbe2dddf69567604663192a3f481ba5ee128233932e8f1c79d06c4010682b32bcb94ef163e348254378607581319c6b7e32a313a562d4919da58" },
                { "fur", "79ac0e350f561fe44a95fa284534dee33e66d5dfbe910a3a0eaf429c7b83dae5b783633c9b95e7d3d40ff7016aa53d87ac1668a37af6bf777101f407edf3002b" },
                { "fy-NL", "85d99280132470867f4d30ecf801ad4c676d0779e0f73f00ce64a3b80667c2b91fb0c7e320ce3c9f4bd32f6470928604b509d5d011c09b3c5d03a05c0c855fca" },
                { "ga-IE", "614c50608d5dd47ae31f6d148e88dc45de4a89ade2a7e22ec7dd5b1d0d5214c9718258f3bc0bebd2688e0893f32ec6d4838e5b5b9f6cc8047360a5470d791773" },
                { "gd", "e21c9a3d115ae04cebad08661485df7614db7db5d8196180afe7196edc030e6191c8cf5edd4d9197c8d7036bba41f138ad97e33ccd3cd37ccc6d1bdf606d4d4b" },
                { "gl", "03960152a82e554b42bfe75cb3ed380e80c395cb2803076b994da8a7cf0aefc279db5133f1b66cbbe6bc0ed1e05f7a4d00427b67dd03fd524565d4617ef1a470" },
                { "gn", "1d9488f75533ed1e4c3320307e94cb660921b5446dfc85a78c84f1383373a850a3829fa9c4a97320ba33fe00f8c203a0eaf17002fe468d18add5c19ff09c9b8f" },
                { "gu-IN", "365f8532b4546128e8df72e63d2fe4e8d3f42125161707b5e3ce13b702777bb0d9be687f42e6e74b9c613c1bd39ef46dd8e33d7acec87da50226a826fbb00b82" },
                { "he", "5ac2860b1147f9e4df4e8aae3bf9f648d85b1770b8e49a8ab112daefcd8f48e11cea3673aafb8d190c7faa9f7af761d06371cedea4af0da936efe94410266b37" },
                { "hi-IN", "1b7a3c5a1098d7ca568ba80f033f42181122ca3235c5c809f70574261ebc035aef9c8d9946acdb38c31724cfc3e4a117ea2773e1bf9e0889fe59e7aa5773a01e" },
                { "hr", "3d35eabd3cd36daf7be561ec48d5b7604b7da92e47c89472e9d5dd8a7489a689a5b15a1c70e52caf436481a0e64b47c2bbe2b08081e74d69f9fa36b9090dc155" },
                { "hsb", "1de62c703d08cb2c0f73863d7cfbf1e0d7cd80dbeb39f7487e2e6b2805f2768fc9b880ced533781c52ba8f59342c181e14f695afed932b2ea15b99738be71672" },
                { "hu", "852a1067e9d404d5b9ba7efc98c11b9c7b4c6a8642d555b9edf15b3b5c9ae7e33ddc3efbfc30574520dee8a98ea60b178ef6a8742aca029f85cab040c66feb33" },
                { "hy-AM", "e31a76599c86b954bda6670a07f0a2036f9554c0b59dbe37cacf4ed0b1674f2783579247975ce0292d108af9160e9a9e6bf638780ef750b90c3f23885b872f50" },
                { "ia", "27eb8c3e1357232018ee6f2510b25342a946483163c389f8c68802bbe0327d2df4d8d3717c4628a56ce18c0073c7f052abf21c726ae646aa8044293ca342560b" },
                { "id", "791dc331ec889e8e268242b4aab5ec74627cfa2d324c6061ba89cf502c39587e88abf9abff1b27ea8e142580ad4ef39f90e4423ae8162c7b188d65716b308d7d" },
                { "is", "f691e87c727eba057d58cbc0f88b4a80c11ec92359d48d0772938b63852fa88a5e74d7081bbe0730065fd89725864a4f7c602f3dc6ac0fa33e8ad980d665d109" },
                { "it", "642114084fd024546665374362b74cf8ca11cf3665768c536d0934fc244521dfe4f33575e7a03ad24a7b6235cb548f7da9e74f24180fc01e169e76f8bfc77b48" },
                { "ja", "5b8ef4b2722147de9fd57007d3c2c86d7da95922cd01e38ad64a173daf0f4327d765bb107f82ab5c6c8fafc8d06c7431c71b70017f95be349b299f22159d400f" },
                { "ka", "a7bb4956c927318821161d81fc0ff3b8c87bcfb65f57f83cd17df1f9d652248ba5c474327fe7ac2006368c321604b5c7cc095b1831e73d5c33e203f7155279dd" },
                { "kab", "588915694f24ffca349d778ea71044e311dd3729f6a138ba0e36622cbc24c600304ac61d4fd919270c87fb678429d055c56a0461e6811eef475cc11cabf16a96" },
                { "kk", "e5d6b306760abbe5177be2855c8a8087ab5a34d3a50d053f92fb868288a58d4fd0bcdfd7294fdfdf9e2e5245ca8cb308e98cdd6ec72332ea0d642e13d0852d3e" },
                { "km", "47548d52f68c4ae240b9ae55b4cf76768a6083cf89448237ad20a8d6f742dcd63e793e14056d35ad42695434c055bcc5cb41f0dd8d2e8ce30438f3d8fa612c50" },
                { "kn", "29d084d182ad602f93aeaff4a8b5ef97877f771dc3e84f44ead6b6fb3ea273d918397b6eb723d20eacb0b95a4f43c5a1e2f85bf85cf12429500d0afb1fa47b6b" },
                { "ko", "590d689c5665bc6d986cc41140926ac8fa50f717ee7297de87357d337ab5a1c694a232032247d8c1cfee8e75b41f4d17131531fba23bcae9d4196d52b57b77e9" },
                { "lij", "c62c73ecf1f721be6d257dcc2c965bde3694f5271d2e218aac2ecc61ada150d97289edf4b51cacc91e388d8d939abb4b369a96bd204f5b464636237444f01212" },
                { "lt", "12f26333c5ee2bb41a42757eee9da7a757a78a4091434a6aa3ffd7e4bf72861fb5d9cc90af563bca613c221ca880466a654b16b932465886db7dbfbb6ae7df9d" },
                { "lv", "91cf160ff7f5cfe06688eb22417c6dfff914cbc8f7110c5047b819b6bc78e2eea126ea8fe3a31211961fc0913f40c013dfbdd3fcf1cfcd62b670e3b8e8b2f859" },
                { "mk", "701fec2bcd4a6311188a1d86a233db7de5cdb7b624cb011604a0f7c942761b883ce70afd5e8dae6705dc94c6aab54e042af696148585a163e9104b9cff7ad0ee" },
                { "mr", "c5d6673cd7c5860c329c7baf931b5f3da4db5a0f81ae3b2b1ea626554a4580f5bbc64d59f05fee5665f3ef3cc5685673585de29a08cb544b1704cf9af3742233" },
                { "ms", "0640b56fad70dc45277565319cdf04e077f51928c4e51551f255be7e189d797390af86166b3ea1c6659cf0e52125ac6c3403e6d98c711f4f82cf55b4572b0a25" },
                { "my", "8e48c15b6c1f55333cfd23f6fae9096d3981d9935d0c05b205daf8ba3c77d55028fc09aeff14e4331b15f41cf23ce346abde529cce6ba3e8fc21c30476f04dad" },
                { "nb-NO", "c166a5237026c49797296541b2431f1aa4706c797cf3d6c0a6b88b6ccb509fa4eb9f23d51b0b55d8de36d7b8560df5aaff1dd60a5185de9ca8130751de7f2ad0" },
                { "ne-NP", "bb31ef0f911c4c65b5cfcda1be2eb33eb39d71ae39e11fa7194cda4d65f45774655cc115fae9d1c097fcefc11e1ce619eecc0c242e08ac1b3bb70e3fb4c45fcb" },
                { "nl", "b132a6ded5d1ab0368a642b1baf800a4d2a5652178991b3e89b0815bbbbc5819cfbd3e6c20790f158b914f16e17c1043ed7d752ed82bbdccd8c8d7ade17e1d36" },
                { "nn-NO", "ced447ee343a94d86d49e9e1ed1cab69a7dd667b465596679ebc614153466f091b640d51fae702cc50d570b5b45bae49de11ae1474f2bec2487c00d38cd1022f" },
                { "oc", "c65194f1ccc12f49d47bc06ba3b6c0e096e2bd67a119361a62e327d5bbdb4bc14029ec66ba94b5035b11911320bfa945f487467409690e42cf379566226944f3" },
                { "pa-IN", "7720f031abb92a6dae854a96edec9bf58b4b56cdfff637931feb37c69c7900ff6c26eeac67f6b254d6c1686f7c031754a2a7a62206bae2b849c3009502a6e0ce" },
                { "pl", "f395d2aa9a06307d71dc6930a6ae92df741d1cd2dce3b3bd34e737f9751647e23886bb31a72e61caf852397ee30c9ecbaaf1b1021948dbf571fe97b731bd696c" },
                { "pt-BR", "a90f228e48f92ca66d344092e9e642186eff991ca2623544b878809edefc464944b931905ba1e9d97abfdee3851206d47b0ce549f57f58c684ca3480d5850164" },
                { "pt-PT", "46b3ce9f098c410829f95d5cb55a370032f83d9a146f4cc2c0d1519b2f7faa1cb53d428844d6b06b1ec934a273cd27d7259273784e42fd72cf2aad0f3fa6139d" },
                { "rm", "94133c6c9450e82360f20746d501031b81a0dde8f15b6eabf6b452be47b5b32aa2df64d4c473d4934d0bff815e30df7da4d5c00cdf8afff3ee971f1b7e43c0a4" },
                { "ro", "b83a5c649f4bc4abe1589e5a6715d0648c3962951fe15cfbb57a769fb0bbf9564c036e1738a2bc947b6840e2d0e8d88485d4d86e6e80d123afeda2f6fa97f3c8" },
                { "ru", "44225f5a9b3d524991bc6243632517477f4276b414f0cc7601ce031377c781caa6aa0735279ce47d578942e5f4a56760c93a8cbefcbe6a01f32cbb84d3416297" },
                { "sat", "a29a152132df91d742af04df1507dd2ca67e2d137f01388d7bf6ac16f46b7bff30a93de5626f40812d758545395634b7853955f8fa8b6bae918761f23c8dc51f" },
                { "sc", "96219a13ffa88c1bf81a1c124da69ab046c3c159adfe7643eb4154e83d8b831da3d988ce3d95ab358692aaf4bd67c797881de81469c9bbe9151bc8b8fc0079e5" },
                { "sco", "2d05459a85458c7ef78979a2f41ad3ee76557ddd9e0078c8551241a104eabe6cf6c09ee231fcf04909a1fcddcb6b185507eeee65e61484a38c34747e08dbdaf7" },
                { "si", "5e666124cf82d39bff11fc319b0002416350402380a10f476ad5337516bdbd51f38e8e0d387e1398410bf85f9c4766210a80c688cd8acf639f49d9bb16be71b2" },
                { "sk", "0d73429e0868d93fef24cb9d1fc15a53885baf678530b22b835251c71ba855136826c99fd73f9ba14c53f96f1b378772175d1ca73eac37d69995ccb62a365e88" },
                { "skr", "a8d59641e3fdf0dea38c123990b2e70d08ffdf1843e3988be3ce8e971f537a937ed513125aec35ef866562fb9e4932aa739df7cf3559945488bb616596f175f9" },
                { "sl", "44d7f09cc6118460acc10d92167ce3973b02a29cf7ac83495de5363b4e213de524cd2ea179af2a2c4b80a4e685c812240f5b4b9f7a5a9aeca666a0b8307e450f" },
                { "son", "6fd2d8b70b1deae3e3ec34fb932b5c509ee2bdecee2b1947ceff8a9e2a3af9b498270e14f37d5ee93ad486072ebcef2ae09690cc071efb3f50223ae92dfb3e61" },
                { "sq", "1ddb27bc1bf6552c2f45c27e0cca5659d4a230d4da13165cdad1c19751bcc640a9ce5d3289f831227fe4952b57b59ad337621444a88105a4c41414c945a4e6b8" },
                { "sr", "ce27ee66663eef686d4dc28287ac89a3161ccca5267bbf13ae16a7425ebc76f55bd386172e0e090422bf8cf7f4bda55bb19ed622f6693d8a8c182e09a2e7e420" },
                { "sv-SE", "e4ca2567141e330f8d47167d09d861b3a268e11ae2d9e8525d8cf1894ac4c939e848799e736605cff55abd39af67afb1589a5e662f3bde320bfd214eac133dd8" },
                { "szl", "9e60f635a6565236ed9bc3e90af6ace5a4944328f58a2ee261da97db933791b09436b5009049ccc32782c5ea8fc10a060fcd664d6b7266010627a6b7a6415db7" },
                { "ta", "0c26bd674cd5f4c5aa0e45f2c76e41b8e3502b2baf88981ec7a6cf98e66bde80858cbb24139a5665319e0252df353045a22b8e0cbbb5bf161c2266b8d0ec3c01" },
                { "te", "c0ad48a7f3177ab1ed3c30c032aacd7b5046a990955e0d6cb9b945a7b260351f1250d10d11eab147519b93128c8265c442f7d968f840c54efa2421824950789a" },
                { "tg", "1ae47d40506ca4933366761603a639d3c5758f7e45e4e0ae51ae7356a740c1aeb91c6ad1f9d1a07767ea4324482bc3c4d76a7d065dfb35569b6859adb7c9c810" },
                { "th", "245f75ee18e5fb3139f93987c4a119d55aa0650f66a582a8113977965d5ba71ae402d6815c15819b2e9cbab4f48594b502f2fb4e9671716081f5ba3385cfb64d" },
                { "tl", "73a3e726c37327f786fb3c0d45ee75c761506595a8cf43a910190dd1c20d0f1631d70f86adc528d48ce6c69d78f31c85c93f22be72621b0083ce49fcf81b4cc7" },
                { "tr", "1320549794c503cac8ae340363f29e1eb0acb332997c3c5aefc88c76c0866b0afe4c5c75fc414cd6234b6f066b3aaef12b88cd3245e734a7c92f9be1d0ce6391" },
                { "trs", "9438dab540e6acfc40e71d0aefec1c7f6e9d96d24b61fc24a28b9e603ca3517dae35b805058b356d0e80a0d972d0e2c6dd21a442b614b46238db06d7f00145dd" },
                { "uk", "d4430135a3502bf0497eaf80cf86975c43a7156280d42085a7cbda41a655f0ca56679b1d510b8020e46470d8302daabb4cab8e72b8647d1ed40b3bc2551e3878" },
                { "ur", "2e154231353af59535f7a7e346ab6993d4857eba714af8bbacfa7a35e695a7110be3daa0249cf589095cc63db475e833055a04916784cf3bb9c70690f1f99a26" },
                { "uz", "6fd3f1337288716632f220d6c82315ba21d51f87291c044c012ab6485d608ea1774d472d1188f3c370cd64c5c275aaebb24c6703f846b3462288e4e68b459179" },
                { "vi", "71ddb0a32f8e9aada22efaaed3ca33d2cd69154d2ca1390ab088ac34ae080f974a82ff47c20daeb5e8407d5c39de0c52d8e07f7b2a9801395731a2da4910f387" },
                { "xh", "06b7d14bb4c35ce9acd5acb6e049b8d8b6ad6e8bb9ec46ce203f18f4b5812514ccab092cf220b2fea1e454c295bada6681799cc2f79b703d921a9b07da261218" },
                { "zh-CN", "80769c48306048dce63a10cdfbd5f6a63df96a9c14a35636ff5132c62ee9b498a0ccad79205435fceaa0560adc0c7e92c6605b890f9d51924a0ed16aa8696218" },
                { "zh-TW", "b157307e28a56d47a93ca7eaa2ff801d19f08ba93520921794d2637aadb87240f6f665f81f19b1c9a21f7f6003a0fd20a448bbd7a9c19a7042425f88dcaa6b99" }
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
