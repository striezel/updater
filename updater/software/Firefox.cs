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
            // https://ftp.mozilla.org/pub/firefox/releases/161.0.1/SHA512SUMS
            return new Dictionary<string, string>(102)
            {
                { "ach", "3c6dc4f7212111c72e2218da828b3dd62e3afd81ebb6df32b80645db6c0814bfe2bf0a5b0a37ab04ee5935eea6b4e5b17ec646345aa00f43c82c3a6269947fe7" },
                { "af", "2ec327f4967c9ad57926b1b586878d81e83d70ee4f8dd36e4951718cedf96d626a3620b3fe187a4ece48ae1d2711a288edf007bcb3545581facff1ba35b3856c" },
                { "an", "e3afbfbbfc77e09ef366b4615526da62f31370ad782f0bfdf900461ca64e42777fe3c900789cadfd4023715d65848af8e9a91c99112fed102d3b4577e1414aef" },
                { "ar", "bdf182f13d984238a6fbc59d60f007bf80cd21376e36aa96563974f1a7a7395ad9891a9d513ce11ec3407680c1ca05aba58282dcc640136686d5c2d291ab9a26" },
                { "ast", "4d9e96614dba1eb7fae3f1c21fbc3859e2f50834c160bf5131d110f9e0fc65030f0ef73e1d65e3cc1e09e4d8ed6eee822a2d7053b604f1a64909a802fa794ce8" },
                { "az", "91bdb7b7c98b9c188d13ec60064adc505a5369c68ae21ea8cf3450e5254c8a00d23de07481d38f8041f922975a137b2d93502858abd8c14eb09e9979440b3c8e" },
                { "be", "442a3bb8176f6dffd23baf8524658fb921afbcb2fd33038e917f7ee2ee184267bb502889a6e37f2399348fc7f8207e2701e39853d301ed9011495cb946bdfcb6" },
                { "bg", "0541f070f3bc236cc87ca76d5667bf1bd4634ebea817323db31963a318f4cae56a44cf4e1d31757bf7f46dba0ed0a904d9028459b73440706fd9f97bcab2e6a0" },
                { "bn", "12deefc867e98a27e57d113785e9173a14ee35f950bbf18b2c536c98ca3b2d89f778786a50f4c20d68aab040439753bf2fb78c310e1abe28c8fd4bc84840e158" },
                { "br", "5c6af6426d383f5116047a57ffad1f970145e680be1d529c73993c91f0cc389267e654b5d6143a501b863ca28dc6f73605e0914bc3a4a9686709158f3569bc62" },
                { "bs", "a956f81ae70128c1763f1b39ceb031fd7a8a4707387eee6ae37ecd1b59fc11de9ede1fbfcd3c0ed586870bd59c1aa67f2c26827d37e02ddcdbd2a0efd786b23d" },
                { "ca", "5de1e9d11e9233339ef73621a76d422abc0f71a0bafc29a7538e4bca1489b798fb84cd8c93b9da8089ea7fdec45e38ef0239e35cdeedde022db8be1fe33bc87a" },
                { "cak", "f122484186743712734d759f7cc2a868286383dd3791e42289c4785ec20ac846fdafaed13e21c2845833f85c4604a4556dbd5987330e376510674004c9751474" },
                { "cs", "4e7d035298cd59f43306e786f4438954b8d20358c8862fe34cd76d8794df7e04715a2d03d8f36cdac71e9f6abe1cb2e43a7d464da75394e62cfe768c5b8054f1" },
                { "cy", "3a761fe093d0c77595d4926d7b6ba9546c510c987e3bdb38151367f8d122dbfd9329a0819f8fc6d8d8d0a12005c0a782bd665240583739922a983262ba748e2b" },
                { "da", "ceca3e0e12ae383f51ea1a6bb0a2e089ad9d407a5fa111fa5417dc138a2b55128539972f65c8972f06bdcc42a330db2224b980a31bb145475896340de18e0ee5" },
                { "de", "5cbb92ac184c5cee1ae60876b19e088373d4a2de3b7b535fcfc0d68f5b38d9d78973bbc62eff91e4e85314a8d1f1ccc8b0162ffe706eac8ab86c754fca480a5f" },
                { "dsb", "32a8a0512962ea0977bcf4c08c16677c3c87786364eebef127f7cd55dd0649ff163c1b24c0ce3af07150c1842880bac90e43d77a4bb97852604e2147d76c0bab" },
                { "el", "5803b1e15e03ed4bb8e07662b855b8cd2263347b9c51797325215630064034308944130eff70e5c3b78286bf324144e1f7ddeec7a9a02de0e35ea6f1cf71679a" },
                { "en-CA", "456e36ee4c3493791e31deb2812e6e0ac1fac7a4370c662b0ab128d4af401ceaf45a951c20f97d5b1e15f48dca01b55001b4466413ea2bbabf44ff89e026369b" },
                { "en-GB", "9ddc8e453e9068e5396a8c7906ede4f46ff93f1ed52306fb65513012018580098ff83cea7d2ea3c4f219b258dd79e02d8a5495a2363915d81e20d5cf77e800e7" },
                { "en-US", "7f8209f8f89378a3efb1eb643c987fd02962fb958aefdc950d0f3f43ba76f4d4864dbcafcbc956866704dfebd5d7debf38e6029dd12bf3f0a6b6645d9114ced4" },
                { "eo", "e7cfe21743d453dc38317328611fac8454158d07c3ef15b4efc9e8055e5c9e7db3379e7b0fc35978d01896f583c4ebece55349bd35949d649f86d5df48d6725b" },
                { "es-AR", "c2c6692c482e9a3ccd7ac852e3a2998244120b098e1f5c7d0f18c572ff2b943ed4a90360b5cd41b5d30a3838fbd03447b0ed5e50627168b093886736a1133394" },
                { "es-CL", "51e4c7498b1276d1350da336c91cd9cb9ebdc2e8423169eaddd56a8c55270d788ae2c85aca889c5af27c4963b4a429a3624307ba7e7c12a24619a29fdb58f962" },
                { "es-ES", "849d61fa7034015e74ec92182178636bd08721c90038f7cea42a8b741e6176b60776fa3b2245daf1696ed9e31e106539056953683f2c286a40725b7646ce45db" },
                { "es-MX", "2408d13f94284b5346fa02e71cceb24446f5c828a5c02d11bfd9b26b01e6c332e45053e95b621fd82acc0306e230926c0e5b0663d13a477ef9f90c8d688a8495" },
                { "et", "b45c5a73e24ee80b4bbb3d47ff94b23b3f2f3cd8cae72d2010b8162b9ed76b526b8401ae57dd726f2f61cf056415fb8fce7c3866490f7acdb8496c51272ecc37" },
                { "eu", "77966b5fdcbfd41e59a44c01f3094583c2a8ecbbbc9983d5af110758d6001ad1c47ab16d4b94699dbab28c5e0595d6e46804f889f64f958e6e1001f712634518" },
                { "fa", "544c9d6695db1b6b86ac5bdcb3b674a7b8e0979388f765e790af834f0315281c5e681776b77533c587178bd75361596dceddb311fda428cc7fb1409d9e7e3911" },
                { "ff", "a48cf9ebd5105e398b464ac478bf4d535230eaa37e00ccff8d10494b0cc5d9d644f091cf086fadccb0fa4b4520d31370cae67e8567ece15ac254729581f7ae7f" },
                { "fi", "0ccf628f81a9ccd99218804492688aefea0a7c3da097d87fe0456ef08ee9f2c01a9997dbd2a629a51f0ce5f00e12648e35d409986275c3729ae5cb0806782784" },
                { "fr", "852dbf29f9553017d1af9d5cb9323844a8df1fc12ae188610f8d6cd671712deedc491c1a7906fc7c01864a6dfa4f22fc4d4bb5b5c80821bb8b8a90661c25a2dc" },
                { "fur", "0711a65d97404e0f78447141c3f904a5f85e47c5680b3189e25140c09e2667b7451b306d225483323dbded0a50dfc95354c8f0e2a910e4fb1ef1df7264d84877" },
                { "fy-NL", "69ece4c299819df8a8a61fa3396820dccc4c8ff093502620d0743580e59f3c88b35fa9be433302a0bad6036c8ab9e3922c67d098f5c763794ae3d05298ffc9f9" },
                { "ga-IE", "828d0e1bdffd4dc0d0e11d44cd7a0e166563addab178a274febd77e938554b97fe9f9aa5e3ca0804baa5a763c5e3cb86f1b41c5863c864ab6545281bc9bfc49f" },
                { "gd", "0faf62cee88632a34a0c8e3254b17d62371e1fe87d17535037945d2ea53249852c44a4e84a24bf1a3add50f141524f262b052c2bcef06090baf42673795a7f62" },
                { "gl", "771efd1124481f502ca02bc99216299038a310e2025fac9e325fff3e674ed1b136dbf3f0b5b6920d302ac99a6a833f9fa38d6433ce42e8bb8a41682400db4ad8" },
                { "gn", "8f509c47299e5207506cfd0af25c77db501a8d393ea6c3ab1cd4cb1c0129e5c2ce66429e8156272b3b7c415e084eb33abd7c6ac50dd125b893ba95e4e639343c" },
                { "gu-IN", "ea57fcb2095dc0911a5b053adb8bd128712b890d77cc462c9dc439daa08ca49c21cfab4fbde9e6edc79e90239ba7d80514c66b31fd466211acf3de267368474c" },
                { "he", "b3b19b4864c4689cf7379ac194eef93330ee5bd9ba20024a21e26e10ed5d7ed490871be77e6b46641691762ee24fac1e3053e7d3080d44358a07e0af2eec06eb" },
                { "hi-IN", "ee8af5302e932d5bfb7e99e9de35f6e1064b244706c05bff43516bde847c29678ee7f66a96fadb54f5e5ccc3a5283a89954a0eb46778aaa3c29d39427a3b41d3" },
                { "hr", "2af1560798f12c47f0dfc7fb777e9edaccdd2bac95dcd0b77a4224aed8885f60a235433992943334eda36110c5fe9a515d6a8e469264a93f1ca873f9c77da0e6" },
                { "hsb", "9043a7418b419746d9461110e587f6da5cb603f491e39553ba2f62494269eff010e4e46a71229e83ba9215a5078240724a3e81e4e5d2e2b3f0533a1a634fb5e2" },
                { "hu", "dc771266cc6725c51a283e3d2a91c1451e3cd928ef674e81f9f6d5ab84104a4e1da7dc1ba747ffcb2073c032ff23327ac138c4754823af5e4aee66feabb253d2" },
                { "hy-AM", "fdfd0494284fab891de26f724a2638c52ab7403255ae45de819953c7d43995941ccb4a66b06f61139a11c015a4a1ab8533a8bebcc7d794f65904f13659cf02ea" },
                { "ia", "6bfe96d2bd3ebafe3bdc826565c1c12bb47dcb27de27755aaa3f863eb743216e30cdebb6c9dbcfd1724cc667f78951b8f402dcd2cb76f5d48ee561ec32a97144" },
                { "id", "7d0ede4bcdc2fdf58cb4787aa2689f6dd960992a1f56409f56ae11f22a14fa6e7e495a3d47bd6762fc4d56dbd9799ff0900597f19596a2a6920365171cc4e056" },
                { "is", "4e2bf1b4a8bf33a3dce112b98686d7311031ae631f05a88a19566a29ec7e8ed7c25bf5ca8a20d18eeb81f9a13cbdbe14d2eb6cc49e929d75af84b16120b683b0" },
                { "it", "421f80c3fd723519e223df5073927d1460cd67d6cd0e9250e0e028e7597859a2e10276bee334f7e95663960d97ea7d7f42b0ca9f1b09e381bd881f8a74922347" },
                { "ja", "9048cee02515b6a9a49a3ee749da4074d848451790895fc5ff121bfc138916e69df7ce685f61f46ff4d6f38d128d7680d71fc86863490631ccd5890fca0a69cf" },
                { "ka", "f525e73439835cf1a319ac16b010b254ad2581999af93f279262a4bbf9957ab47c23b11cf02d2fd5c05c00047cb08c51de30f2fc0f81a95218098c30c389a46c" },
                { "kab", "ff2214dd4accfd3e211e36c4bbde0faf30a6bb49b60c2cfbff1a358e066a1fb58e1e6b1771d8f3d458fc2c01511f422f0847349a018b74337455aa270f40f53d" },
                { "kk", "834bd14a6e463d624794df2e096a585b089b90819ea6b821fc6da53bc044063a4241bb691d71cf95b7a6fa60448a8de2f07d8c359e12d32670d148e116402cdf" },
                { "km", "eb8d5a25f86a332d070fe79907de4b518928e2fc9bc2f20757df4aff1a26e935203db8503a3e6bb538b056b8419d0677f36a2427c748a7559808896b686a3be9" },
                { "kn", "c900ec9e5a529c6c33be99e25cfd49272c306b67ea0e46512b3305b1b3954628ecbaa3d5345764552c45cfe1820a456bc333ec3e735b462eee020e11eb4c688c" },
                { "ko", "2119c9175121f4313a0e9e40becc20e24b7702f73626ef7061d41d85ab10a8d44890094bc84b8e92c1a8cd3ec1096f4150db0bedf888d64246f1243bc893304d" },
                { "lij", "e4a0dcec926b68fa50d51681e42f913a33482907260af8744cdc96594a184c09e8daf191df8d8b3344287403811e4afabf337b98aad728aace815f9e60c4741d" },
                { "lt", "052dd101a1cf3ff7f8578e1722d3ddca7092654e36bdc8fe9318ac18e021e4d02f83ad5981a18216b5f91735fdddc6bc8151317e9a681aa336f32f3e78c39a57" },
                { "lv", "50f7f1589bd67a3a78fea666bca5e53f715303acffc70c38689f853c4265fc080e39109e83799d6aceb5eaec3a55818c412a73cc4a0fda14f673cdce45977e3f" },
                { "mk", "aac7476bef434548fbb2274c36845e5bd821e8321129b3eecc13954ea1253c9395ec1098714c64201ee443543538a1c845da558cf53592dc48079d5041b9da2e" },
                { "mr", "d9687d39341e9b3c64878268b19d46863fc7fb89cd8c9831084d4ac5b7f385ced0489a56ea2e805718117c2af8bcc8f6cbb2b34f22888c67c40ed8bc663ca8a7" },
                { "ms", "36dbf24176baa93bc8e3f25319febab773170cae02781cf64e0278675787ce805ef7599cf00354787c1c22bfb7250707b7140e73cf849b80791bd061dae07afe" },
                { "my", "930d4444dfe1b0865560aac2b409f6a2ff922aad2d38885b9ed7607bd5eed63517c4c29017d7cde9c43f2c2d92313f6e6c73cb19ad4dd5ade6a963175edebdb5" },
                { "nb-NO", "c9e73510a7aea33d357602a9b849a1fe080d9ad57a1dae6a7913f8ecf71d0914be8e3b9ceb1b8246962b77c9c187034fcdc96e5195353102c0f8f3cb24d805bc" },
                { "ne-NP", "9dbb70cf42c603ddd309f35f00371c5247ef9c81ad4946e05c20f869a70587eee1bd7cf84efdf3dca7288ae5eb1570d0ea3e878c2a5ebb98b1fb12d3edfdb4d7" },
                { "nl", "85866fceb68f5c0396e6c7c6e485d4bf23417557e6882dd75331ef00aed2808c5d2fa185bf6f5376af020a5e9ef869d36936a219d9e6745521fc468ae09eb00d" },
                { "nn-NO", "3200e138febb07b28701348095acfae2b4e11324d7032c514afdd64bc4eb13a014ac9437ca03ce758dc09dfcefec0b83df3f1dc4d004bf57ce21802e05646831" },
                { "oc", "d35e9b8f1c023dcbf7f0be71e43ac7ca3031d58ea46af9841ac88bf4ef3a3c5afcba423728f5ee1d0d617d3f2377e83a987e1553d24c619193e3c5e66092e5c9" },
                { "pa-IN", "830c325a19dca846f922cc36df82b92dedd40509a7f647dc1cfd5e50cc5ee9d0fabf104706d961f5e9dcd2544e35afe8aca2c2e16fb9c241df7b535dd681bc37" },
                { "pl", "ed61c28d5a75a3a664e2b783aee501f240a6732d6c42a632a2d3c8bd657969df383dc1e2b4c3bd047ff108b1acd48fa165ad25313e8f002629de6cebd976eab9" },
                { "pt-BR", "5e66c86a3d4ba18c92c3e83c32e6b7cb31a0f97ad19e0f3489a67fb266d16c5cb681971531ad8b28b52a2eb99f08f896e2559fdf17bb30aaa26c22bcc5bdfa09" },
                { "pt-PT", "0922c22ac99dba906c86f74684333e1383d7e58fdfce284131aa3993562c962fa2e8495af6d4f61fb7c4d33e5437bddad8bf139d5a78a7924d2318591a158d2c" },
                { "rm", "49cf4a678903040fcc853504c0a0b4a3dbf8619a55734ba759be47706e9ad500bf5c300ad831667e26e68799e1ee39aa887c5b272ded1d67203ced4576134807" },
                { "ro", "5a81b2adbf770116b7fc4b0b9dcda9f961d87f4632c36fa8357e9e01d9b3798f6ce75371da9b3cc9f6ebd3aaf474a421f70c652fb633532bded110f3efc77d5a" },
                { "ru", "313d8095a785a773c53e9f12fd9d1880a8702cea71a0dcf8c81dba8aeaf3c747e301afd4664d066491cd2e2fb5f019314e30ed9a584769562a6b1604eef7b15e" },
                { "sat", "a29cd094a025fd607c77c7bb40a5274dffbfff0bfee38df219dd2c868b693d7f44e640e1074bf73089726097c1865b52f7f485794ae78ccb6e20f45b74d5252f" },
                { "sc", "87f63fc4211c381560e2a1732a5d2be80ddcdcd78592145e2c16bfcd4b033e0b1102b23b9c83105a51a72f02a2de5d9bedb6e639cdae0d88b2e6ed91928f840a" },
                { "sco", "4ed959952c4c3e4f148869f0e294b439bfd93db9a13a308343853d2456c246ad554d34d099d2a2fff4e5ec74b2f529e9f674ae3ff3a7623cd629f065098d0fb3" },
                { "si", "9706f4839f30c5334e8b2e860cca795e9f9bdb339589873f7a703200160776840b2e44ec0d69ab040f9b3f12cb456bef85e71b5ed0f2fa1b562b0cb3590a41a7" },
                { "sk", "69cd11c565362f86af509c7592daefd7e172ca90febf4d52511ebe964d77cb5d200324b31f700033655b47d2a6fad4dfa72459eaf487ed5f2d4baa3ef7740975" },
                { "skr", "a423d828e2ad568ea3e1d1fe8d6bee7baa730a46ba9cc4364cc1a9a9ca830af48d1efc42a8a795881ce289a3b5e8716d4ce71632fdb7565683e943ca1347ce69" },
                { "sl", "85f5b697b50468401862d864ef286aec0d4ec60c501229ed03417c1e5f5081a09608075c1446fe82cf6b2d4a57cd1cfed10b9fb1d260e529394693baa2eb6294" },
                { "son", "373950c27f58986dcd3cd380d960988636b8680c2f0c1084fe87531a3d8c237e56c55e4f50e6fed4ff72b4e734b494f4d8fced1479e327689f717afec27d613c" },
                { "sq", "6aaeb2758e9582e75c993d627a358f797b2422365d006be7c3cdb34926ed43fe1d88a0b803c9e250e08dad02cfe324c1d239d3d3a515b13cee8553f4626835de" },
                { "sr", "bc41c6edadb61e1cb1796e4bf309868add3d59d60958400557856740fc166d915ed6f3854457181a9a801194f40b093d9c81771927fa68b931a22d26ddb4d4e2" },
                { "sv-SE", "4aa91c8e617c5c1ac1687717d919ae022c036b1a750272814fa8ac140362612fc915ed8c0697bacf9fd0f0252d391065748bd735307e1ea7e9567063021defe4" },
                { "szl", "55c2ffb3fbb6f78518aa4f57159f4e53bd754ecba4e222d31947d6da3643cd663adbd2bbee6da02e7b1f306a27ff20205c3749c1b1624d4b3909e90b569069a3" },
                { "ta", "4b3234a850b063b1bba87872cf3cbdca55e7087200db332aaa23076a53e07035dab4918fb658c6996fbc79e8eab332e03e31b3deb3f7e1fcdb39be5a254aed08" },
                { "te", "954d1668530b6d5dd9c92e423704f6e03b372c7a91d15f9f22199170549c4313f5d4f518dc9d15f2782c2f0566edbbef9f6d00c548b92977d89cd781ac58031e" },
                { "tg", "7ebbbe41fcd36f4640627ae0bbc4b3b00386983b4b347a4747ef9b264cdbb3b694fd0be8f9c9ef34066a16a527dce453b1f00722a6c9906ee1bda24d3f437a2b" },
                { "th", "3e6e8e7ffa4b6e2af3c2e1112c1af4da0d6c748d02e40afe79b072353a7d98567e7a4e9ce9f0635692410863e9aa3695585b89bcce83cd0c47a7c561182eea18" },
                { "tl", "7775af0ee2ea9a12719a5bde9cf9d346392c759ff21700cf268b7fda2197e40f4ffb069d15e5c68667dbc9630e8b8ef65a24d7cbfa16e93e27acb85d1651eaf4" },
                { "tr", "257c4c342f1cd9204ac588bf63536e8d095f4f4a580d4580da7e00afbc06521f9d98726a90611b8c2b8d224e2da1ef843863f2d3851eeeaf3bf4c4d0070ffb7b" },
                { "trs", "f77274f9953c88a2569c69ec4417c5acbfdd471bead860cae3afb3106842c8f210612c91ba68c0139f795eb0ec30ec4b34bef37a88c5437635b0349db59073f2" },
                { "uk", "335171b34ffa7b4c7cf2030c4bcac9bcb48b9673b983540acb8c42fc5b3fe0ab1f38ae009227d777effdc0d2b1c7de4b75065c219b92dee909054bf127425251" },
                { "ur", "f12424aa9d1b2c45d94c683b7d29a21c0195dbc5461833eafc4f72f964b478883631a1702954540d6ea25f4a5228f21bdfff9fa88cd3d40ae45da6efcada7e63" },
                { "uz", "c6d8b822b678b0585d55a4955e76cb131f2ccc0b4a9d673d9563dce55be950de7bedb438c155ecea4a030b67c6669be04e2225487c5cbd0e6151ad973c08624a" },
                { "vi", "4c84507e4d219554f7a862fbf3eb9636fe4906a8360f58b3aaff9ef0498cfe2ab082ed06eaf2ac73ef53762f87466258ccfef785806f5b4f481cf6146c451f28" },
                { "xh", "f99350bf1d0fac8fb87ac41f373fc713c0ca421659d88bb2ba70a74dc11152e1ea727721d48126ecd74ba1b75c7e33cc7578d466b715bef9d744812f4b6b2b92" },
                { "zh-CN", "11b1b21c8231ab32591d66599069e85a301a0a8a50afe9dcd326106b42f465547043a0fa66789522abc2d7ed025c2dbc13fc4724296c48ed703b7a5eba6b4ec9" },
                { "zh-TW", "efc7e84a5655bf277389dcbb409d71a1a227afddf0aa397a9c0cce90a2c3e2043ce7cc5be221ce253d6b725886a2279a6d6e70e462c4a17ad153ba414ec26f6f" }
            };
        }


        /// <summary>
        /// Gets a dictionary with the known checksums for the installers (key: language, value: checksum).
        /// </summary>
        /// <returns>Returns a dictionary where keys are the language codes and values are the associated checksums.</returns>
        private static Dictionary<string, string> knownChecksums64Bit()
        {
            // These are the checksums for Windows 64-bit installers from
            // https://ftp.mozilla.org/pub/firefox/releases/161.0.1/SHA512SUMS
            return new Dictionary<string, string>(102)
            {
                { "ach", "b18774cc9be5c66198657d72f3f7f1084521ee9583098a40c4bea7edca2c6e07695a5db68f588cd4c0bc524170b9aed5884e5181a974b5f19d4f5019388be9e5" },
                { "af", "9514cb009ea52cff5d180ce464542370892523cb2ec62ae85bbf2e2fca38810b962ef61709b8f667fca98b59fd1f829d2b785d6c35e2c82d0c02df0b24a05f50" },
                { "an", "91a9bcb514deaf5b094a40930a507cc18a62b6c02892bbe16ab66db31fd9405fe7c079e160af4acea68cc48d3885e047dc08211f25fa51ab73605dbc4f5873ad" },
                { "ar", "113b60af0b0888fa28b3f62ec22f6a14f4fb0b06fea4c284ed2fa9249fa985c6127c737cdab26c5f5944754693fb4ea39adbb2aee375c680e041116ec1b93482" },
                { "ast", "2db6399cf5342d77e1a943b5748622a94d4e13653cd9fc5e1bd84f5ca59ee4759fd7792a93e29807972c557b5e0ed374ff9bf9a20a53c8bc0473107cf9ceb82e" },
                { "az", "ab9837a476316c30a572287142a68ac083a10171ffe5179d6fcb2cccac1c53e8aea31b008fb667843dd5b75bd82cf82a4a3f8d944bbe4f78234827d2c6e01eba" },
                { "be", "8ac06bd3359e69ffccfba0c2caff1c48daaa1393a968efcdff85a398ccc25fce11369ddc790b02e18f9c524af7d855f5338a3d851e8748ba6e75f37e71c640ed" },
                { "bg", "800e6237525c4280c3328224c597e54cbc89348004a962f3e23b5d4b95a8046f582e27f87e0dc4982929d80178674e1e677f3632e04fe737c8ef41dd562108b9" },
                { "bn", "b52144ac2cc1f827ffbf0c812437c07e6c5224a40187d86c3203aad550906d7ef93484de5200f6f1575d79b5884327d7a228fabf1b5ec512383c50f6e2b3f572" },
                { "br", "ac573632883b730da622a2b52d65667c9cc452d640c8872729311d53a6839e28447b4cdffc80921989e88269d45fc6c061f374d54d299abf43464066dfa7e0c9" },
                { "bs", "7dddecf0889b415fc4bf33a021a263a0b6051fa4d5d6847909088c77db9ecb5f6a6572779e49c0eb32b3f55807928ea1bce7b72bf8b330f6796c0440e51d66ab" },
                { "ca", "df6abb8a703a67a014b198a11d97bde410ad1668c4d8936778c2e0a44ea5b6fb3348055ccd1779f87c02eda74cb4b3d376bd229c36eb61599ce45e96972a334b" },
                { "cak", "a9b6a09ce1e5fb0ed9d29a739224b306463b41e9273774191329d1f6e992bf19a070e73f16b68aa24b3d753d3452a9aa27dd50419585bfc442c612d9e5768098" },
                { "cs", "f67b2c467cbae86970a177ff4387e032864f76ebad7107a317884a9b8efc64c5b8a6e462aa8c5d6182f964f77854e35b69e61657e9e54c029bbd2b98262c6089" },
                { "cy", "108aca201ec928be32508ff62285f0b32cbf9ac5abe2bfb5320c324d28b015ddc476b500b038d7be3a8bc3648b020f16857582a88dfa23cd7d87247a7e688193" },
                { "da", "732d0e358b242ac673564ca281f0433cbee90f8be49f04add42689a4c929de75e37e0e3a554cca0753186c9335ee240e9739074dcec17eabf4191de1277df137" },
                { "de", "f6b7cade6cf8f31880cbacd1b1313aa0ddfdad22a0814d5f676c466083c3eda97c45d966a99b1407041d745cadb8428c053922eb5654d6bd191cd39090b855b8" },
                { "dsb", "99ff4e9d6134c1e61a98de48a768dd893e7e7a800bac7b8e968c4552dc2cd08563ac76f18c6b7f3eb382b35c7cae55bd1070056fea5f07dbdecb342125058bf1" },
                { "el", "e179ef5b8a3ef45c5dbf2070b57ae7f06f0dd9fdab05b7fd97abd056e570a901ccc1879f22333bd197a342074adf977e318fd1b255b35d842bf07042e4960fb2" },
                { "en-CA", "bb61a65e09295fc971cce545bb4992a08c905b27828930c47d4877cb6b66842d6d33ae142ac54550bef52da15fa1a0e4ad4288eb7d802381ba56647adf815a28" },
                { "en-GB", "2c82d0e7fa33e9ba5eca58c635fb900fc9442d66938212ff74c5c19f3d5257157659995bbb55b025f9ecc547d4fd11f38d60779f1a0b29afe1a6e21a4ef384b5" },
                { "en-US", "5fe75133890859aa83e96cd1415604a745a449c4be82dd1c9da1bbd322c682d56649b02f1911350426c179bc272af384e1ca9bf61c3c6f91677e601ba32303f5" },
                { "eo", "d53128affab9907baa8866a279751963faee883db96b0dc1fccc21620b39fa3218c38edbb9a63bac8ada4fea6a4bfcc3013582a52abd76a559704adaf5418930" },
                { "es-AR", "76d4ef12661fd30fdc040f1d7471b60c42c112d7bad3774fc4c7149b5a471c5ed2e7f042cdb7bc1a1f00b0961b72994937cd7a6053f1c8e33324f1c22e963c42" },
                { "es-CL", "58b61c56988994fd6f24c4243dddc8efcdbd0b965c87e49505b94ed5998afb43d70938ef623fe8860d75f2f7331a73543f0c82b6ae67e001f560a04c7dbd4830" },
                { "es-ES", "34c9cb7250fce497175cdb25c1035b930e892ff80adfc342411a85656e690c9cbe231ac2ecdeb5a80ae1a2a9b45c316279b4524523a0f5c2bc0a14585ab0574c" },
                { "es-MX", "1e3dcce9e4f6b135bc79ec0d6a58ebbb75a5d5fbfa60ed763346fd1abe63f394476a2d5ce4733b872b2f5010dd97f0517cddf5d3a2a5aac52860c7ad8e5d4223" },
                { "et", "8b778621275eedf4348744a9f3b78b505acbb7e0e5df5ff8d76e265e60ba22a9af80496cdea2c52d70970604f6ef5c4be1555229b92e92e9a8002191b8c7ae48" },
                { "eu", "bf7a11266a5384fb23bd9aa4ef741f07aa7417cfbe512fa5483d79d60e11566e137493a9db27a772e8297749a21172c2c557d5bd6850483a642a3175297acf22" },
                { "fa", "bfb65ffdab615fb0afbe606246ddf9b26884244588e75a3959edfecb31693c4f1ac557f04c5bfb201ac6975f83d06c95118dd82c59e16060ecd1e98f0fe0246d" },
                { "ff", "993266c6f23b124e768588266a633ed3e1695c1f591fe56d06b7bdc143ddfe6d2e6df355ca93de1695c6db7300d0e2a8ee6ff1fd7764057ba1effc2964c977de" },
                { "fi", "51bd06a31eb22c1a51b4d04904ac08c24ad5b34b370a9696ff12943af78b89ce22892172002df01724a7eae5bd86ee6e193913a366429b4f645f7a57047fc449" },
                { "fr", "deb9b940a389c0eb5571c9d779b45deddcd8963d7f3dcb73570ddd256b77a616b2625f586b6d89f8cca00df35bdeb689767d7349033c5b85638206ba10b0b8c5" },
                { "fur", "16dfc84671420166fe81803b44a83ebe3e5c3e63be9cdf4f18d9496c5d4db6c7ca1c48bb2ea96c1dc59881d477350438f30390bcec46da94e60c33f2e81ccafc" },
                { "fy-NL", "5d76b12353e9170486c36b12f19739852f3e54e40afc23403025be4f9031f0d06165ac33ad6f43eb3558586886dcb8d65a6116fa09fecdd0c6d272fcee4ae143" },
                { "ga-IE", "cc136cff859a351cc617e5447c0f4bfc47cd5dd124c26b39b79e6a4143b7a2f86c4a3a6b8f53451f45d53cff46b3580e3d6c0b57301ac585ebccd053dcd39957" },
                { "gd", "466a3dc858267fbba258918d39e1c0bfaf6977a27b9f7ff51faab0e9348e3901f84ec78c97fcabad16ae627f6df256c4e141b8e92ca9058e8bab9b74af11a5b4" },
                { "gl", "5f6ad6f6f9b7391156883cc7e6602c4145cf4d42cc1c336c7e9ae67bc2dbf48f53bb018fe9b3fc575f5af6fa17c6c9d8f57e628735a2aab965987406e6ff8048" },
                { "gn", "8d353e1f12e18218aa2e7928844c3b33fa2f437cb0114d9a49b0d02eb83e5d65ffd9226549b10a7a03a86b4f67c15f60c293ffe8f6ec6d3959f8a4873db17ff3" },
                { "gu-IN", "2b126b9dd4bfca98d06ebbbc9dc9c5fef87509ce0e50df2c7a3efaf58e7f023a0d58ff4ccff0e3406d1afa4a501f8123d4a7a7e104c8f1798d1c5f5354dad1b3" },
                { "he", "f6200e45846313a77303637220ae941c02a540641e8a053ff572b427513f102d7946af53a70adff4331d000dc84a27fd16944e71c3b729386f78438ac85dcc4d" },
                { "hi-IN", "5a19cd1be6692254e02d2bba8c3937eec98ad4cca89e06cc4469aa85c95e1658f91e8738b622a1c5d9a82b854e1a3c25056f26eda86f593e992cf3a2f76c9303" },
                { "hr", "ec075be790f653ead804a5667345c2bb9c75b4fba2feda4255522598695053ce64e881e4dfe6a912e876a8c5b0bd2703e4bd9f6fa344688e1b46e51ece269e62" },
                { "hsb", "dc8f9e61507925e699fa5d99491f0f59b53b007bc8a751126069b6cf15e3c7d7b55ec954663df87365f9a7927f54c1a1d2763e3af481d2f5c63071287e29712c" },
                { "hu", "39f33db603cbb54caedfc6ebdbfc8d22379fbfa0ed6c61832127652a90ad87910ea21fd2de4f20cb645de717bfafd0fc72d59620d06cd9d6f9bcf91610987fa9" },
                { "hy-AM", "1a8588358c2bf975db76db5a0f0e60a70f77c3a6df7bfd053f3a0ab2d20be3a04131b1b59a067a4118c2cd854a336a7e9a0f745743a73f4708ae096ad9126629" },
                { "ia", "f87de371dcde57e9b5eb0ff92c54f46037943c5240fd69c6f43482107cdbca9d60fc289193d34edfc179c3ee4ca8b5298d2388228aed3e9c627cd19c9450fc51" },
                { "id", "909132c0dcaf7ef9b8b4fbdb9746f1338725d18363c8a9b91aa6f8f10b1725f224e2f3105e53bab7e71ec4e1f802f60e501ca8a1fb788558fdf28986e2c1a448" },
                { "is", "63c82f44e923cf616fe0f9cee306d784260f192b967bb63cfcad193174f24c12ac75dcf9d9123986fb146e62fb605fdd28837517f04e9b16987bdfa163729c8a" },
                { "it", "a03b015e1ca6ccc87bbec0c013ef78f838b4c5374f2f7a451b70593da5f4b52acc1b99334d98a11b567b25b37587394c4430e7f960f4881d51ca2831647f10eb" },
                { "ja", "3b61329e39dc074cdf0a3303f630bd2962e5108fcdb1fad503b10f53c1f4105ad294f59bd716c574f905397a2b8816699e2222136652372a50a07e0700b3521b" },
                { "ka", "60f3efc79190e20dab2ebb32dc756f83160d1216bbf99ba8ce6442ee84a8939103516efc1f857f81e7fc4a6c0bcb881579855df9fd8d25e8ac84f54b3a1f88ca" },
                { "kab", "27ecf23098da83bbe8a59af34bca43b55808a532b68defc20f60d3ab47e251ebb719d3d8a9b29c264b54fba9d288adfbde76a5b8eb5f60a94426ad68943eced5" },
                { "kk", "dc63554feb91e7bcc92e148607de3121a7e9e74ed8f728fcb8317d730b90ac97b7a37f134963c2459a642acbab434019f3c0fba08544b47b1c10399aecd0be01" },
                { "km", "d0516b68473b53c8e8db09a927c9960a30977fb2e5e2c977977308deae3a730ca8ca406430d01e4f56c4eac025c65b71a94db080249325bd1f663d6fc590e8d4" },
                { "kn", "2e34152016b6694ea654407df3e62dc61d072b7151f4d0a3d11d9e0d44799415742314d8105d1f91cee43962097f727e65b3863d1b107a4643c866f54b920e2f" },
                { "ko", "cd9cab152146f63fc1878ba461b5c9fa69b07643f2a8f80112fb2b147fae06fb32f96f583311dbdc03d1fbe97606ae9ec5dd0be503db3739686c1143faae4a1c" },
                { "lij", "0ffd552b041cec508f680b712b9a1259eb76d158faf2ed1aa2d749cc1ff3872e58cd69707fc13046aee793ff87d7b25b3c6b46843eaf94b1147ac77431b052f6" },
                { "lt", "9dbbb4a7b89471cc8f75e689d05572e354c949784a3ac19c4d5878dce1781bca0e9e15d3a45232657318b3cd7c769c89a725e5be89430833d2fb90036acb1110" },
                { "lv", "77b626f5d7836e1369f8f34b3d0cf96169fc64d48f1b336c4e1a865842dd63d09a83b30d5d684caecd38fc3fe24730becfab94d36ffb9a3ef9c9bac12b401356" },
                { "mk", "38a09915fd2edf0718943aff8ab5d449ec53018640ed0e744ddff9e7e851329b6a0ecf49c8a741c36c536544b3e7d9541cf8f345dbaedf4bc684de4650ca9ba9" },
                { "mr", "8f1a5534353f1a8f321b6c58d097d82b41dbfde5d19af17cf6b46affdf257695e4e529e297b5142e0c3cfe25d52522eb6f9523acac3a2c5203dd768c54169cd1" },
                { "ms", "ba412e15a445c72479b8951419ae142a9c98eb196c75877eb702ee2b5192dcee1260525fc847ad9810bfd8a3770b1f366b0781e578d24bbfe18ca9dd8c39bc02" },
                { "my", "af4ed75907dc2c7b5c99002540fca63c5cf35d70b7041c8670fd960399ae84941e4020f4bafcbc8d31f86384103bee23656e273887f21052cf4b5f1972be24e7" },
                { "nb-NO", "ce1a71c371f12b258e902d168daaf366316c49cffb4d8a2763d1866f73173cfdde9e5cf7e589efdcd88ce2ed7fe0d0822bab1fb5294ef83fd30e0f11988cff3e" },
                { "ne-NP", "c4b7e0e3b1960120f49f97ec48a5d9996f4d6b63eecb7bec824d3ba4de350bc3f824c0c7590d3f6dcbb3bb7574269d32dc85586b20d2ac485d8e92cb805413b4" },
                { "nl", "f5779a07c800af0920697792960539becd6317b535f6690a878b88ca7aa3b1c952f80c40bdae0723654a965c046e6ebf204c36edaed98e9f0991bd0cb25cf645" },
                { "nn-NO", "afb87374be24d27d6cbe44bd4aa89ffcbdf1b2a4a10ad2f9c578972b86e7e4db24742d8ce8e6de1207cd58f9faed68703070a1464466a436f2b2400a3646270c" },
                { "oc", "ca05a2c03f84c05beed04aff45f063538cc3f3fa8835e33a99299768747e88fee6fe3763ad9642e09b840b9c0f7ec5204f1b3b13c1fdc2150ee424d962f6512d" },
                { "pa-IN", "ff9f117b85e154fedcddd37bc571e247107961a9c9e22cd97716a1c1a23def17c7f7a036564d67e6ab84f5953c5511ef8a848e94075b39708d965bcdda7fde73" },
                { "pl", "77e836ec385f4176982922f63ebd1f65d79db20f5f30088e3abd4cd23f27f0c18d32ae30472b00185b73cef8ec05240c752c8e392d529e8fddb800ed42c777a5" },
                { "pt-BR", "a13121552db21b65f6e42855e8945fd32787d283a2c536c4a842f3a3b8313dea0078abdb635023e8621b44ee068b3fbbd0abade71e624d2ce6626ad61122bce7" },
                { "pt-PT", "d608a95f3e55b6d86f6349a11a1b6fb96f456922ac20d435280ccd629416fc3b5a71c86d67407db27bc52f967c1eef54505e85871864db0b415e8e2fdf3f00a3" },
                { "rm", "7d94383567f32d3e7595d2ffc79f42e9072783a1f0d473517081b4509dc743fec0ba3fcb821379a3c3dbfb8737d22b3631e1abfd414197f25b033629607776d6" },
                { "ro", "30aa7d97b20e4865951bd9f1bc2dc8547d74cc8ef6c4dbfa46a2fbb96dd45bf057d378fe6e867f3088c1ab3d4f0e3dac8d262115d0bf7b0c68eed49e2d6c9fbd" },
                { "ru", "0a20c9f71c986c0162dcfee6878efa48a5534276f0087a113d7d1754cabcd09e8e6f976ce91570ca5c792a979249ba859c94953432a448109c299515f8a40c9a" },
                { "sat", "d4b3b8cf5345f7c6eafa2483f4c73394109fab2f3b442ae66298b08b147d5ad7d8cbd530fd58dc6064447aa3efaaa048badd5bfc062d64833a84a9e5f3461505" },
                { "sc", "1ae70074ba50b728562074333545df24a2d1aaa5fc446ca76ee704979c317c36137abae0d9e2cc7795952a2fc199a092a5c2b64cf9b23321cc8393c88b7c7dd9" },
                { "sco", "c56c0141a5e91b1362a3f7dc364f5cca93ac45dfd682a509c3696288e93d0d8bb48d12cb318f9d30a9b68a5a4e183b8b8702987d2b2ba3c6cfbf1f145e1510f6" },
                { "si", "0a89048445189d76cf0bdec90b2c662e0373c1648b4c97ea174db0e2c38746a33c3398a4a92694826ca5df84a598254b0e76c7ed1131ac215de7950bd6c9d2cd" },
                { "sk", "8dcc6750fa6ebf95c7e7d00fdfeb0d74cd87818682ece85877a42e868169a4dee647c9bad280ac36e7240ce3450e90998bdfe13832cc10044aeaa70e25545a08" },
                { "skr", "926ae1c8e0f15a5437efed68b5e39d2634295b85f0d6c45e4de1faf0bf47f2bae9ac42f58a5e0c502a51431d9253a4cea669954dbec3baebdf42a5f45ebe301b" },
                { "sl", "1bb494b9d9180ce814d1b24e21a4b4c53a96b8a12ba4c34549835d921943ffa078aa7c59515c45f2f1c5f6e31b9be0281d3d4963f738ac4aa0b58b4b4e91a7ce" },
                { "son", "34ca080cd3864d3cb0eae76b50ef9f23618e5e574063d2d290bbb455bce7edab39cf96f6cc72e163b9e93719711dbb11b078bb01f49d1ab755a3117aea927b29" },
                { "sq", "2d3c4173852b14ff531dbbf186fa7d1406211a707d5b709f79bde7a6fcdb1441600ef2e13bed33a7a32007754cf573e05718d86fe0a625048e7b9a85999027fc" },
                { "sr", "51fdcaa7a05b6aafa5c3661a55a221826267eca852672b21a0b07e2da0a187d94a9a147964c94cd4da9825f103f21b760a82fc032f9662c6d3ac057035ba8d3d" },
                { "sv-SE", "aa9ffe0b71f0b002c28591690053225b12802522b077605db8ce7fc863522c6ad9d299601a996d86a19b1971a84de9c54684b0a33276025ffbb317e512350e17" },
                { "szl", "bca187c132401d0015a093cb23ebb2f042235f387f735aaae7c6c2c5c07f50744ad8de2b73e74b78b50599928f0447ee9ab7b88c5a40947a09d4f34ff04da3b1" },
                { "ta", "17c4533f871f1adf2e1a6fcfbc90a88f41679279d69fb0223ba5471a53308557e845369c7ba5af59143ce8a254487563f462a14e0251fb0280ef13dd4d8b72e2" },
                { "te", "ae5880bc7e77ea1a39d3f656ddf2e4b09471de0a447d0fbd28cd6e7b71f559ca017272d76cb808b6303e45d58abee91139c605351df9a73a07370217e8ec9cf8" },
                { "tg", "bbcbf88307600cfe3f24229f31456c3d576685bf6fd6cb397b7e5c228bc5660636820cadc751f4290b8178cb6a5bb014756d9f9ee3c2f19daa45b110a75a38bf" },
                { "th", "9635e5055c39cb3e6b236cd1bdd05622be1a6d116819974ed1d6af4f08ecf91959f4ec1d23a7552deafd92dfe5db4ce10993034974a9f9ec36a20467a59c445a" },
                { "tl", "b1ec2e00d654876ab52041b4004ac444139c7b3fd4379a7d0457d4698ee5d596e7a91c92469bbac53dd8790aeb2951b619fcc182b3a9e9a6d3b2416edb878c76" },
                { "tr", "1b56101cb42e994dcb26a7eef0c90268818162ab6424b3b574f939d8833890963eeb265f41c5169af5c23474fde4402ffdc3dd225622c66a58ea9ed5d6cb62db" },
                { "trs", "4f842962df842fff0677d9865f82ed65193090b4ed254bfced00e42a004a516465cf671721d6c8a0bd58e2a30b9d5e3834d49dd5129e7a9b03f3a1cf46eadcbb" },
                { "uk", "bb1dec8aa2cf7600a828c0383dfd7ee77134b4f074eb42ce2800b8abaad67e76eb3d6f903346fd4a35d3b9877cb5b31e1aaf0f88023720ff53e2caf636acf672" },
                { "ur", "3d33639202e3e3dd29fc3239d3d3719460d20b2251f7b3bcf8e05d4377ff62799a9c889330795c1ec360dd5d0a95f7f5776534d72dbed5edcb2f1c16858e9131" },
                { "uz", "95cbb5211a64066e792f96224ad47072851b865734d892d0112f19ad0e0be8ba1af19709e6f8308d88f79120ea5ea282ef222bd11fcf0b4848537df4a969ca40" },
                { "vi", "4ac93ee7fbc2cb6bd6bc61d7ea5b91211d27087b7cb841a298c291a1526ec9cd6002382c21d5e196535a3ee490b785c803cf65dda376d6f07ff3b44af25ebaa4" },
                { "xh", "445f326776e2a59fc65573186a2c5f5486a2dd2fd92ab6b232a16698c03cbb87bb531da5bbb0c4c4fa8c94ae6b8bd0edde077875be9b3773ceb9c25f2a41a7b7" },
                { "zh-CN", "19f5a55b0b381f6110f7a2217a4fbe7b4d245f5a93268bc2e420022c752ffa913560bbf5f27c18b499a80198fcfaafbe173a8c7f1818392fd67981f6c7418d41" },
                { "zh-TW", "3eafc54a734cdbbd2dfcc01b0faeb274b9a6a162156430aa6f2725fe3d7a6d3bf2e2c8e9caa126272f7913e69a51bca5db7883dad7d6f11902609659e48d70fe" }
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
            const string knownVersion = "161.0.1";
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
