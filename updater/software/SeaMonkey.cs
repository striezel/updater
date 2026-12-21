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
using System.Diagnostics;
using System.IO;
using System.Text.RegularExpressions;
using updater.data;

namespace updater.software
{
    /// <summary>
    /// SeaMonkey localizations that are supported in version 2.48 and later.
    /// </summary>
    public class SeaMonkey : AbstractSoftware
    {
        /// <summary>
        /// NLog.Logger for SeaMonkey class
        /// </summary>
        private static readonly NLog.Logger logger = NLog.LogManager.GetLogger(typeof(SeaMonkey).FullName);


        /// <summary>
        /// Constructor with language code.
        /// </summary>
        /// <param name="langCode">the language code for the SeaMonkey software,
        /// e.g. "de" for German, "en-GB" for British English, "fr" for French, etc.</param>
        /// <param name="autoGetNewer">whether to automatically get
        /// newer information about the software when calling the info() method</param>
        public SeaMonkey(string langCode, bool autoGetNewer)
            : base(autoGetNewer)
        {
            if (string.IsNullOrWhiteSpace(langCode))
            {
                logger.Error("The language code must not be null, empty or whitespace!");
                throw new ArgumentNullException(nameof(langCode), "The language code must not be null, empty or whitespace!");
            }
            languageCode = langCode.Trim();
            var d64 = knownChecksums64Bit();
            if (!d64.TryGetValue(languageCode, out checksum64Bit))
            {
                logger.Error("The string '" + langCode + "' does not represent a valid language code for SeaMonkey!");
                throw new ArgumentOutOfRangeException(nameof(langCode), "The string '" + langCode + "' does not represent a valid language code!");
            }
        }


        /// <summary>
        /// Gets a dictionary with the known checksums for the 64-bit installers (key: language, value: checksum).
        /// </summary>
        /// <returns>Returns a dictionary where keys are the language codes and values are the associated checksums.</returns>
        private static Dictionary<string, string> knownChecksums64Bit()
        {
            // These are the checksums for Windows 64-bit installers from
            // https://archive.seamonkey-project.org/releases/2.53.25/SHA512SUMS.txt
            return new Dictionary<string, string>(24)
            {
                { "cs", "29c5dcf95fa65556beb80f5bd1fd97750a09bc89307db2fdbda1b112291a85ea93c0dfd093e1be72ad67af06deb96d9afc7cdc3f5d293a03cf2a4906c675bd12" },
                { "de", "baa14ba17914a5f919ecb80dbe7d7049ed1b7b2dd4241d8c6c88d009ebfb9ce1819ccc8dea7f7f75cd9cd6841c57ff93cdf9ca2af3cd4526a453a7e97ad25714" },
                { "el", "c11e8c3580b9af9f83a4bd46dd86798ccdf655b2bd822182bd7b5a1d34db95828838a54ddd3836f962942e56c6baf8a79d571ca8149ccf5f51a10d589dee4037" },
                { "en-GB", "754884a7af23ccf37cd52a817dcc20ba9d436f5ce79e2c4185325e25c9f7ac70542bc77b527c7a5065b5d3c02d663167a6fb507414a796e84d1f311a24ddfe73" },
                { "en-US", "6603a70f2742a0e55301fbb83d18708ceae4b75b6ff489ae87f2d2eba195e08be6c8c8e1cc332293035adf86ddc7bdd91244a0d371257b384b0df45bac18054e" },
                { "es-AR", "ab12e82e1e154f8345c35aae5199a12d04e43e9c10c79f3dc23cf62e0d436a24fd7e1f985b3f2fc02e39b7a51ab478a05ad42ecf8e4d84b4986f467efae5f8a4" },
                { "es-ES", "429834fdca9697f8c30ebffae6a24949ec13ca7a6ef65f1659adb9fef2bf14b0dadf25a5e18a10afb04f87ffd1dfa6bfc8b7afab5255d09cf4f94253f1eb437b" },
                { "fi", "be307d268561b2a3ca6d7ca315b8524cf1e8ecf8eceb89180d25d6f296bd3496cd26fda7aa84ed3a609a8413e68c557f46a614b8f6ff20e770a0fdd1a0bbc250" },
                { "fr", "619f95413f6d4a4350e66f9e8a9f125536a2e9c43b9ebbc2d59e2832ac51745aad877e34ce54349f62812df6f8d3b93beda3e1fb497f2687659c931f7b9dbc0c" },
                { "hu", "54c499a1c7c5f37e77e5c2a793ae4a8f7948b5da9f8680840e6b8ea0b024c2a85f6de676793c51e7254bc47d1e049ab681f758b81efdf44218536f2844bd959a" },
                { "it", "421d6e87dd9684d76287489a1d0ad6fba67db53e2f1b45abeb31ea381c6ce6fdd2c1429f6396d7345a0b1abb8ef5e9478fd546268ca6b96d77bd5ce3a9923294" },
                { "ja", "c3db103c13b8e5beb17dab2464ad21edd5db2865a86b8f5ae11afd040aff97eb7a532ad5dc31da5a964552c27b8d66bf58959216e367e73662b52df3faf582d6" },
                { "ka", "23d98f17cb02152bbee5143cd0893daa3ed8c53817bf79f31e782a158cce1363543fdd8cf5d5b7647a0c328c8a06fd45e9d8f89c2d6a4781d726eec6d9bebfc4" },
                { "nb-NO", "04296aab97d87f932a54e9551fc9ce4d3818f92de684a0ae10e0a818c15a697af1d9fcb8f1d5adc87823da26ead6939676c718034ca536e70327717c3e273bc2" },
                { "nl", "5ffe65732459d5e445c8e1005dd24b88b88506a91734ef47ed242a119c964655212b5a15ddd97aa31f1e1d007d036add4561e7e2ddd8fe4107e45e63b0d637ac" },
                { "pl", "31af99231aeee60b4fa544cf05a67570aa295bdc82dbb06ab5f9d77c899a3fa968a5d8040a68b8d943d7699b513c5d66a87d41e7aad585a6d512666f6bf55929" },
                { "pt-BR", "5cfd0a377fa18f29befe8bb7d39c86e0b9afc95febd13f0871115544edb2a860b36ae755373543917226032509b55e50fcad92a1fab9c7ceffad870dc123d553" },
                { "pt-PT", "45ad0592fb79b4bcecac632bf5777903c8c0a2583f388b4766975319cb96328ca2288e4acaa515100f77381753df0f5e0006494121ad7417880b6da9645c1578" },
                { "ru", "f1837421563e105ae9e51660eeb78ea6c54facd089ccf449ade5da5c94f5a2fab2fc3dfb9ed72af4eb6204c04bfd38389fa4e601871239a89e2d844fd2e83d29" },
                { "sk", "684443132067d6e64bc30c371a8a6b4820d502fa70d61ad985a88173a2e432fd97bd54fc9f36c5959cbac200e22251e2a2ec8477af7e999f40c0ab4d70343c0d" },
                { "sv-SE", "d7a199641bffc63a207e11ce69479b071f1cd8f1c954b1ea8cd3dd373cdb01fb6b01eaf16d60717a19e9f85d0353c34d4d3e4792905a4614b4957c78518a7b9b" },
                { "tr", "443c099cdc4cf4441b63aa6bb26dc05d1a7db6a55aa7654196992f426a514c19bf9ea747e615ba3afea20b30d79a8998f1bf764001e5420ad552afeb09064d80" },
                { "zh-CN", "3167fa9eaea2a0f53a66fe8514d19d0392c6c24d6d2997cefd9c9aca1dae948b0b3bd01a6b9d95c4123838a3225af453430ccbbb1d9ce73380f24b24c615b3c0" },
                { "zh-TW", "d3bc0a2eab5b100a282ceb421dfc829ca9a2bced8420deb02de18ec6a6563e34344c6ec137a00b820ca4fc74b532aad3c53e6ef7ec3b5f7b9d0b063791b3e4d3" }
            };
        }


        /// <summary>
        /// Gets an enumerable collection of valid language codes.
        /// </summary>
        /// <returns>Returns an enumerable collection of valid language codes.</returns>
        public static IEnumerable<string> validLanguageCodes()
        {
            var d = knownChecksums64Bit();
            return d.Keys;
        }


        /// <summary>
        /// Gets the currently known information about the software.
        /// </summary>
        /// <returns>Returns an AvailableSoftware instance with the known
        /// details about the software.</returns>
        public override AvailableSoftware knownInfo()
        {
            const string knownVersion = "2.53.25";
            var installer = new InstallInfoExe(
                "https://archive.seamonkey-project.org/releases/" + knownVersion + "/win64/" + languageCode + "/seamonkey-" + knownVersion + "." + languageCode + ".win64.installer.exe",
                HashAlgorithm.SHA512,
                checksum64Bit,
                Signature.None,
                "-ms -ma");
            return new AvailableSoftware("SeaMonkey (" + languageCode + ")",
                knownVersion,
                "^SeaMonkey [0-9]+\\.[0-9]+(\\.[0-9]+(\\.[0-9]+)?)? \\(x86 " + Regex.Escape(languageCode) + "\\)$",
                "^SeaMonkey [0-9]+\\.[0-9]+(\\.[0-9]+(\\.[0-9]+)?)? \\(x64 " + Regex.Escape(languageCode) + "\\)$",
                installer,
                installer);
        }


        /// <summary>
        /// Gets a list of IDs to identify the software.
        /// </summary>
        /// <returns>Returns a non-empty array of IDs, where at least one entry is unique to the software.</returns>
        public override string[] id()
        {
            return ["seamonkey", "seamonkey-" + languageCode.ToLower()];
        }


        /// <summary>
        /// Tries to find the newest version number of SeaMonkey.
        /// </summary>
        /// <returns>Returns a string containing the newest version number on success.
        /// Returns null, if an error occurred.</returns>
        public static string determineNewestVersion()
        {
            string url = "https://www.seamonkey-project.org/releases/";
            string htmlCode;
            var client = HttpClientProvider.Provide();
            try
            {
                var task = client.GetStringAsync(url);
                task.Wait();
                htmlCode = task.Result;
            }
            catch (Exception ex)
            {
                logger.Warn("Exception occurred while checking for newer version of SeaMonkey: " + ex.Message);
                return null;
            }

            // Page contains links like
            // "https://archive.seamonkey-project.org/releases/2.53.22/win64/en-GB/seamonkey-2.53.22.en-GB.win64.installer.exe",
            // so let's find that.
            var reVersion = new Regex("releases/[0-9]+\\.[0-9]+(\\.[0-9]+(\\.[0-9]+)?)?/win64/");
            Match match = reVersion.Match(htmlCode);
            if (!match.Success)
                return null;

            return match.Value[9..^7];
        }


        /// <summary>
        /// Tries to get the checksum of the newer version.
        /// </summary>
        /// <returns>Returns a string containing the checksum for 64-bit installer, if successful.
        /// Returns null, if an error occurred.</returns>
        private string determineNewestChecksum(string newerVersion)
        {
            if (string.IsNullOrWhiteSpace(newerVersion))
                return null;
            /* Checksums are found in a file like
             * https://archive.seamonkey-project.org/releases/2.53.18.1/SHA512SUMS.txt
             * Common lines look like
             * "be06...690f0 sha512 40284320 win32/en-GB/seamonkey-2.53.18.1.en-GB.win32.installer.exe"
             * 
             * Version 2.53.1 uses a new format. Common lines look like
             * 7ccee70c54580c0c0949a9bc86737fbcb35c46ed sha1 38851663 win32/en-GB/seamonkey-2.53.6.en-GB.win32.installer.exe
             * for the 32-bit installer, or like
             * c6a9d874dcaa0dabdd01f242b610cb47565e91fc sha1 41802858 win64/en-GB/seamonkey-2.53.6.en-GB.win64.installer.exe
             * for the 64-bit installer.
             *
             * Version 2.53.22 dropped the 32-bit installers.
             */

            string url = "https://archive.seamonkey-project.org/releases/" + newerVersion + "/SHA512SUMS.txt";
            string sha1SumsContent;
            var client = HttpClientProvider.Provide();
            try
            {
                var task = client.GetStringAsync(url);
                task.Wait();
                sha1SumsContent = task.Result;
            }
            catch (Exception ex)
            {
                logger.Warn("Exception occurred while checking for newer version of SeaMonkey: " + ex.Message);
                return null;
            }

            // look for line with the correct language code and version for 64-bit
            // File name looks like seamonkey-2.53.1.de.win64.installer.exe now.
            var reChecksum64Bit = new Regex("[0-9a-f]{128} sha512 [0-9]+ .*seamonkey\\-" + Regex.Escape(newerVersion)
                + "\\." + languageCode.Replace("-", "\\-") + "\\.win64\\.installer\\.exe");
            Match matchChecksum64Bit = reChecksum64Bit.Match(sha1SumsContent);
            if (!matchChecksum64Bit.Success)
                return null;
            // Checksum is in the first 128 characters of the match.
            return matchChecksum64Bit.Value[..128];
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
            logger.Info("Searching for newer version of SeaMonkey (" + languageCode + ")...");
            string newerVersion = determineNewestVersion();
            if (string.IsNullOrWhiteSpace(newerVersion))
                return null;
            var currentInfo = knownInfo();
            if (newerVersion == currentInfo.newestVersion)
                // fallback to known information
                return currentInfo;
            string newerChecksum = determineNewestChecksum(newerVersion);
            if (string.IsNullOrWhiteSpace(newerChecksum))
                return null;
            // replace all stuff
            string oldVersion = currentInfo.newestVersion;
            currentInfo.newestVersion = newerVersion;
            currentInfo.install64Bit.downloadUrl = currentInfo.install64Bit.downloadUrl.Replace(oldVersion, newerVersion);
            currentInfo.install64Bit.checksum = newerChecksum;
            // upgrade 32-bit installation to 64-bit installation
            currentInfo.install32Bit = currentInfo.install64Bit;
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
            // uninstall previous version to avoid having two SeaMonkey entries in control panel
            var proc = new Process();
            proc.StartInfo.FileName = Path.Combine(detected.installPath, "uninstall", "helper.exe");
            proc.StartInfo.Arguments = "/SILENT";
            processes.Add(proc);
            return processes;
        }


        /// <summary>
        /// language code for the SeaMonkey version
        /// </summary>
        private readonly string languageCode;


        /// <summary>
        /// checksum for the 64-bit installer
        /// </summary>
        private readonly string checksum64Bit;
    } // class
} // namespace
