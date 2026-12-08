using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Drawing = System.Drawing;
using Forms = System.Windows.Forms;

namespace AntigravityQuotaApp
{
    // ============================================================================================
    // 1. DOMAIN & PREFERENCES MODELS
    // ============================================================================================
    internal sealed class UiPrefs
    {
        public double fontScale = 1.00;
        public bool autoSwitch = true;
        public int thresholdPct = 5;
    }

    internal sealed class OAuthClientConfig
    {
        public string ClientId;
        public string ClientSecret;
    }

    internal sealed class AccountTokens
    {
        public string AccessToken;
        public string RefreshToken;
        public long ExpiresAtMs;
        public string Email;
        public string ProjectId;
    }

    internal sealed class AccountValidationRequiredException : Exception
    {
        public AccountValidationRequiredException(string message) : base(message) { }
    }

    internal sealed class CachedFileKey
    {
        public DateTime LastWriteUtc;
        public long Length;
        public Dictionary<string, object> Snapshot;
        public double CachedAtEpochMs;
        public string Email;
    }

    internal sealed class AccountStateSnapshot
    {
        public string DirName;
        public string Email;
        public bool IsActive;
        public Dictionary<string, object> Snapshot;
        public double CachedAtEpochMs;
        public double CacheAgeSec;
    }

    internal sealed class FetchFailureInfo
    {
        public DateTimeOffset FailedAtUtc;
        public string Reason;
    }

    internal sealed class ParsedModelQuota
    {
        public double RemainingFraction;
        public double TimeUntilResetMs;
        public string ResetTimeIso;
        public bool IsWeeklyWindow;
        public bool ResetExpired;
        public bool NeedsPostResetFetch;
        public bool IsAutocompleteOnly;
    }

    internal sealed class AccountRowItem
    {
        public string DirName;
        public string RawEmail;
        public bool IsActive;
        public string Main5h;
        public string Sub5h;
        public double Bar5h;
        public string Tier5h;
        public string MainWk;
        public string SubWk;
        public double BarWk;
        public string TierWk;
        public double RawEffectiveFraction;
        public double EffectivePct;
        public double BindingResetMs;
        public int StatusRank; // 0 = usable, 1 = exhausted (0%), 2 = error/uncached
        public int IsWeeklyBottleneck;
        public int ResetBucket;
        public int ActiveRank;
        public double CacheAgeSec;
        public bool NeedsResetRefresh;
        public bool HasRecentError;
        public string ErrorReason;
    }

    // ============================================================================================
    // 2. SECURITY, REDACTION & ATOMIC STORAGE (AccountStore)
    // ============================================================================================
    internal static class SecurityUtil
    {
        private static readonly Regex SafeAccountIdRegex = new Regex(@"^[A-Za-z0-9@._+-]{3,128}$", RegexOptions.Compiled);

        public static bool IsSafeAccountIdentifier(string id)
        {
            if (string.IsNullOrWhiteSpace(id)) return false;
            if (id.IndexOf("..", StringComparison.Ordinal) >= 0) return false;
            if (id.IndexOf('/') >= 0 || id.IndexOf('\\') >= 0) return false;
            return SafeAccountIdRegex.IsMatch(id);
        }

        public static string ToSafeDirName(string email)
        {
            if (string.IsNullOrWhiteSpace(email)) return "";
            return Regex.Replace(email.Trim(), @"[^a-zA-Z0-9@._-]", "_");
        }

        public static string RedactSensitive(string text)
        {
            if (string.IsNullOrEmpty(text)) return "";
            string r = text;
            r = Regex.Replace(r, @"(?i)Authorization[\s"":=]+(?:Bearer\s+)?[^\s""'&,;]+", "Authorization=[REDACTED]");
            r = Regex.Replace(r, @"(?i)(access_token|accessToken|refresh_token|refreshToken|client_secret|clientSecret|code|csrf_token)[""'\s:=]+[^\s""'&,;]+", "$1=[REDACTED]");
            r = Regex.Replace(r, @"ya29\.[A-Za-z0-9._-]+", "[REDACTED_TOKEN]");
            r = Regex.Replace(r, @"1//[A-Za-z0-9._-]+", "[REDACTED_REFRESH]");
            r = Regex.Replace(r, @"GOCSPX-[A-Za-z0-9._-]+", "[REDACTED_SECRET]");
            r = Regex.Replace(r, @"https?://[^\s""']+\?[^\s""']+", "[REDACTED_URL]");
            return r;
        }

        public static void WriteTextAtomic(string targetPath, string content, bool restrictToCurrentUser)
        {
            string dir = Path.GetDirectoryName(targetPath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            string tmpPath = targetPath + ".tmp." + Guid.NewGuid().ToString("N");
            byte[] utf8Bytes = new UTF8Encoding(false).GetBytes(content ?? "");

            if (restrictToCurrentUser)
            {
                FileSecurity sec = CreateCurrentUserFileSecurity();
                if (sec != null)
                {
                    using (FileStream fs = new FileStream(tmpPath, FileMode.CreateNew, FileSystemRights.WriteData, FileShare.None, 4096, FileOptions.None, sec))
                    {
                        fs.Write(utf8Bytes, 0, utf8Bytes.Length);
                        fs.Flush();
                    }
                }
                else
                {
                    File.WriteAllBytes(tmpPath, utf8Bytes);
                    TryRestrictFileAcl(tmpPath);
                }
            }
            else
            {
                File.WriteAllBytes(tmpPath, utf8Bytes);
            }

            try
            {
                if (File.Exists(targetPath))
                {
                    File.Replace(tmpPath, targetPath, null, true);
                }
                else
                {
                    File.Move(tmpPath, targetPath);
                }
            }
            catch
            {
                try
                {
                    if (File.Exists(targetPath)) File.Delete(targetPath);
                    File.Move(tmpPath, targetPath);
                }
                finally
                {
                    if (File.Exists(tmpPath)) { try { File.Delete(tmpPath); } catch { } }
                }
            }

            if (restrictToCurrentUser)
            {
                TryRestrictFileAcl(targetPath);
            }
        }

        private static readonly SecurityIdentifier CurrentUserSid = ResolveCurrentUserSid();

        private static SecurityIdentifier ResolveCurrentUserSid()
        {
            try
            {
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                {
                    return (id != null) ? id.User : null;
                }
            }
            catch
            {
                return null;
            }
        }

        private static FileSecurity CreateCurrentUserFileSecurity()
        {
            try
            {
                if (CurrentUserSid == null) return null;
                FileSecurity sec = new FileSecurity();
                sec.SetAccessRuleProtection(true, false);
                sec.AddAccessRule(new FileSystemAccessRule(CurrentUserSid, FileSystemRights.FullControl, AccessControlType.Allow));
                return sec;
            }
            catch
            {
                return null;
            }
        }

        private static void TryRestrictFileAcl(string path)
        {
            try
            {
                FileSecurity sec = CreateCurrentUserFileSecurity();
                if (sec != null && File.Exists(path))
                {
                    File.SetAccessControl(path, sec);
                }
            }
            catch { }
        }
    }

    internal sealed class AccountStore
    {
        private readonly string _configRoot;
        private readonly object _sync = new object();
        private readonly Dictionary<string, CachedFileKey> _memCache = new Dictionary<string, CachedFileKey>(StringComparer.OrdinalIgnoreCase);

        private DateTime _cfgLastWriteUtc = DateTime.MinValue;
        private long _cfgLength = -1;
        private string _cachedActiveEmail;

        public AccountStore(string configRootOverride)
        {
            if (!string.IsNullOrWhiteSpace(configRootOverride))
            {
                _configRoot = configRootOverride;
            }
            else
            {
                string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
                _configRoot = Path.Combine(appData, "antigravity-usage");
            }
        }

        public string AccountsRoot { get { return Path.Combine(_configRoot, "accounts"); } }
        public string GlobalConfigPath { get { return Path.Combine(_configRoot, "config.json"); } }

        public static long UtcNowEpochMs()
        {
            return (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalMilliseconds;
        }

        public string GetActiveEmail()
        {
            lock (_sync)
            {
                try
                {
                    string path = GlobalConfigPath;
                    if (!File.Exists(path))
                    {
                        _cfgLastWriteUtc = DateTime.MinValue;
                        _cfgLength = -1;
                        _cachedActiveEmail = null;
                        return null;
                    }
                    FileInfo fi = new FileInfo(path);
                    if (fi.LastWriteTimeUtc == _cfgLastWriteUtc && fi.Length == _cfgLength)
                    {
                        return _cachedActiveEmail;
                    }

                    JavaScriptSerializer ser = CreateSerializer();
                    Dictionary<string, object> dict = ser.Deserialize<Dictionary<string, object>>(File.ReadAllText(path, Encoding.UTF8));
                    string active = null;
                    if (dict != null && dict.ContainsKey("activeAccount") && dict["activeAccount"] != null)
                    {
                        string val = dict["activeAccount"].ToString().Trim();
                        if (SecurityUtil.IsSafeAccountIdentifier(val)) active = val;
                    }
                    _cfgLastWriteUtc = fi.LastWriteTimeUtc;
                    _cfgLength = fi.Length;
                    _cachedActiveEmail = active;
                    return active;
                }
                catch
                {
                    return _cachedActiveEmail;
                }
            }
        }

        public bool SwitchActiveAccountAtomic(string targetEmail)
        {
            if (!SecurityUtil.IsSafeAccountIdentifier(targetEmail)) return false;
            lock (_sync)
            {
                try
                {
                    string accDir = ResolveAccountDirPath(targetEmail);
                    if (accDir == null || !File.Exists(Path.Combine(accDir, "tokens.json")))
                    {
                        return false;
                    }

                    string path = GlobalConfigPath;
                    JavaScriptSerializer ser = CreateSerializer();
                    string canonical = ResolveCanonicalEmailUnlocked(accDir, null, targetEmail, ref ser);

                    Dictionary<string, object> cfg = null;
                    if (File.Exists(path))
                    {
                        try { cfg = ser.Deserialize<Dictionary<string, object>>(File.ReadAllText(path, Encoding.UTF8)); }
                        catch { cfg = null; }
                    }
                    if (cfg == null)
                    {
                        cfg = new Dictionary<string, object>();
                        cfg["version"] = "2.0";
                        cfg["preferences"] = new Dictionary<string, object> { { "cacheTTL", 300 } };
                    }
                    cfg["activeAccount"] = canonical;
                    SecurityUtil.WriteTextAtomic(path, ser.Serialize(cfg), false);

                    FileInfo fi = new FileInfo(path);
                    _cfgLastWriteUtc = fi.LastWriteTimeUtc;
                    _cfgLength = fi.Length;
                    _cachedActiveEmail = canonical;

                    string metaPath = Path.Combine(accDir, "metadata.json");
                    Dictionary<string, object> meta = null;
                    if (File.Exists(metaPath))
                    {
                        try { meta = ser.Deserialize<Dictionary<string, object>>(File.ReadAllText(metaPath, Encoding.UTF8)); }
                        catch { meta = null; }
                    }
                    if (meta == null) meta = new Dictionary<string, object> { { "email", canonical }, { "addedAt", DateTime.UtcNow.ToString("o") } };
                    meta["lastUsed"] = DateTime.UtcNow.ToString("o");
                    try { SecurityUtil.WriteTextAtomic(metaPath, ser.Serialize(meta), true); } catch { }
                    return true;
                }
                catch
                {
                    return false;
                }
            }
        }

        public string ResolveAccountDirPath(string emailOrDir)
        {
            if (!SecurityUtil.IsSafeAccountIdentifier(emailOrDir)) return null;
            string root = AccountsRoot;
            if (!Directory.Exists(root)) return null;

            string direct = Path.Combine(root, emailOrDir);
            if (Directory.Exists(direct)) return direct;

            string safe = Path.Combine(root, SecurityUtil.ToSafeDirName(emailOrDir));
            if (Directory.Exists(safe)) return safe;

            return null;
        }

        public List<AccountStateSnapshot> GetSnapshotsFast(bool allowDiskSync)
        {
            return GetSnapshotsFast(allowDiskSync, UtcNowEpochMs());
        }

        public List<AccountStateSnapshot> GetSnapshotsFast(bool allowDiskSync, double nowMs)
        {
            lock (_sync)
            {
                List<AccountStateSnapshot> result = new List<AccountStateSnapshot>();

                if (!allowDiskSync && _memCache.Count > 0)
                {
                    string memActive = _cachedActiveEmail;
                    foreach (KeyValuePair<string, CachedFileKey> kv in _memCache)
                    {
                        CachedFileKey ck = kv.Value;
                        string leaf = Path.GetFileName(kv.Key);
                        double ageSec = (ck.CachedAtEpochMs > 0) ? Math.Max(0.0, (nowMs - ck.CachedAtEpochMs) / 1000.0) : double.PositiveInfinity;
                        result.Add(new AccountStateSnapshot
                        {
                            DirName = leaf,
                            Email = ck.Email,
                            IsActive = IsMatchingAccount(ck.Email, leaf, memActive),
                            Snapshot = ck.Snapshot,
                            CachedAtEpochMs = ck.CachedAtEpochMs,
                            CacheAgeSec = ageSec
                        });
                    }
                    return result;
                }

                string activeEmail = GetActiveEmail();
                string accRoot = AccountsRoot;
                if (!Directory.Exists(accRoot))
                {
                    _memCache.Clear();
                    return result;
                }

                string[] dirs;
                try { dirs = Directory.GetDirectories(accRoot); }
                catch { return result; }

                HashSet<string> liveDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                JavaScriptSerializer ser = null;

                for (int i = 0; i < dirs.Length; i++)
                {
                    string d = dirs[i];
                    string dirLeaf = Path.GetFileName(d);
                    if (!SecurityUtil.IsSafeAccountIdentifier(dirLeaf)) continue;

                    string tokFile = Path.Combine(d, "tokens.json");
                    if (!File.Exists(tokFile)) continue;

                    liveDirs.Add(d);
                    string cacheFile = Path.Combine(d, "cache.json");
                    CachedFileKey entry;
                    _memCache.TryGetValue(d, out entry);

                    if (File.Exists(cacheFile))
                    {
                        FileInfo fi = new FileInfo(cacheFile);
                        if (entry == null || entry.LastWriteUtc != fi.LastWriteTimeUtc || entry.Length != fi.Length)
                        {
                            entry = ParseCacheFile(cacheFile, fi, d, ref ser);
                            _memCache[d] = entry;
                        }
                    }
                    else
                    {
                        if (entry == null || entry.Snapshot != null)
                        {
                            string resolvedEmail = ResolveCanonicalEmailUnlocked(d, null, null, ref ser);
                            entry = new CachedFileKey
                            {
                                LastWriteUtc = DateTime.MinValue,
                                Length = -1,
                                Snapshot = null,
                                CachedAtEpochMs = 0,
                                Email = resolvedEmail
                            };
                            _memCache[d] = entry;
                        }
                    }

                    double ageSec = (entry.CachedAtEpochMs > 0) ? Math.Max(0.0, (nowMs - entry.CachedAtEpochMs) / 1000.0) : double.PositiveInfinity;
                    result.Add(new AccountStateSnapshot
                    {
                        DirName = dirLeaf,
                        Email = entry.Email,
                        IsActive = IsMatchingAccount(entry.Email, dirLeaf, activeEmail),
                        Snapshot = entry.Snapshot,
                        CachedAtEpochMs = entry.CachedAtEpochMs,
                        CacheAgeSec = ageSec
                    });
                }

                if (_memCache.Count != liveDirs.Count)
                {
                    List<string> staleKeys = new List<string>();
                    foreach (string k in _memCache.Keys)
                    {
                        if (!liveDirs.Contains(k)) staleKeys.Add(k);
                    }
                    for (int i = 0; i < staleKeys.Count; i++) _memCache.Remove(staleKeys[i]);
                }

                return result;
            }
        }

        private static bool IsMatchingAccount(string email, string dirLeaf, string activeEmail)
        {
            if (string.IsNullOrEmpty(activeEmail)) return false;
            if (string.Equals(email, activeEmail, StringComparison.OrdinalIgnoreCase)) return true;
            if (string.Equals(dirLeaf, activeEmail, StringComparison.OrdinalIgnoreCase)) return true;
            string safeActive = SecurityUtil.ToSafeDirName(activeEmail);
            return string.Equals(dirLeaf, safeActive, StringComparison.OrdinalIgnoreCase);
        }

        public const string QuotaCacheSchemaTag = "daily-summary-v2";

        private CachedFileKey ParseCacheFile(string cacheFile, FileInfo fi, string dir, ref JavaScriptSerializer ser)
        {
            string leaf = Path.GetFileName(dir);
            CachedFileKey ck = new CachedFileKey
            {
                LastWriteUtc = fi.LastWriteTimeUtc,
                Length = fi.Length,
                Snapshot = null,
                CachedAtEpochMs = 0,
                Email = leaf
            };

            string snapEmail = null;
            try
            {
                if (ser == null) ser = CreateSerializer();
                Dictionary<string, object> root = ser.Deserialize<Dictionary<string, object>>(File.ReadAllText(cacheFile, Encoding.UTF8));
                if (root != null)
                {
                    if (root.ContainsKey("data") && root["data"] is Dictionary<string, object>)
                    {
                        ck.Snapshot = (Dictionary<string, object>)root["data"];
                        if (ck.Snapshot.ContainsKey("email") && ck.Snapshot["email"] != null)
                        {
                            snapEmail = ck.Snapshot["email"].ToString().Trim();
                        }
                    }
                    if (root.ContainsKey("cachedAt") && root["cachedAt"] != null)
                    {
                        DateTimeOffset dto;
                        if (DateTimeOffset.TryParse(root["cachedAt"].ToString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out dto))
                        {
                            ck.CachedAtEpochMs = (dto.ToUniversalTime() - new DateTimeOffset(1970, 1, 1, 0, 0, 0, TimeSpan.Zero)).TotalMilliseconds;
                        }
                    }
                }
            }
            catch { }

            ck.Email = ResolveCanonicalEmailUnlocked(dir, snapEmail, null, ref ser);

            // Invalidate legacy pre-v2 cache.json from old cloudcode-pa / fetchAvailableModels host
            if (ck.Snapshot != null)
            {
                string epTag = QuotaEvaluator.GetStr(ck.Snapshot, "endpoint");
                if (!string.Equals(epTag, QuotaCacheSchemaTag, StringComparison.Ordinal))
                {
                    ck.Snapshot = null;
                    ck.CachedAtEpochMs = 0;
                }
            }

            if (ck.CachedAtEpochMs <= 0 && ck.Snapshot != null)
            {
                ck.CachedAtEpochMs = (fi.LastWriteTimeUtc - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalMilliseconds;
            }
            return ck;
        }

        // F-31: Canonical email resolver preserving '+' aliases across legacy tokens.json / metadata.json / cache.json
        private string ResolveCanonicalEmailUnlocked(string dir, string explicitEmail, string callerHint, ref JavaScriptSerializer ser)
        {
            string leaf = Path.GetFileName(dir);
            string validExplicit = null;
            if (!string.IsNullOrWhiteSpace(explicitEmail))
            {
                string cleanExp = explicitEmail.Trim();
                if (SecurityUtil.IsSafeAccountIdentifier(cleanExp) && cleanExp.IndexOf('@') >= 0)
                {
                    if (leaf.IndexOf('_') < 0 || !string.Equals(cleanExp, leaf, StringComparison.OrdinalIgnoreCase))
                    {
                        return cleanExp;
                    }
                    validExplicit = cleanExp;
                }
            }

            try
            {
                string metaPath = Path.Combine(dir, "metadata.json");
                if (File.Exists(metaPath))
                {
                    if (ser == null) ser = CreateSerializer();
                    Dictionary<string, object> m = ser.Deserialize<Dictionary<string, object>>(File.ReadAllText(metaPath, Encoding.UTF8));
                    string metaEm = QuotaEvaluator.GetStr(m, "email").Trim();
                    if (SecurityUtil.IsSafeAccountIdentifier(metaEm) && metaEm.IndexOf('@') >= 0) return metaEm;
                }
            }
            catch { }

            CachedFileKey mem;
            if (_memCache.TryGetValue(dir, out mem) && mem != null && !string.IsNullOrWhiteSpace(mem.Email))
            {
                string memEm = mem.Email.Trim();
                if (SecurityUtil.IsSafeAccountIdentifier(memEm) && memEm.IndexOf('@') >= 0 && !string.Equals(memEm, leaf, StringComparison.OrdinalIgnoreCase))
                {
                    return memEm;
                }
            }

            try
            {
                string tokPath = Path.Combine(dir, "tokens.json");
                if (File.Exists(tokPath))
                {
                    if (ser == null) ser = CreateSerializer();
                    Dictionary<string, object> t = ser.Deserialize<Dictionary<string, object>>(File.ReadAllText(tokPath, Encoding.UTF8));
                    string tokEm = QuotaEvaluator.GetStr(t, "email").Trim();
                    if (SecurityUtil.IsSafeAccountIdentifier(tokEm) && tokEm.IndexOf('@') >= 0 && !string.Equals(tokEm, leaf, StringComparison.OrdinalIgnoreCase))
                    {
                        return tokEm;
                    }
                    if (validExplicit == null && SecurityUtil.IsSafeAccountIdentifier(tokEm) && tokEm.IndexOf('@') >= 0)
                    {
                        validExplicit = tokEm;
                    }
                }
            }
            catch { }

            if (!string.IsNullOrWhiteSpace(callerHint))
            {
                string cleanHint = callerHint.Trim();
                if (SecurityUtil.IsSafeAccountIdentifier(cleanHint)
                    && cleanHint.IndexOf('@') >= 0
                    && string.Equals(SecurityUtil.ToSafeDirName(cleanHint), leaf, StringComparison.OrdinalIgnoreCase))
                {
                    return cleanHint;
                }
            }

            if (validExplicit != null) return validExplicit;
            if (mem != null && !string.IsNullOrWhiteSpace(mem.Email) && SecurityUtil.IsSafeAccountIdentifier(mem.Email))
            {
                return mem.Email;
            }
            return leaf;
        }

        public AccountTokens LoadTokens(string emailOrDir)
        {
            string dir = ResolveAccountDirPath(emailOrDir);
            if (dir == null) return null;
            string tokPath = Path.Combine(dir, "tokens.json");
            if (!File.Exists(tokPath)) return null;

            lock (_sync)
            {
                JavaScriptSerializer ser = CreateSerializer();
                Dictionary<string, object> d = ser.Deserialize<Dictionary<string, object>>(File.ReadAllText(tokPath, Encoding.UTF8));
                if (d == null) return null;

                long exp = 0;
                if (d.ContainsKey("expiresAt") && d["expiresAt"] != null)
                {
                    try { exp = Convert.ToInt64(Convert.ToDouble(d["expiresAt"], CultureInfo.InvariantCulture)); }
                    catch { exp = 0; }
                }

                string em = QuotaEvaluator.GetStr(d, "email").Trim();
                string canonicalEmail = ResolveCanonicalEmailUnlocked(dir, em, emailOrDir, ref ser);
                return new AccountTokens
                {
                    AccessToken = QuotaEvaluator.GetStr(d, "accessToken"),
                    RefreshToken = QuotaEvaluator.GetStr(d, "refreshToken"),
                    ExpiresAtMs = exp,
                    Email = canonicalEmail,
                    ProjectId = QuotaEvaluator.GetStr(d, "projectId")
                };
            }
        }

        public void SaveTokens(string emailOrDir, AccountTokens tok)
        {
            string safeLeaf = SecurityUtil.ToSafeDirName(emailOrDir);
            if (!SecurityUtil.IsSafeAccountIdentifier(safeLeaf)) return;
            string dir = ResolveAccountDirPath(emailOrDir) ?? Path.Combine(AccountsRoot, safeLeaf);
            string tokPath = Path.Combine(dir, "tokens.json");

            lock (_sync)
            {
                JavaScriptSerializer ser = CreateSerializer();
                Dictionary<string, object> dict = new Dictionary<string, object>();
                dict["accessToken"] = tok.AccessToken ?? "";
                dict["refreshToken"] = tok.RefreshToken ?? "";
                dict["expiresAt"] = tok.ExpiresAtMs;
                if (!string.IsNullOrEmpty(tok.Email)) dict["email"] = tok.Email;
                if (!string.IsNullOrEmpty(tok.ProjectId)) dict["projectId"] = tok.ProjectId;
                SecurityUtil.WriteTextAtomic(tokPath, ser.Serialize(dict), true);
            }
        }

        public void AddNewAccount(AccountTokens tok, string email)
        {
            if (!SecurityUtil.IsSafeAccountIdentifier(email)) throw new InvalidOperationException("Email không hợp lệ.");
            SaveTokens(email, tok);

            string dir = ResolveAccountDirPath(email) ?? Path.Combine(AccountsRoot, SecurityUtil.ToSafeDirName(email));
            string metaPath = Path.Combine(dir, "metadata.json");
            string nowIso = DateTime.UtcNow.ToString("o");
            JavaScriptSerializer ser = CreateSerializer();
            Dictionary<string, object> meta = new Dictionary<string, object>
            {
                { "email", email },
                { "addedAt", nowIso },
                { "lastUsed", nowIso }
            };
            lock (_sync)
            {
                SecurityUtil.WriteTextAtomic(metaPath, ser.Serialize(meta), true);
                CachedFileKey existingCk;
                if (_memCache.TryGetValue(dir, out existingCk) && existingCk != null)
                {
                    existingCk.Email = email;
                }
                else
                {
                    _memCache[dir] = new CachedFileKey
                    {
                        LastWriteUtc = DateTime.MinValue,
                        Length = -1,
                        Snapshot = null,
                        CachedAtEpochMs = 0,
                        Email = email
                    };
                }
            }
            SwitchActiveAccountAtomic(email);
        }

        public Dictionary<string, DateTimeOffset> GetPreviousWeeklyResetMap(string emailOrDir)
        {
            Dictionary<string, DateTimeOffset> map = new Dictionary<string, DateTimeOffset>(StringComparer.OrdinalIgnoreCase);
            string dir = ResolveAccountDirPath(emailOrDir);
            if (dir == null) return map;

            lock (_sync)
            {
                CachedFileKey ck;
                if (_memCache.TryGetValue(dir, out ck) && ck != null && ck.Snapshot != null)
                {
                    ExtractWeeklyResetsFromSnapshot(ck.Snapshot, ck.CachedAtEpochMs, map);
                }
                else
                {
                    string cacheFile = Path.Combine(dir, "cache.json");
                    if (File.Exists(cacheFile))
                    {
                        FileInfo fi = new FileInfo(cacheFile);
                        JavaScriptSerializer ser = CreateSerializer();
                        CachedFileKey parsed = ParseCacheFile(cacheFile, fi, dir, ref ser);
                        if (parsed.Snapshot != null)
                        {
                            ExtractWeeklyResetsFromSnapshot(parsed.Snapshot, parsed.CachedAtEpochMs, map);
                        }
                    }
                }
            }
            return map;
        }

        private static void ExtractWeeklyResetsFromSnapshot(Dictionary<string, object> snap, double cachedAtEpochMs, Dictionary<string, DateTimeOffset> map)
        {
            if (snap == null || !snap.ContainsKey("models") || !(snap["models"] is IEnumerable)) return;
            DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
            foreach (object obj in (IEnumerable)snap["models"])
            {
                Dictionary<string, object> m = obj as Dictionary<string, object>;
                if (m == null) continue;
                string mid = QuotaEvaluator.GetStr(m, "modelId");
                string rst = QuotaEvaluator.GetStr(m, "resetTime");
                if (string.IsNullOrEmpty(mid) || string.IsNullOrEmpty(rst)) continue;

                DateTimeOffset rDto;
                if (DateTimeOffset.TryParse(rst, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out rDto))
                {
                    if (QuotaEvaluator.IsModelWeeklyWindow(m, cachedAtEpochMs, nowUtc))
                    {
                        map[mid] = rDto.ToUniversalTime();
                    }
                }
            }
        }

        public void SaveQuotaCacheSnapshot(string emailOrDir, Dictionary<string, object> snapshot)
        {
            string dir = ResolveAccountDirPath(emailOrDir);
            if (dir == null) return;
            string cachePath = Path.Combine(dir, "cache.json");
            string nowIso = DateTime.UtcNow.ToString("o");
            double nowEpochMs = UtcNowEpochMs();

            lock (_sync)
            {
                JavaScriptSerializer ser = CreateSerializer();
                string em = ResolveCanonicalEmailUnlocked(dir, QuotaEvaluator.GetStr(snapshot, "email"), emailOrDir, ref ser);
                if (snapshot != null)
                {
                    snapshot["email"] = em;
                    if (!snapshot.ContainsKey("endpoint"))
                    {
                        snapshot["endpoint"] = QuotaCacheSchemaTag;
                    }
                }
                Dictionary<string, object> wrapper = new Dictionary<string, object>
                {
                    { "cachedAt", nowIso },
                    { "ttl", 300 },
                    { "data", snapshot }
                };
                SecurityUtil.WriteTextAtomic(cachePath, ser.Serialize(wrapper), false);

                FileInfo fi = new FileInfo(cachePath);
                _memCache[dir] = new CachedFileKey
                {
                    LastWriteUtc = fi.LastWriteTimeUtc,
                    Length = fi.Length,
                    Snapshot = snapshot,
                    CachedAtEpochMs = nowEpochMs,
                    Email = em
                };
            }
        }

        public static JavaScriptSerializer CreateSerializer()
        {
            JavaScriptSerializer s = new JavaScriptSerializer();
            s.MaxJsonLength = 16 * 1024 * 1024;
            return s;
        }
    }

    // ============================================================================================
    // 3. NATIVE ASYNC CLOUD CODE & GOOGLE OAUTH CLIENT (Zero node.exe spawns!)
    // ============================================================================================
    internal sealed class CloudCodeApiClient
    {
        private const string TokenEndpoint = "https://oauth2.googleapis.com/token";
        private const string UserInfoEndpoint = "https://www.googleapis.com/oauth2/v2/userinfo";
        private const string AuthEndpoint = "https://accounts.google.com/o/oauth2/v2/auth";
        private const string CloudCodeBase = "https://daily-cloudcode-pa.googleapis.com";
        private const string OAuthPackageIndex = @"node_modules\antigravity-usage\dist\index.js";

        private static readonly HttpClient SharedHttp = CreateSharedHttpClient();
        private OAuthClientConfig _oauthConfig;
        private readonly object _cfgLock = new object();
        private readonly Dictionary<string, SemaphoreSlim> _accountLocks = new Dictionary<string, SemaphoreSlim>(StringComparer.OrdinalIgnoreCase);

        private static string BuildAntigravityUserAgent()
        {
            string ver = "2.38.0";
            try
            {
                string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                string exePath = Path.Combine(localApp, @"Programs\Antigravity\Antigravity.exe");
                if (File.Exists(exePath))
                {
                    FileVersionInfo fvi = FileVersionInfo.GetVersionInfo(exePath);
                    if (fvi != null && !string.IsNullOrWhiteSpace(fvi.FileVersion))
                    {
                        Match m = Regex.Match(fvi.FileVersion.Trim(), @"^\d+\.\d+\.\d+");
                        if (m.Success) ver = m.Value;
                    }
                }
            }
            catch { }
            string arch = Environment.Is64BitOperatingSystem ? "amd64" : "386";
            return "antigravity/hub/" + ver + " (aidev_client; os_type=windows; arch=" + arch + ")";
        }

        private static HttpClient CreateSharedHttpClient()
        {
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12 | (SecurityProtocolType)12288;
            }
            catch
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            }
            ServicePointManager.DefaultConnectionLimit = 16;
            ServicePointManager.Expect100Continue = false;

            HttpClientHandler handler = new HttpClientHandler();
            handler.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
            HttpClient client = new HttpClient(handler);
            client.Timeout = TimeSpan.FromSeconds(12);
            client.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", BuildAntigravityUserAgent());
            return client;
        }

        private SemaphoreSlim GetAccountLock(string key)
        {
            string norm = SecurityUtil.ToSafeDirName(key ?? "");
            lock (_accountLocks)
            {
                SemaphoreSlim sem;
                if (!_accountLocks.TryGetValue(norm, out sem))
                {
                    sem = new SemaphoreSlim(1, 1);
                    _accountLocks[norm] = sem;
                }
                return sem;
            }
        }

        private OAuthClientConfig GetOAuthConfig()
        {
            lock (_cfgLock)
            {
                if (_oauthConfig == null)
                {
                    _oauthConfig = DiscoverOAuthConfig(
                        Environment.GetEnvironmentVariable("ANTIGRAVITY_OAUTH_CLIENT_ID"),
                        Environment.GetEnvironmentVariable("ANTIGRAVITY_OAUTH_CLIENT_SECRET"),
                        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                        AppDomain.CurrentDomain.BaseDirectory,
                        Environment.GetEnvironmentVariable("ProgramFiles"),
                        Environment.GetEnvironmentVariable("NVM_SYMLINK"),
                        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                        Environment.GetEnvironmentVariable("PATH"),
                        null);
                }
                return _oauthConfig;
            }
        }

        internal static OAuthClientConfig DiscoverOAuthConfig(
            string envClientId, string envClientSecret, string appData, string baseDirectory,
            string programFiles, string nvmSymlink, string localAppData, string pathValue,
            string jsonDirectoryOverride)
        {
            OAuthClientConfig config = MakeOAuthPair(envClientId, envClientSecret);
            if (config != null) return config;

            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string[] jsonPaths =
            {
                OAuthPath(jsonDirectoryOverride, "oauth-client.json"),
                OAuthPath(appData, @"antigravity-usage\oauth-client.json"),
                OAuthPath(baseDirectory, "oauth-client.json")
            };
            foreach (string path in jsonPaths)
            {
                string json = ReadOAuthCandidate(path, seen);
                if (json == null) continue;
                config = ReadJsonOAuthPair(json);
                if (config != null) return config;
            }

            foreach (string path in OAuthPackagePaths(appData, programFiles, nvmSymlink, localAppData, pathValue))
            {
                string source = ReadOAuthCandidate(path, seen);
                if (source == null) continue;
                config = ReadPackageOAuthPair(source);
                if (config != null) return config;
            }

            throw new InvalidOperationException("Hãy cài 'npm install -g antigravity-usage', tạo file oauth-client.json, hoặc đặt biến môi trường ANTIGRAVITY_OAUTH_CLIENT_ID và ANTIGRAVITY_OAUTH_CLIENT_SECRET.");
        }

        private static OAuthClientConfig MakeOAuthPair(string id, string secret)
        {
            if (string.IsNullOrWhiteSpace(id) || string.IsNullOrWhiteSpace(secret)) return null;
            return new OAuthClientConfig { ClientId = id.Trim(), ClientSecret = secret.Trim() };
        }

        private static OAuthClientConfig ReadJsonOAuthPair(string json)
        {
            const string tokens = @"\G(?:[ \t\r\n]+|[{}\[\],:]|""(?:[^""\\\x00-\x1F]|\\(?:[""\\/bfnrt]|u[0-9A-Fa-f]{4}))*""|(?:true|false|null|(?<number>-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?))(?=[ \t\r\n]*[,}\]]))";
            JavaScriptSerializer serializer = new JavaScriptSerializer();
            if (json.Length > serializer.MaxJsonLength) return null;
            StringBuilder protectedJson = new StringBuilder(json.Length);
            int offset = 0;
            char previous = '\0';
            Match token = Regex.Match(json, tokens);
            for (; token.Success; token = token.NextMatch())
            {
                offset += token.Length;
                char first = token.Value[0];
                if (!char.IsWhiteSpace(first))
                {
                    if (previous == ',' && (first == '}' || first == ']')) return null;
                    previous = first;
                }
                // Prefix JSON string tokens so the serializer treats type metadata and date strings as plain text.
                if (first == '"') protectedJson.Append("\"_").Append(token.Value, 1, token.Length - 1);
                else if (token.Groups["number"].Success) protectedJson.Append('0');
                else protectedJson.Append(token.Value);
            }
            if (offset != json.Length) return null;
            Dictionary<string, object> values;
            try
            {
                serializer.MaxJsonLength = Math.Max(serializer.MaxJsonLength, protectedJson.Length);
                values = serializer.DeserializeObject(protectedJson.ToString()) as Dictionary<string, object>;
            }
            catch (ArgumentException) { return null; }
            catch (InvalidOperationException) { return null; }

            if (values == null) return null;
            return ReadJsonOAuthAlias(values, "_clientId", "_clientSecret") ??
                ReadJsonOAuthAlias(values, "_client_id", "_client_secret");
        }

        private static OAuthClientConfig ReadJsonOAuthAlias(Dictionary<string, object> values, string idKey, string secretKey)
        {
            object id;
            object secret;
            if (!values.TryGetValue(idKey, out id) || !values.TryGetValue(secretKey, out secret)) return null;
            string idText = id as string;
            string secretText = secret as string;
            if (idText == null || secretText == null) return null;
            return MakeOAuthPair(idText.Substring(1), secretText.Substring(1));
        }

        private static readonly Regex OAuthJsToken = new Regex(
            @"\G(?:\s+|//[^\r\n\u2028\u2029]*|/\*[\s\S]*?(?:\*/|\z)|""(?:[^""\\\r\n\u2028\u2029]|\\[\s\S])*""|'(?:[^'\\\r\n\u2028\u2029]|\\[\s\S])*'|[\w$\p{Mn}\p{Mc}\p{Cf}]+|\|\||=>|[\s\S])");
        private static readonly Regex OAuthJsRegexLiteral = new Regex(
            @"\G/(?:\\[^\r\n\u2028\u2029]|\[(?:\\[^\r\n\u2028\u2029]|[^\]\\\r\n\u2028\u2029])*\]|[^/\\[\r\n\u2028\u2029])+/[A-Za-z]*");
        private static readonly Regex OAuthJsLineBreak = new Regex(@"[\r\n\u2028\u2029]");

        private static OAuthClientConfig ReadPackageOAuthPair(string source)
        {
            const string idName = "ANTIGRAVITY_OAUTH_CLIENT_ID";
            const string secretName = "ANTIGRAVITY_OAUTH_CLIENT_SECRET";
            string id = null;
            string secret = null;
            string identifier = null;
            string op = null;
            string literal = null;
            int offset = 0;
            do
            {
                bool lineBreak;
                string next = NextOAuthJsToken(source, ref offset, literal, 0, out lineBreak);
                if (op == "||" && ((identifier == idName && id == null) || (identifier == secretName && secret == null)) &&
                    literal != null && literal.Length >= 2 && (literal[0] == '"' || literal[0] == '\'') &&
                    literal.IndexOf('\\') < 0 && IsOAuthJsLiteralEnd(next, lineBreak))
                {
                    string value = literal.Substring(1, literal.Length - 2);
                    if (identifier == idName) id = value;
                    else secret = value;
                    if (id != null && secret != null) return MakeOAuthPair(id, secret);
                }
                identifier = op;
                op = literal;
                literal = next;
            }
            while (literal != null);
            return null;
        }

        private static bool IsOAuthJsLiteralEnd(string next, bool lineBreak)
        {
            return next == null || next == ";" || next == "," || next == ")" || next == "]" || next == "}" ||
                (lineBreak && next != "in" && next != "instanceof" &&
                    (next[0] == '_' || next[0] == '$' || char.IsLetter(next[0])));
        }

        private static string NextOAuthJsToken(string source, ref int offset, string previous, int templateDepth, out bool lineBreak)
        {
            lineBreak = false;
            while (offset < source.Length)
            {
                Match match = OAuthJsToken.Match(source, offset);
                string token = match.Value;
                offset += match.Length;
                if (char.IsWhiteSpace(token[0]) || token.StartsWith("//", StringComparison.Ordinal) ||
                    token.StartsWith("/*", StringComparison.Ordinal))
                {
                    lineBreak |= OAuthJsLineBreak.IsMatch(token);
                    continue;
                }
                if (token == "\u0060")
                {
                    SkipOAuthJsTemplate(source, ref offset, templateDepth);
                    return "\u0060";
                }
                if (token == "/" && (previous == null || previous == "return" || previous == "throw" ||
                    previous == "case" || previous == "=>" || previous == "||" ||
                    (previous.Length == 1 && "=([{,;:!?&|+-*%^~<>".IndexOf(previous[0]) >= 0)))
                {
                    Match regexLiteral = OAuthJsRegexLiteral.Match(source, match.Index);
                    if (regexLiteral.Success)
                    {
                        offset = regexLiteral.Index + regexLiteral.Length;
                        return "/regex/";
                    }
                }
                return token;
            }
            return null;
        }

        private static void SkipOAuthJsTemplate(string source, ref int offset, int templateDepth)
        {
            if (templateDepth >= 64)
            {
                offset = source.Length;
                return;
            }
            while (offset < source.Length)
            {
                char current = source[offset++];
                if (current == '\u0060') return;
                if (current == '\\' && offset < source.Length) offset++;
                else if (current == '$' && offset < source.Length && source[offset] == '{')
                {
                    offset++;
                    int braces = 1;
                    string token = "{";
                    while (braces > 0)
                    {
                        bool lineBreak;
                        token = NextOAuthJsToken(source, ref offset, token, templateDepth + 1, out lineBreak);
                        if (token == null) return;
                        if (token == "{") braces++;
                        else if (token == "}") braces--;
                    }
                }
            }
        }

        private static IEnumerable<string> OAuthPackagePaths(
            string appData, string programFiles, string nvmSymlink, string localAppData, string pathValue)
        {
            yield return OAuthPath(appData, @"npm\" + OAuthPackageIndex);
            yield return OAuthPath(programFiles, @"nodejs\" + OAuthPackageIndex);
            yield return OAuthPath(nvmSymlink, OAuthPackageIndex);
            yield return OAuthPath(localAppData, @"Volta\tools\image\packages\antigravity-usage\" + OAuthPackageIndex);

            string[] children = GetOAuthPnpmChildren(OAuthPath(localAppData, @"pnpm\global"));
            Array.Sort(children, delegate(string left, string right)
            {
                int result = StringComparer.OrdinalIgnoreCase.Compare(left, right);
                return result != 0 ? result : StringComparer.Ordinal.Compare(left, right);
            });
            foreach (string child in children)
            {
                yield return OAuthPath(child, OAuthPackageIndex);
            }

            if (pathValue == null) yield break;
            foreach (string raw in pathValue.Split(';'))
            {
                string entry = raw.Trim();
                if (entry.Length >= 2 && entry[0] == '"' && entry[entry.Length - 1] == '"')
                    entry = entry.Substring(1, entry.Length - 2);
                if (Regex.IsMatch(entry, @"%[^%]+%")) continue;
                string fullEntry = OAuthPath(entry, "");
                if (fullEntry == null) continue;
                string root = Path.GetPathRoot(fullEntry);
                fullEntry = fullEntry.TrimEnd('\\', '/');
                bool isRoot = string.Equals(fullEntry, root.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase);
                if (isRoot) fullEntry = root;
                yield return OAuthPath(fullEntry, OAuthPackageIndex);
                if (!isRoot) yield return OAuthPath(Path.GetDirectoryName(fullEntry), OAuthPackageIndex);
            }
        }

        private static string OAuthPath(string root, string relative)
        {
            if (string.IsNullOrWhiteSpace(root) ||
                !Regex.IsMatch(root, @"\A[A-Za-z]:[\\/]") ||
                Regex.IsMatch(root, @"[""<>|?*\x00-\x1F]|(?<!\A[A-Za-z]):"))
                return null;
            try
            {
                return Path.GetFullPath(Path.Combine(root, relative));
            }
            catch (ArgumentException) { return null; }
            catch (NotSupportedException) { return null; }
            catch (IOException) { return null; }
            catch (System.Security.SecurityException) { return null; }
        }

        private static string[] GetOAuthPnpmChildren(string directory)
        {
            if (directory == null) return new string[0];
            try
            {
                string localDirectory = ResolveLocalOAuthPath(directory);
                if (localDirectory == null) return new string[0];
                string[] children = Directory.GetDirectories(localDirectory);
                for (int i = 0; i < children.Length; i++)
                    children[i] = Path.Combine(directory, Path.GetFileName(children[i]));
                return children;
            }
            catch (ArgumentException) { return new string[0]; }
            catch (NotSupportedException) { return new string[0]; }
            catch (IOException) { return new string[0]; }
            catch (UnauthorizedAccessException) { return new string[0]; }
            catch (System.Security.SecurityException) { return new string[0]; }
        }

        private static string ReadOAuthCandidate(string path, HashSet<string> seen)
        {
            if (path == null || !seen.Add(path)) return null;
            try
            {
                string localPath = ResolveLocalOAuthPath(path);
                if (localPath == null) return null;
                byte[] bytes = File.ReadAllBytes(localPath);
                int start = bytes.Length >= 3 && bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf ? 3 : 0;
                return new UTF8Encoding(false, true).GetString(bytes, start, bytes.Length - start);
            }
            catch (ArgumentException) { return null; }
            catch (NotSupportedException) { return null; }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
            catch (System.Security.SecurityException) { return null; }
        }

        private static string ResolveLocalOAuthPath(string path)
        {
            const string dosPrefix = @"\??\";
            StringBuilder mapping = new StringBuilder(32768);
            // Inspect one component at a time so Windows never follows an unchecked redirect.
            for (int redirects = 0; redirects < 64; redirects++)
            {
                string root = Path.GetPathRoot(path);
                if (QueryDosDevice(root.Substring(0, 2), mapping, mapping.Capacity) == 0) return null;
                string device = mapping.ToString();
                if (device.StartsWith(dosPrefix, StringComparison.Ordinal))
                {
                    path = OAuthPath(device.Substring(dosPrefix.Length), path.Substring(root.Length));
                    if (path == null) return null;
                    continue;
                }
                DriveType driveType = new DriveInfo(root).DriveType;
                if (driveType != DriveType.Fixed && driveType != DriveType.Removable &&
                    driveType != DriveType.CDRom && driveType != DriveType.Ram) return null;

                string current = root;
                string[] parts = path.Substring(root.Length).Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
                bool redirected = false;
                for (int i = 0; i < parts.Length; i++)
                {
                    string parent = current;
                    current = Path.Combine(current, parts[i]);
                    if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) == 0) continue;
                    string target = ReadOAuthLinkTarget(current, parent);
                    if (target == null) return null;
                    path = OAuthPath(target, string.Join(@"\", parts, i + 1, parts.Length - i - 1));
                    if (path == null) return null;
                    redirected = true;
                    break;
                }
                if (!redirected) return current;
            }
            return null;
        }

        private static string ReadOAuthLinkTarget(string path, string parent)
        {
            const uint openExisting = 3;
            const uint openReparsePointAndDirectories = 0x02200000;
            const uint getReparsePoint = 0x000900A8;
            const uint mountPoint = 0xA0000003;
            const uint symbolicLink = 0xA000000C;
            byte[] buffer = new byte[16 * 1024];
            using (Microsoft.Win32.SafeHandles.SafeFileHandle handle = CreateFile(path, 0,
                FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero, openExisting, openReparsePointAndDirectories, IntPtr.Zero))
            {
                int size;
                if (handle.IsInvalid || !DeviceIoControl(handle, getReparsePoint, IntPtr.Zero, 0,
                    buffer, buffer.Length, out size, IntPtr.Zero) || size < 16) return null;
                uint tag = BitConverter.ToUInt32(buffer, 0);
                if (tag != mountPoint && tag != symbolicLink) return null;
                int start = (tag == symbolicLink ? 20 : 16) + BitConverter.ToUInt16(buffer, 8);
                int length = BitConverter.ToUInt16(buffer, 10);
                if (length == 0 || length % 2 != 0 || start + length > size) return null;
                string target = Encoding.Unicode.GetString(buffer, start, length);
                if (tag == symbolicLink && (BitConverter.ToUInt32(buffer, 16) & 1) != 0)
                    return Path.IsPathRooted(target) ? null : OAuthPath(parent, target);
                return target.StartsWith(@"\??\", StringComparison.Ordinal) ? target.Substring(4) : null;
            }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern uint QueryDosDevice(string deviceName, StringBuilder targetPath, int maxLength);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFile(string path, uint access,
            FileShare share, IntPtr security, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll")]
        private static extern bool DeviceIoControl(Microsoft.Win32.SafeHandles.SafeFileHandle handle, uint controlCode,
            IntPtr input, int inputLength, [Out] byte[] output, int outputLength, out int bytesReturned, IntPtr overlapped);

        public async Task FetchSingleAccountQuotaAsync(AccountStore store, string emailOrDir)
        {
            // F-15: Serialize per-account fetch & token refresh so overlapping clicks never race tokens.json
            SemaphoreSlim accSem = GetAccountLock(emailOrDir);
            await accSem.WaitAsync();
            try
            {
                AccountTokens tok = await Task.Run(delegate { return store.LoadTokens(emailOrDir); });
                if (tok == null) throw new InvalidOperationException("Không tìm thấy token tài khoản.");

                long nowMs = AccountStore.UtcNowEpochMs();
                if (string.IsNullOrEmpty(tok.AccessToken) || nowMs >= (tok.ExpiresAtMs - 300000L))
                {
                    if (string.IsNullOrEmpty(tok.RefreshToken))
                    {
                        throw new InvalidOperationException("Phiên đăng nhập đã hết hạn.");
                    }
                    tok = await RefreshAccessTokenAsync(store, emailOrDir, tok);
                }

                if (string.IsNullOrEmpty(tok.ProjectId))
                {
                    string resolvedPid = await ResolveProjectIdAsync(tok.AccessToken, CancellationToken.None);
                    if (!string.IsNullOrEmpty(resolvedPid))
                    {
                        tok.ProjectId = resolvedPid;
                        await Task.Run(delegate { store.SaveTokens(emailOrDir, tok); });
                    }
                }

                string reqBody = string.IsNullOrEmpty(tok.ProjectId)
                    ? "{}"
                    : ("{\"project\":\"" + EscapeJsonString(tok.ProjectId) + "\"}");

                Dictionary<string, object> summaryResp = null;
                bool needAuthRetry = false;
                bool validationBlocked = false;
                string validationMsg = null;

                try
                {
                    summaryResp = await PostJsonAsync(CloudCodeBase + "/v1internal:retrieveUserQuotaSummary", tok.AccessToken, reqBody, CancellationToken.None);
                }
                catch (AccountValidationRequiredException vex)
                {
                    validationBlocked = true;
                    validationMsg = vex.Message;
                }
                catch (UnauthorizedAccessException)
                {
                    if (string.IsNullOrEmpty(tok.RefreshToken)) throw;
                    needAuthRetry = true;
                }

                if (needAuthRetry)
                {
                    tok = await RefreshAccessTokenAsync(store, emailOrDir, tok);
                    try
                    {
                        summaryResp = await PostJsonAsync(CloudCodeBase + "/v1internal:retrieveUserQuotaSummary", tok.AccessToken, reqBody, CancellationToken.None);
                    }
                    catch (AccountValidationRequiredException vex)
                    {
                        validationBlocked = true;
                        validationMsg = vex.Message;
                    }
                }

                if (validationBlocked)
                {
                    Dictionary<string, object> blockedSnap = new Dictionary<string, object>
                    {
                        { "timestamp", DateTime.UtcNow.ToString("o") },
                        { "method", "google" },
                        { "endpoint", AccountStore.QuotaCacheSchemaTag },
                        { "email", tok.Email },
                        { "accountError", string.IsNullOrEmpty(validationMsg) ? "Cần xác minh TK Google" : validationMsg },
                        { "models", new List<Dictionary<string, object>>() }
                    };
                    await Task.Run(delegate { store.SaveQuotaCacheSnapshot(emailOrDir, blockedSnap); });
                    return;
                }

                Dictionary<string, object> snapshot = BuildSnapshotFromQuotaSummary(summaryResp, tok.Email);
                List<Dictionary<string, object>> summaryModels = snapshot["models"] as List<Dictionary<string, object>>;
                if (summaryModels == null || summaryModels.Count == 0)
                {
                    Dictionary<string, DateTimeOffset> priorWeeklyMap = await Task.Run(delegate { return store.GetPreviousWeeklyResetMap(emailOrDir); });
                    Dictionary<string, object> modelsResp = await PostJsonAsync(CloudCodeBase + "/v1internal:fetchAvailableModels", tok.AccessToken, reqBody, CancellationToken.None);
                    snapshot = BuildSnapshotObject(modelsResp, tok.Email, priorWeeklyMap);
                }

                await Task.Run(delegate { store.SaveQuotaCacheSnapshot(emailOrDir, snapshot); });
            }
            finally
            {
                accSem.Release();
            }
        }

        private async Task<AccountTokens> RefreshAccessTokenAsync(AccountStore store, string emailOrDir, AccountTokens current)
        {
            OAuthClientConfig oauth = GetOAuthConfig();
            FormUrlEncodedContent form = new FormUrlEncodedContent(new KeyValuePair<string, string>[]
            {
                new KeyValuePair<string, string>("refresh_token", current.RefreshToken),
                new KeyValuePair<string, string>("client_id", oauth.ClientId),
                new KeyValuePair<string, string>("client_secret", oauth.ClientSecret),
                new KeyValuePair<string, string>("grant_type", "refresh_token")
            });

            using (HttpResponseMessage resp = await SharedHttp.PostAsync(TokenEndpoint, form))
            {
                string body = await resp.Content.ReadAsStringAsync();
                if (!resp.IsSuccessStatusCode)
                {
                    throw new InvalidOperationException("Làm mới token thất bại (HTTP " + ((int)resp.StatusCode).ToString() + ").");
                }
                JavaScriptSerializer ser = AccountStore.CreateSerializer();
                Dictionary<string, object> d = ser.Deserialize<Dictionary<string, object>>(body);
                string newAccess = QuotaEvaluator.GetStr(d, "access_token");
                if (string.IsNullOrEmpty(newAccess))
                {
                    throw new InvalidOperationException("Phản hồi OAuth thiếu access_token.");
                }
                string newRefresh = QuotaEvaluator.GetStr(d, "refresh_token");
                int expiresIn = 3600;
                if (d.ContainsKey("expires_in") && d["expires_in"] != null)
                {
                    try { expiresIn = Convert.ToInt32(d["expires_in"]); } catch { expiresIn = 3600; }
                }

                AccountTokens updated = new AccountTokens
                {
                    AccessToken = newAccess,
                    RefreshToken = string.IsNullOrEmpty(newRefresh) ? current.RefreshToken : newRefresh,
                    ExpiresAtMs = AccountStore.UtcNowEpochMs() + (expiresIn * 1000L),
                    Email = current.Email,
                    ProjectId = current.ProjectId
                };
                await Task.Run(delegate { store.SaveTokens(emailOrDir, updated); });
                return updated;
            }
        }

        private async Task<string> ResolveProjectIdAsync(string accessToken, CancellationToken ct)
        {
            const string metaBody = "{\"metadata\":{\"ideType\":\"ANTIGRAVITY\",\"platform\":\"PLATFORM_UNSPECIFIED\",\"pluginType\":\"GEMINI\"}}";
            Dictionary<string, object> res = null;
            try
            {
                res = await PostJsonAsync(CloudCodeBase + "/v1internal:loadCodeAssist", accessToken, metaBody, ct);
            }
            catch (Exception ex)
            {
                if (ct.IsCancellationRequested && ex is OperationCanceledException) throw;
                return null;
            }

            string pid = ExtractProjectId(res);
            if (!string.IsNullOrEmpty(pid)) return pid;

            string tierId = ExtractDefaultTierId(res);
            if (string.IsNullOrEmpty(tierId)) return null;

            // F-18: Call onboardUser once, then poll loadCodeAssist up to 3x
            string onboardBody = "{\"tierId\":\"" + EscapeJsonString(tierId) + "\",\"metadata\":{\"ideType\":\"ANTIGRAVITY\",\"platform\":\"PLATFORM_UNSPECIFIED\",\"pluginType\":\"GEMINI\"}}";
            try
            {
                Dictionary<string, object> ob = await PostJsonAsync(CloudCodeBase + "/v1internal:onboardUser", accessToken, onboardBody, ct);
                if (ob != null && ob.ContainsKey("response") && ob["response"] is Dictionary<string, object>)
                {
                    string opid = ExtractProjectId((Dictionary<string, object>)ob["response"]);
                    if (!string.IsNullOrEmpty(opid)) return opid;
                }
            }
            catch (Exception ex)
            {
                if (ct.IsCancellationRequested && ex is OperationCanceledException) throw;
            }

            for (int i = 0; i < 3; i++)
            {
                await Task.Delay(1500, ct);
                try
                {
                    Dictionary<string, object> poll = await PostJsonAsync(CloudCodeBase + "/v1internal:loadCodeAssist", accessToken, metaBody, ct);
                    string ppid = ExtractProjectId(poll);
                    if (!string.IsNullOrEmpty(ppid)) return ppid;
                }
                catch (Exception ex)
                {
                    if (ct.IsCancellationRequested && ex is OperationCanceledException) throw;
                }
            }
            return null;
        }

        private static string ExtractProjectId(Dictionary<string, object> d)
        {
            if (d == null) return null;
            string[] keys = new string[] { "cloudaicompanionProject", "project", "projectId", "cloudProject" };
            for (int i = 0; i < keys.Length; i++)
            {
                string k = keys[i];
                if (!d.ContainsKey(k) || d[k] == null) continue;
                object v = d[k];
                if (v is string)
                {
                    string s = ((string)v).Trim();
                    if (!string.IsNullOrEmpty(s)) return s;
                }
                Dictionary<string, object> obj = v as Dictionary<string, object>;
                if (obj != null)
                {
                    string id = QuotaEvaluator.GetStr(obj, "id").Trim();
                    if (!string.IsNullOrEmpty(id)) return id;
                }
            }
            return null;
        }

        private static string ExtractDefaultTierId(Dictionary<string, object> d)
        {
            if (d == null) return null;
            if (d.ContainsKey("allowedTiers") && d["allowedTiers"] is IEnumerable)
            {
                string first = null;
                foreach (object o in (IEnumerable)d["allowedTiers"])
                {
                    Dictionary<string, object> t = o as Dictionary<string, object>;
                    if (t == null) continue;
                    string id = QuotaEvaluator.GetStr(t, "id");
                    if (string.IsNullOrEmpty(id)) continue;
                    if (first == null) first = id;
                    if (t.ContainsKey("isDefault") && t["isDefault"] != null && Convert.ToBoolean(t["isDefault"])) return id;
                }
                if (first != null) return first;
            }
            if (d.ContainsKey("paidTier") && d["paidTier"] is Dictionary<string, object>)
            {
                string p = QuotaEvaluator.GetStr((Dictionary<string, object>)d["paidTier"], "id");
                if (!string.IsNullOrEmpty(p)) return p;
            }
            if (d.ContainsKey("currentTier") && d["currentTier"] is Dictionary<string, object>)
            {
                return QuotaEvaluator.GetStr((Dictionary<string, object>)d["currentTier"], "id");
            }
            return null;
        }

        private static async Task<Dictionary<string, object>> PostJsonAsync(string url, string accessToken, string jsonBody, CancellationToken ct)
        {
            using (HttpRequestMessage req = new HttpRequestMessage(HttpMethod.Post, url))
            {
                req.Headers.TryAddWithoutValidation("Authorization", "Bearer " + accessToken);
                req.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");
                using (HttpResponseMessage resp = await SharedHttp.SendAsync(req, ct))
                {
                    string text = await resp.Content.ReadAsStringAsync();
                    if (resp.StatusCode == HttpStatusCode.Forbidden)
                    {
                        if (!string.IsNullOrEmpty(text)
                            && (text.IndexOf("VALIDATION_REQUIRED", StringComparison.OrdinalIgnoreCase) >= 0
                                || text.IndexOf("Verify your account", StringComparison.OrdinalIgnoreCase) >= 0))
                        {
                            throw new AccountValidationRequiredException("Cần xác minh TK Google");
                        }
                        throw new UnauthorizedAccessException("Xác thực không hợp lệ (HTTP 403).");
                    }
                    if (resp.StatusCode == HttpStatusCode.Unauthorized)
                    {
                        throw new UnauthorizedAccessException("Xác thực không hợp lệ (HTTP 401).");
                    }
                    if (!resp.IsSuccessStatusCode)
                    {
                        throw new InvalidOperationException("Cloud Code API HTTP " + ((int)resp.StatusCode).ToString());
                    }
                    JavaScriptSerializer ser = AccountStore.CreateSerializer();
                    return ser.Deserialize<Dictionary<string, object>>(text);
                }
            }
        }

        public static Dictionary<string, object> BuildSnapshotFromQuotaSummary(Dictionary<string, object> summaryResp, string email)
        {
            List<Dictionary<string, object>> parsedBuckets = new List<Dictionary<string, object>>();
            DateTimeOffset nowUtc = DateTimeOffset.UtcNow;

            if (summaryResp != null && summaryResp.ContainsKey("groups") && summaryResp["groups"] is IEnumerable)
            {
                foreach (object gObj in (IEnumerable)summaryResp["groups"])
                {
                    Dictionary<string, object> grp = gObj as Dictionary<string, object>;
                    if (grp == null) continue;
                    string grpName = QuotaEvaluator.GetStr(grp, "displayName");
                    if (!grp.ContainsKey("buckets") || !(grp["buckets"] is IEnumerable)) continue;

                    foreach (object bObj in (IEnumerable)grp["buckets"])
                    {
                        Dictionary<string, object> b = bObj as Dictionary<string, object>;
                        if (b == null) continue;

                        string bucketId = QuotaEvaluator.GetStr(b, "bucketId").Trim();
                        bool isGemini = bucketId.StartsWith("gemini", StringComparison.OrdinalIgnoreCase)
                            || (string.IsNullOrEmpty(bucketId) && grpName.IndexOf("Gemini", StringComparison.OrdinalIgnoreCase) >= 0);
                        if (!isGemini) continue;

                        string window = QuotaEvaluator.GetStr(b, "window").Trim();
                        bool isWeekly = string.Equals(window, "weekly", StringComparison.OrdinalIgnoreCase)
                            || bucketId.IndexOf("weekly", StringComparison.OrdinalIgnoreCase) >= 0;

                        string rst = QuotaEvaluator.GetStr(b, "resetTime").Trim();
                        double remFrac = 0.0;
                        if (b.ContainsKey("remainingFraction") && b["remainingFraction"] != null)
                        {
                            try { remFrac = Convert.ToDouble(b["remainingFraction"], CultureInfo.InvariantCulture); }
                            catch { remFrac = 0.0; }
                        }
                        if (remFrac < 0.0) remFrac = 0.0;
                        if (remFrac > 1.0) remFrac = 1.0;

                        bool isExh = (remFrac <= 0.0);
                        double resetMs = 0.0;
                        if (!string.IsNullOrEmpty(rst))
                        {
                            DateTimeOffset rDto;
                            if (DateTimeOffset.TryParse(rst, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out rDto))
                            {
                                double diff = (rDto.ToUniversalTime() - nowUtc).TotalMilliseconds;
                                if (diff > 0) resetMs = diff;
                            }
                        }

                        Dictionary<string, object> entry = new Dictionary<string, object>();
                        entry["label"] = isWeekly ? "Gemini 1 Tuần" : "Gemini 5 Giờ";
                        entry["modelId"] = string.IsNullOrEmpty(bucketId) ? (isWeekly ? "gemini-weekly" : "gemini-5h") : bucketId;
                        entry["remainingPercentage"] = remFrac;
                        entry["isExhausted"] = isExh;
                        if (!string.IsNullOrEmpty(rst)) entry["resetTime"] = rst;
                        if (resetMs > 0) entry["timeUntilResetMs"] = Math.Round(resetMs);
                        entry["isWeeklyWindow"] = isWeekly;
                        entry["isAutocompleteOnly"] = false;
                        parsedBuckets.Add(entry);
                    }
                }
            }

            Dictionary<string, object> snapshot = new Dictionary<string, object>();
            snapshot["timestamp"] = DateTime.UtcNow.ToString("o");
            snapshot["method"] = "google";
            snapshot["endpoint"] = AccountStore.QuotaCacheSchemaTag;
            snapshot["email"] = email;
            snapshot["models"] = parsedBuckets;
            return snapshot;
        }

        private static Dictionary<string, object> BuildSnapshotObject(
            Dictionary<string, object> modelsResp,
            string email,
            Dictionary<string, DateTimeOffset> priorWeeklyMap)
        {
            List<Dictionary<string, object>> parsedModels = new List<Dictionary<string, object>>();
            DateTimeOffset nowUtc = DateTimeOffset.UtcNow;

            if (modelsResp != null && modelsResp.ContainsKey("models") && modelsResp["models"] is Dictionary<string, object>)
            {
                Dictionary<string, object> map = (Dictionary<string, object>)modelsResp["models"];
                foreach (KeyValuePair<string, object> kv in map)
                {
                    string modelId = kv.Key;
                    Dictionary<string, object> m = kv.Value as Dictionary<string, object>;
                    if (m == null || !ShouldIncludeModel(modelId, m)) continue;

                    Dictionary<string, object> qi = m["quotaInfo"] as Dictionary<string, object>;
                    string display = QuotaEvaluator.GetStr(m, "displayName");
                    if (string.IsNullOrEmpty(display)) display = QuotaEvaluator.GetStr(m, "label");
                    if (string.IsNullOrEmpty(display)) display = modelId;

                    string rst = (qi != null) ? QuotaEvaluator.GetStr(qi, "resetTime") : "";
                    bool hasRem = (qi != null && qi.ContainsKey("remainingFraction") && qi["remainingFraction"] != null);
                    double remFrac = 0.0;
                    if (hasRem)
                    {
                        try { remFrac = Convert.ToDouble(qi["remainingFraction"], CultureInfo.InvariantCulture); }
                        catch { remFrac = 0.0; }
                    }
                    bool isExh = (qi != null && qi.ContainsKey("isExhausted") && qi["isExhausted"] != null && Convert.ToBoolean(qi["isExhausted"]))
                        || (hasRem && remFrac <= 0.0)
                        || (!hasRem && !string.IsNullOrWhiteSpace(rst));

                    double resetMs = 0.0;
                    bool isWeekly = false;

                    if (!string.IsNullOrEmpty(rst))
                    {
                        DateTimeOffset rDto;
                        if (DateTimeOffset.TryParse(rst, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out rDto))
                        {
                            DateTimeOffset rUtc = rDto.ToUniversalTime();
                            double diff = (rUtc - nowUtc).TotalMilliseconds;
                            if (diff > 0) resetMs = diff;
                            if (diff > (5.25 * 3600.0 * 1000.0)) isWeekly = true;

                            // F-18: Fuzzy 10-minute match against prior weekly reset timestamp (immune to .000Z / minor clock drift)
                            DateTimeOffset priorUtc;
                            if (!isWeekly && priorWeeklyMap != null && priorWeeklyMap.TryGetValue(modelId, out priorUtc))
                            {
                                if (Math.Abs((rUtc - priorUtc).TotalMinutes) <= 10.0)
                                {
                                    isWeekly = true;
                                }
                            }
                        }
                    }

                    bool isAuto = modelId.IndexOf("gemini-2.5", StringComparison.OrdinalIgnoreCase) >= 0
                        || display.IndexOf("Gemini 2.5", StringComparison.OrdinalIgnoreCase) >= 0;

                    Dictionary<string, object> entry = new Dictionary<string, object>();
                    entry["label"] = display;
                    entry["modelId"] = modelId;
                    if (hasRem) entry["remainingPercentage"] = remFrac;
                    entry["isExhausted"] = isExh;
                    if (!string.IsNullOrEmpty(rst)) entry["resetTime"] = rst;
                    if (resetMs > 0) entry["timeUntilResetMs"] = Math.Round(resetMs);
                    entry["isWeeklyWindow"] = isWeekly;
                    entry["isAutocompleteOnly"] = isAuto;
                    parsedModels.Add(entry);
                }
            }

            parsedModels.Sort(delegate(Dictionary<string, object> a, Dictionary<string, object> b)
            {
                int cmp = string.Compare(QuotaEvaluator.GetStr(a, "label"), QuotaEvaluator.GetStr(b, "label"), StringComparison.OrdinalIgnoreCase);
                return (cmp != 0) ? cmp : string.Compare(QuotaEvaluator.GetStr(a, "modelId"), QuotaEvaluator.GetStr(b, "modelId"), StringComparison.OrdinalIgnoreCase);
            });

            Dictionary<string, object> snapshot = new Dictionary<string, object>();
            snapshot["timestamp"] = DateTime.UtcNow.ToString("o");
            snapshot["method"] = "google";
            snapshot["endpoint"] = AccountStore.QuotaCacheSchemaTag;
            snapshot["email"] = email;
            snapshot["models"] = parsedModels;
            return snapshot;
        }

        private static bool ShouldIncludeModel(string modelId, Dictionary<string, object> model)
        {
            if (string.IsNullOrEmpty(modelId) || model == null) return false;
            if (modelId.StartsWith("chat_", StringComparison.OrdinalIgnoreCase) || modelId.StartsWith("tab_", StringComparison.OrdinalIgnoreCase)) return false;
            if (modelId.IndexOf("image", StringComparison.OrdinalIgnoreCase) >= 0) return false;
            if (modelId.StartsWith("rev", StringComparison.OrdinalIgnoreCase)) return false;
            if (modelId.IndexOf("mquery", StringComparison.OrdinalIgnoreCase) >= 0 || modelId.IndexOf("lite", StringComparison.OrdinalIgnoreCase) >= 0) return false;
            if (!model.ContainsKey("quotaInfo") || !(model["quotaInfo"] is Dictionary<string, object>)) return false;
            return true;
        }

        public async Task<string> RunOAuthLoginAsync(AccountStore store, bool noBrowser, Action<string> onAuthUrlReady, CancellationToken ct)
        {
            OAuthClientConfig oauth = GetOAuthConfig();
            TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();

            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            string redirectUri = "http://127.0.0.1:" + port.ToString() + "/callback";
            string state = GenerateRandomHex(16);

            string scope = "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email";
            string authUrl = AuthEndpoint
                + "?client_id=" + Uri.EscapeDataString(oauth.ClientId)
                + "&redirect_uri=" + Uri.EscapeDataString(redirectUri)
                + "&response_type=code"
                + "&scope=" + Uri.EscapeDataString(scope)
                + "&access_type=offline"
                + "&prompt=consent"
                + "&state=" + Uri.EscapeDataString(state);

            if (onAuthUrlReady != null) onAuthUrlReady(authUrl);

            if (!noBrowser)
            {
                try
                {
                    Process.Start(new ProcessStartInfo(authUrl) { UseShellExecute = true });
                }
                catch { }
            }

            using (CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                timeoutCts.CancelAfter(TimeSpan.FromSeconds(180));
                using (timeoutCts.Token.Register(delegate { try { listener.Stop(); } catch { } }))
                {
                    try
                    {
                        while (!timeoutCts.Token.IsCancellationRequested)
                        {
                            TcpClient client = null;
                            try
                            {
                                client = await listener.AcceptTcpClientAsync();
                            }
                            catch (Exception ex)
                            {
                                // F-16: Translate socket/listener stop on cancel/timeout into OperationCanceledException
                                if (timeoutCts.IsCancellationRequested || ex is ObjectDisposedException || ex is SocketException)
                                {
                                    throw new OperationCanceledException();
                                }
                                throw;
                            }

                            string code = await HandleCallbackClientWithTimeoutAsync(client, state, timeoutCts.Token);
                            if (code == null) continue; // Idle preconnect socket or /favicon.ico

                            FormUrlEncodedContent form = new FormUrlEncodedContent(new KeyValuePair<string, string>[]
                            {
                                new KeyValuePair<string, string>("code", code),
                                new KeyValuePair<string, string>("client_id", oauth.ClientId),
                                new KeyValuePair<string, string>("client_secret", oauth.ClientSecret),
                                new KeyValuePair<string, string>("redirect_uri", redirectUri),
                                new KeyValuePair<string, string>("grant_type", "authorization_code")
                            });

                            string accessTok;
                            string refreshTok;
                            int expiresIn = 3600;
                            using (HttpResponseMessage tokResp = await SharedHttp.PostAsync(TokenEndpoint, form, timeoutCts.Token))
                            {
                                string tokBody = await tokResp.Content.ReadAsStringAsync();
                                if (!tokResp.IsSuccessStatusCode) throw new InvalidOperationException("Đổi mã OAuth thất bại.");
                                Dictionary<string, object> td = AccountStore.CreateSerializer().Deserialize<Dictionary<string, object>>(tokBody);
                                accessTok = QuotaEvaluator.GetStr(td, "access_token");
                                refreshTok = QuotaEvaluator.GetStr(td, "refresh_token");
                                if (td.ContainsKey("expires_in") && td["expires_in"] != null)
                                {
                                    try { expiresIn = Convert.ToInt32(td["expires_in"]); } catch { expiresIn = 3600; }
                                }
                            }

                            string email = await FetchUserEmailAsync(accessTok, timeoutCts.Token);
                            if (string.IsNullOrEmpty(email) || !SecurityUtil.IsSafeAccountIdentifier(email))
                            {
                                throw new InvalidOperationException("Không lấy được email tài khoản Google.");
                            }

                            string projectId = await ResolveProjectIdAsync(accessTok, timeoutCts.Token);
                            timeoutCts.Token.ThrowIfCancellationRequested();

                            AccountTokens newTokens = new AccountTokens
                            {
                                AccessToken = accessTok,
                                RefreshToken = refreshTok ?? "",
                                ExpiresAtMs = AccountStore.UtcNowEpochMs() + (expiresIn * 1000L),
                                Email = email,
                                ProjectId = projectId
                            };

                            await Task.Run(delegate
                            {
                                timeoutCts.Token.ThrowIfCancellationRequested();
                                store.AddNewAccount(newTokens, email);
                            }, timeoutCts.Token);
                            return email;
                        }
                    }
                    finally
                    {
                        try { listener.Stop(); } catch { }
                    }
                }
            }
            throw new OperationCanceledException();
        }

        // F-16: 3s read timeout + cancellation socket disposal prevents Chromium speculative TCP preconnect hang
        private static async Task<string> HandleCallbackClientWithTimeoutAsync(TcpClient client, string expectedState, CancellationToken ct)
        {
            using (client)
            using (ct.Register(delegate { try { client.Close(); } catch { } }))
            {
                string reqLine = null;
                NetworkStream ns = null;
                try
                {
                    ns = client.GetStream();
                    StreamReader sr = new StreamReader(ns, Encoding.ASCII, false, 4096, true);
                    Task<string> readTask = sr.ReadLineAsync();
                    Task completed = await Task.WhenAny(readTask, Task.Delay(3000, ct));
                    if (completed != readTask)
                    {
                        if (ct.IsCancellationRequested) throw new OperationCanceledException();
                        return null; // Idle preconnect socket timed out cleanly after 3s
                    }
                    reqLine = await readTask;
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch
                {
                    if (ct.IsCancellationRequested) throw new OperationCanceledException();
                    return null;
                }

                if (string.IsNullOrEmpty(reqLine)) return null;
                string[] parts = reqLine.Split(' ');
                if (parts.Length < 2) return null;
                string rawTarget = parts[1];
                if (!rawTarget.StartsWith("/callback", StringComparison.OrdinalIgnoreCase))
                {
                    WriteHttpHtml(ns, "404 Not Found", "<html><body>Not Found</body></html>");
                    return null;
                }

                int qIdx = rawTarget.IndexOf('?');
                string query = (qIdx >= 0) ? rawTarget.Substring(qIdx + 1) : "";
                Dictionary<string, string> qp = ParseQueryString(query);

                string err;
                if (qp.TryGetValue("error", out err) && !string.IsNullOrEmpty(err))
                {
                    WriteHttpHtml(ns, "400 Bad Request", "<html><body style='font-family:Segoe UI;text-align:center;padding:40px'><h2>Đăng nhập bị từ chối</h2><p>Bạn có thể đóng tab này.</p></body></html>");
                    throw new InvalidOperationException("Người dùng đã từ chối cấp quyền OAuth.");
                }

                string code;
                string st;
                qp.TryGetValue("code", out code);
                qp.TryGetValue("state", out st);
                if (string.IsNullOrEmpty(code) || !string.Equals(st, expectedState, StringComparison.Ordinal))
                {
                    WriteHttpHtml(ns, "400 Bad Request", "<html><body style='font-family:Segoe UI;text-align:center;padding:40px'><h2>Yêu cầu không hợp lệ</h2></body></html>");
                    throw new InvalidOperationException("State OAuth không khớp.");
                }

                WriteHttpHtml(ns, "200 OK", "<html><head><meta charset='utf-8'/></head><body style='background:#18181B;color:#E4E4E7;font-family:Segoe UI,sans-serif;text-align:center;padding:48px'><h2>Đăng nhập thành công</h2><p style='color:#A1A1AA'>Tài khoản đã được thêm vào Antigravity Gemini Quota. Bạn có thể đóng tab này.</p></body></html>");
                return code;
            }
        }

        private static void WriteHttpHtml(NetworkStream ns, string status, string html)
        {
            if (ns == null) return;
            try
            {
                byte[] bodyBytes = Encoding.UTF8.GetBytes(html);
                string header = "HTTP/1.1 " + status + "\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: "
                    + bodyBytes.Length.ToString() + "\r\nConnection: close\r\n\r\n";
                byte[] hdrBytes = Encoding.ASCII.GetBytes(header);
                ns.Write(hdrBytes, 0, hdrBytes.Length);
                ns.Write(bodyBytes, 0, bodyBytes.Length);
                ns.Flush();
            }
            catch { }
        }

        private static Dictionary<string, string> ParseQueryString(string query)
        {
            Dictionary<string, string> d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrEmpty(query)) return d;
            string[] pairs = query.Split('&');
            for (int i = 0; i < pairs.Length; i++)
            {
                int eq = pairs[i].IndexOf('=');
                if (eq > 0)
                {
                    string k = Uri.UnescapeDataString(pairs[i].Substring(0, eq).Replace('+', ' '));
                    string v = Uri.UnescapeDataString(pairs[i].Substring(eq + 1).Replace('+', ' '));
                    d[k] = v;
                }
            }
            return d;
        }

        private static async Task<string> FetchUserEmailAsync(string accessToken, CancellationToken ct)
        {
            using (HttpRequestMessage req = new HttpRequestMessage(HttpMethod.Get, UserInfoEndpoint))
            {
                req.Headers.TryAddWithoutValidation("Authorization", "Bearer " + accessToken);
                using (HttpResponseMessage resp = await SharedHttp.SendAsync(req, ct))
                {
                    if (!resp.IsSuccessStatusCode) return null;
                    string json = await resp.Content.ReadAsStringAsync();
                    Dictionary<string, object> d = AccountStore.CreateSerializer().Deserialize<Dictionary<string, object>>(json);
                    return QuotaEvaluator.GetStr(d, "email");
                }
            }
        }

        private static string GenerateRandomHex(int numBytes)
        {
            byte[] buf = new byte[numBytes];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(buf);
            }
            StringBuilder sb = new StringBuilder(numBytes * 2);
            for (int i = 0; i < buf.Length; i++) sb.Append(buf[i].ToString("x2"));
            return sb.ToString();
        }

        private static string EscapeJsonString(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Replace("\\", "\\\\").Replace("\"", "\\\"");
        }
    }

    // ============================================================================================
    // 4. QUOTA EVALUATOR, PRIORITY RANKING & ADAPTIVE SCHEDULER
    // ============================================================================================
    internal static class QuotaEvaluator
    {
        private const double WeeklySpanThresholdMs = 5.25 * 3600.0 * 1000.0;
        public const double FailureCooldownSeconds = 300.0; // 5 minutes

        public static string GetStr(Dictionary<string, object> d, string key)
        {
            if (d != null && d.ContainsKey(key) && d[key] != null) return d[key].ToString();
            return "";
        }

        public static bool IsGeminiModel(string modelId, string label)
        {
            bool hasGemini = (modelId.IndexOf("gemini", StringComparison.OrdinalIgnoreCase) >= 0)
                || (label.IndexOf("gemini", StringComparison.OrdinalIgnoreCase) >= 0);
            if (!hasGemini) return false;
            if (modelId.IndexOf("claude", StringComparison.OrdinalIgnoreCase) >= 0) return false;
            if (modelId.IndexOf("gpt", StringComparison.OrdinalIgnoreCase) >= 0) return false;
            if (modelId.IndexOf("openai", StringComparison.OrdinalIgnoreCase) >= 0) return false;
            return true;
        }

        public static bool IsModelWeeklyWindow(Dictionary<string, object> m, double cachedAtEpochMs, DateTimeOffset nowUtc)
        {
            if (m == null) return false;
            if (m.ContainsKey("isWeeklyWindow") && m["isWeeklyWindow"] != null)
            {
                try { return Convert.ToBoolean(m["isWeeklyWindow"]); }
                catch { }
            }

            string iso = GetStr(m, "resetTime");
            if (!string.IsNullOrWhiteSpace(iso))
            {
                DateTimeOffset rDto;
                if (DateTimeOffset.TryParse(iso, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out rDto))
                {
                    DateTimeOffset rUtc = rDto.ToUniversalTime();
                    if (cachedAtEpochMs > 0)
                    {
                        DateTimeOffset capturedUtc = new DateTimeOffset(1970, 1, 1, 0, 0, 0, TimeSpan.Zero).AddMilliseconds(cachedAtEpochMs);
                        if ((rUtc - capturedUtc).TotalMilliseconds > WeeklySpanThresholdMs) return true;
                    }
                    if ((rUtc - nowUtc).TotalMilliseconds > WeeklySpanThresholdMs) return true;
                }
            }
            else if (m.ContainsKey("timeUntilResetMs") && m["timeUntilResetMs"] != null)
            {
                try
                {
                    double ms = Convert.ToDouble(m["timeUntilResetMs"], CultureInfo.InvariantCulture);
                    if (ms > WeeklySpanThresholdMs) return true;
                }
                catch { }
            }
            return false;
        }

        public static List<AccountRowItem> EvaluateAndSort(
            List<AccountStateSnapshot> snapshots,
            Dictionary<string, FetchFailureInfo> failures,
            DateTimeOffset nowUtc)
        {
            List<AccountRowItem> rows = new List<AccountRowItem>();
            if (snapshots == null) return rows;

            for (int i = 0; i < snapshots.Count; i++)
            {
                AccountStateSnapshot st = snapshots[i];
                string failReason;
                bool inFailureCooldown = TryGetActiveFailure(failures, st.Email, st.DirName, nowUtc, out failReason);

                List<ParsedModelQuota> allGemini = new List<ParsedModelQuota>();

                if (st.Snapshot != null && st.Snapshot.ContainsKey("models") && st.Snapshot["models"] is IEnumerable)
                {
                    foreach (object mObj in (IEnumerable)st.Snapshot["models"])
                    {
                        Dictionary<string, object> mDict = mObj as Dictionary<string, object>;
                        if (mDict == null) continue;
                        string mid = GetStr(mDict, "modelId");
                        string lbl = GetStr(mDict, "label");
                        if (!IsGeminiModel(mid, lbl)) continue;

                        ParsedModelQuota pm = ParseModel(mDict, st.CachedAtEpochMs, st.CacheAgeSec, nowUtc);
                        if (pm != null)
                        {
                            allGemini.Add(pm);
                        }
                    }
                }

                List<ParsedModelQuota> gemini = new List<ParsedModelQuota>();
                for (int j = 0; j < allGemini.Count; j++)
                {
                    if (!allGemini[j].IsAutocompleteOnly) gemini.Add(allGemini[j]);
                }
                if (gemini.Count == 0) gemini = allGemini;

                bool anyResetExpired = false;
                bool anyNeedsPostResetFetch = false;
                for (int j = 0; j < gemini.Count; j++)
                {
                    if (gemini[j].ResetExpired) anyResetExpired = true;
                    if (gemini[j].NeedsPostResetFetch) anyNeedsPostResetFetch = true;
                }

                if (gemini.Count == 0)
                {
                    // F-29: Only mark NeedsResetRefresh when uncached (st.Snapshot == null); empty HTTP 200 snapshots must not poll every 15s
                    bool isUncached = (st.Snapshot == null);
                    string persistedErr = (st.Snapshot != null) ? GetStr(st.Snapshot, "accountError").Trim() : "";
                    bool hasPersistedErr = !string.IsNullOrEmpty(persistedErr);
                    bool showCrit = inFailureCooldown || hasPersistedErr;

                    string m5Text = inFailureCooldown ? "Lỗi kiểm tra" : (hasPersistedErr ? "Cần xác minh" : (isUncached ? "Chưa tải" : "Không có model"));
                    string s5Text = inFailureCooldown
                        ? (string.IsNullOrEmpty(failReason) ? "Tạm hoãn thử lại" : failReason)
                        : (hasPersistedErr ? persistedErr : (isUncached ? "-" : "Chưa cấp quota"));
                    string mWkText = inFailureCooldown ? "Lỗi xác thực / mạng" : (hasPersistedErr ? "Tạm khóa (403)" : (isUncached ? "Chưa tải" : "Không có model"));
                    string sWkText = hasPersistedErr ? "Mở Google xác minh" : "-";

                    rows.Add(new AccountRowItem
                    {
                        DirName = st.DirName,
                        RawEmail = st.Email,
                        IsActive = st.IsActive,
                        Main5h = m5Text,
                        Sub5h = s5Text,
                        Bar5h = 0,
                        Tier5h = showCrit ? "crit" : "muted",
                        MainWk = mWkText,
                        SubWk = sWkText,
                        BarWk = 0,
                        TierWk = showCrit ? "crit" : "muted",
                        RawEffectiveFraction = -1.0,
                        EffectivePct = -1.0,
                        BindingResetMs = double.MaxValue,
                        StatusRank = 2,
                        IsWeeklyBottleneck = 1,
                        ResetBucket = int.MaxValue,
                        ActiveRank = st.IsActive ? 0 : 1,
                        CacheAgeSec = st.CacheAgeSec,
                        NeedsResetRefresh = isUncached && !inFailureCooldown,
                        HasRecentError = inFailureCooldown,
                        ErrorReason = hasPersistedErr ? persistedErr : failReason
                    });
                    continue;
                }

                List<ParsedModelQuota> m5h = new List<ParsedModelQuota>();
                List<ParsedModelQuota> mWk = new List<ParsedModelQuota>();
                for (int j = 0; j < gemini.Count; j++)
                {
                    if (gemini[j].IsWeeklyWindow) mWk.Add(gemini[j]);
                    else m5h.Add(gemini[j]);
                }

                bool has5h = m5h.Count > 0;
                bool hasWk = mWk.Count > 0;

                double raw5h = 0, pct5h = 0, ms5h = 0, bar5h = 0;
                string main5h = "-", sub5h = "", tier5h = "muted";

                if (has5h)
                {
                    ParsedModelQuota min5 = PickMinModel(m5h);
                    raw5h = min5.RemainingFraction;
                    pct5h = Math.Round(raw5h * 100.0, 1);
                    ms5h = min5.TimeUntilResetMs;
                    string cd5 = min5.ResetExpired ? "Đến giờ reset" : FormatCountdown(ms5h);
                    string rt5 = FormatLocalReset(min5.ResetTimeIso, false);
                    main5h = pct5h.ToString("0.0", CultureInfo.InvariantCulture) + "%";
                    sub5h = (ms5h > 0 && !string.IsNullOrEmpty(rt5)) ? (cd5 + " (" + rt5 + ")") : cd5;
                    bar5h = pct5h;
                    tier5h = GetTierKey(pct5h, raw5h);
                }

                double rawWk = 0, pctWk = 0, msWk = 0, barWk = 0;
                string mainWk = "-", subWk = "", tierWk = "muted";

                if (hasWk)
                {
                    ParsedModelQuota minW = PickMinModel(mWk);
                    rawWk = minW.RemainingFraction;
                    pctWk = Math.Round(rawWk * 100.0, 1);
                    msWk = minW.TimeUntilResetMs;
                    string cdW = minW.ResetExpired ? "Đến giờ reset" : FormatCountdown(msWk);
                    string rtW = FormatLocalReset(minW.ResetTimeIso, true);
                    mainWk = pctWk.ToString("0.0", CultureInfo.InvariantCulture) + "%";
                    subWk = (msWk > 0 && !string.IsNullOrEmpty(rtW)) ? (cdW + " (" + rtW + ")") : cdW;
                    barWk = pctWk;
                    tierWk = GetTierKey(pctWk, rawWk);
                }

                if (has5h && hasWk && rawWk <= 0.0 && raw5h > 0.0)
                {
                    main5h = "0.0%";
                    sub5h = anyResetExpired ? "Đến giờ reset" : "Hết trần tuần";
                    bar5h = 0.0;
                    tier5h = "crit";
                }
                else if (has5h && !hasWk)
                {
                    if (pct5h >= 99.95)
                    {
                        mainWk = "100.0%";
                        subWk = "Còn nguyên";
                        barWk = 100.0;
                        tierWk = "good";
                    }
                    else
                    {
                        mainWk = ">= " + pct5h.ToString("0.0", CultureInfo.InvariantCulture) + "%";
                        subWk = "Chưa chạm trần";
                        barWk = pct5h;
                        tierWk = GetTierKey(pct5h, raw5h);
                    }
                }
                else if (hasWk && !has5h)
                {
                    if (rawWk <= 0.0)
                    {
                        main5h = "0.0%";
                        sub5h = anyResetExpired ? "Đến giờ reset" : "Hết trần tuần";
                        bar5h = 0.0;
                        tier5h = "crit";
                    }
                    else if (pctWk >= 99.95)
                    {
                        main5h = "100.0%";
                        sub5h = "Chu kỳ tuần";
                        bar5h = 100.0;
                        tier5h = "good";
                    }
                    else
                    {
                        main5h = "Trần " + pctWk.ToString("0.0", CultureInfo.InvariantCulture) + "%";
                        sub5h = anyResetExpired ? "Đến giờ reset" : "Theo giới hạn tuần";
                        bar5h = pctWk;
                        tier5h = GetTierKey(pctWk, rawWk);
                    }
                }

                if (inFailureCooldown)
                {
                    sub5h = string.IsNullOrEmpty(failReason) ? "Lỗi kiểm tra (cache)" : ("Lỗi: " + failReason);
                }

                double rawEff;
                double effPct;
                double bindingResetMs;
                int isWeeklyBottleneck;

                if (has5h && hasWk)
                {
                    if (raw5h <= 0.0 && rawWk <= 0.0)
                    {
                        rawEff = 0.0; effPct = 0.0; bindingResetMs = Math.Max(ms5h, msWk); isWeeklyBottleneck = 1;
                    }
                    else if (rawWk < raw5h)
                    {
                        rawEff = rawWk; effPct = pctWk; bindingResetMs = msWk; isWeeklyBottleneck = 1;
                    }
                    else
                    {
                        rawEff = raw5h; effPct = pct5h; bindingResetMs = ms5h; isWeeklyBottleneck = 0;
                    }
                }
                else if (has5h)
                {
                    rawEff = raw5h; effPct = pct5h; bindingResetMs = ms5h; isWeeklyBottleneck = 0;
                }
                else
                {
                    rawEff = rawWk; effPct = pctWk; bindingResetMs = msWk; isWeeklyBottleneck = 1;
                }

                int statusRank;
                if (inFailureCooldown) statusRank = 2;
                else if (rawEff > 0.0) statusRank = 0;
                else statusRank = 1;

                int resetBucket = (bindingResetMs > 0) ? (int)Math.Floor(bindingResetMs / 300000.0) : 0;

                rows.Add(new AccountRowItem
                {
                    DirName = st.DirName,
                    RawEmail = st.Email,
                    IsActive = st.IsActive,
                    Main5h = main5h,
                    Sub5h = sub5h,
                    Bar5h = bar5h,
                    Tier5h = tier5h,
                    MainWk = mainWk,
                    SubWk = subWk,
                    BarWk = barWk,
                    TierWk = tierWk,
                    RawEffectiveFraction = rawEff,
                    EffectivePct = effPct,
                    BindingResetMs = bindingResetMs,
                    StatusRank = statusRank,
                    IsWeeklyBottleneck = isWeeklyBottleneck,
                    ResetBucket = resetBucket,
                    ActiveRank = st.IsActive ? 0 : 1,
                    CacheAgeSec = st.CacheAgeSec,
                    NeedsResetRefresh = anyNeedsPostResetFetch && !inFailureCooldown,
                    HasRecentError = inFailureCooldown,
                    ErrorReason = failReason
                });
            }

            rows.Sort(CompareRows);
            return rows;
        }

        private static int CompareRows(AccountRowItem a, AccountRowItem b)
        {
            int c = a.StatusRank.CompareTo(b.StatusRank);
            if (c != 0) return c;

            if (a.StatusRank == 1)
            {
                c = a.BindingResetMs.CompareTo(b.BindingResetMs);
                if (c != 0) return c;
                c = a.ActiveRank.CompareTo(b.ActiveRank);
                if (c != 0) return c;
                return string.Compare(a.RawEmail, b.RawEmail, StringComparison.OrdinalIgnoreCase);
            }

            int bucketA = (int)Math.Round(a.RawEffectiveFraction * 2000.0);
            int bucketB = (int)Math.Round(b.RawEffectiveFraction * 2000.0);
            c = bucketB.CompareTo(bucketA);
            if (c != 0) return c;

            c = a.IsWeeklyBottleneck.CompareTo(b.IsWeeklyBottleneck);
            if (c != 0) return c;

            c = a.ResetBucket.CompareTo(b.ResetBucket);
            if (c != 0) return c;

            c = a.ActiveRank.CompareTo(b.ActiveRank);
            if (c != 0) return c;

            return string.Compare(a.RawEmail, b.RawEmail, StringComparison.OrdinalIgnoreCase);
        }

        private static bool TryGetActiveFailure(
            Dictionary<string, FetchFailureInfo> failures,
            string email,
            string dirName,
            DateTimeOffset nowUtc,
            out string reason)
        {
            reason = "";
            if (failures == null || failures.Count == 0) return false;
            FetchFailureInfo info;
            if (failures.TryGetValue(email, out info) || failures.TryGetValue(dirName, out info))
            {
                if ((nowUtc - info.FailedAtUtc).TotalSeconds < FailureCooldownSeconds)
                {
                    reason = info.Reason ?? "";
                    return true;
                }
            }
            return false;
        }

        private static ParsedModelQuota ParseModel(Dictionary<string, object> m, double cachedAtEpochMs, double cacheAgeSec, DateTimeOffset nowUtc)
        {
            string isoStr = GetStr(m, "resetTime");
            bool hasRem = m.ContainsKey("remainingPercentage") && m["remainingPercentage"] != null;
            bool isExh = (m.ContainsKey("isExhausted") && m["isExhausted"] != null && Convert.ToBoolean(m["isExhausted"]))
                || (!hasRem && !string.IsNullOrWhiteSpace(isoStr));

            if (!hasRem && !isExh) return null;

            double remFrac = 0.0;
            if (hasRem)
            {
                try { remFrac = Convert.ToDouble(m["remainingPercentage"], CultureInfo.InvariantCulture); }
                catch { remFrac = 0.0; }
            }
            if (isExh) remFrac = 0.0;
            if (remFrac < 0.0) remFrac = 0.0;
            if (remFrac > 1.0) remFrac = 1.0;

            double resetMs = 0.0;
            bool resetExpired = false;
            bool needsPostResetFetch = false;

            if (!string.IsNullOrWhiteSpace(isoStr))
            {
                DateTimeOffset resetDto;
                if (DateTimeOffset.TryParse(isoStr, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out resetDto))
                {
                    DateTimeOffset resetUtc = resetDto.ToUniversalTime();
                    double diff = (resetUtc - nowUtc).TotalMilliseconds;
                    if (diff > 0)
                    {
                        resetMs = diff;
                    }
                    else
                    {
                        resetMs = 0.0;
                        if (remFrac < 0.999)
                        {
                            resetExpired = true;
                            double resetEpochMs = (resetUtc - new DateTimeOffset(1970, 1, 1, 0, 0, 0, TimeSpan.Zero)).TotalMilliseconds;
                            // F-23: Only trigger post-reset fetch if snapshot was captured before/at resetTime, or after a 120s cooldown
                            if (cachedAtEpochMs <= 0 || cachedAtEpochMs <= resetEpochMs || cacheAgeSec >= 120.0)
                            {
                                needsPostResetFetch = true;
                            }
                        }
                    }
                }
            }
            else if (m.ContainsKey("timeUntilResetMs") && m["timeUntilResetMs"] != null)
            {
                try { resetMs = Math.Max(0.0, Convert.ToDouble(m["timeUntilResetMs"], CultureInfo.InvariantCulture)); }
                catch { resetMs = 0.0; }
            }

            bool isWeekly = IsModelWeeklyWindow(m, cachedAtEpochMs, nowUtc);
            bool isAuto = m.ContainsKey("isAutocompleteOnly") && m["isAutocompleteOnly"] != null && Convert.ToBoolean(m["isAutocompleteOnly"]);

            return new ParsedModelQuota
            {
                RemainingFraction = remFrac,
                TimeUntilResetMs = resetMs,
                ResetTimeIso = isoStr,
                IsWeeklyWindow = isWeekly,
                ResetExpired = resetExpired,
                NeedsPostResetFetch = needsPostResetFetch,
                IsAutocompleteOnly = isAuto
            };
        }

        private static ParsedModelQuota PickMinModel(List<ParsedModelQuota> list)
        {
            ParsedModelQuota best = list[0];
            for (int i = 1; i < list.Count; i++)
            {
                ParsedModelQuota cur = list[i];
                if (cur.RemainingFraction < best.RemainingFraction)
                {
                    best = cur;
                }
                else if (Math.Abs(cur.RemainingFraction - best.RemainingFraction) < 1e-9 && cur.TimeUntilResetMs < best.TimeUntilResetMs)
                {
                    best = cur;
                }
            }
            return best;
        }

        private static string GetTierKey(double pctRounded, double rawFrac)
        {
            if (rawFrac <= 0.0) return "crit";
            if (pctRounded >= 30.0) return "good";
            if (pctRounded >= 10.0) return "warn";
            return "crit";
        }

        public static string FormatCountdown(double ms)
        {
            if (ms <= 0) return "Sẵn sàng";
            TimeSpan ts = TimeSpan.FromMilliseconds(ms);
            if (ts.Days > 0) return string.Format("{0}n {1}g", ts.Days, ts.Hours);
            return string.Format("{0}g {1:D2}p", ts.Hours, ts.Minutes);
        }

        public static string FormatLocalReset(string iso, bool includeDate)
        {
            if (string.IsNullOrWhiteSpace(iso)) return "";
            DateTimeOffset dto;
            if (DateTimeOffset.TryParse(iso, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out dto))
            {
                DateTimeOffset local = dto.ToLocalTime();
                return includeDate ? local.ToString("dd/MM HH:mm") : local.ToString("HH:mm");
            }
            return "";
        }

        // F-27: Verify active account live before switching away if its resetTime passed or valid quota cache is stale (>= 300s)
        public static bool NeedsActivePreSwitchVerification(AccountRowItem active)
        {
            if (active == null || active.HasRecentError) return false;
            if (active.NeedsResetRefresh) return true;
            return active.EffectivePct >= 0.0 && active.CacheAgeSec >= 300.0;
        }

        // F-14: Select ordered auto-switch candidates: first healthy verified >threshold, then post-reset NeedsResetRefresh candidates
        public static List<AccountRowItem> SelectOrderedSwitchCandidates(List<AccountRowItem> sortedRows, AccountRowItem active, int thresholdPct)
        {
            List<AccountRowItem> list = new List<AccountRowItem>();
            if (sortedRows == null) return list;

            // Pass 1: Healthy, non-expired candidates above threshold
            for (int i = 0; i < sortedRows.Count; i++)
            {
                AccountRowItem r = sortedRows[i];
                if (active != null && string.Equals(r.RawEmail, active.RawEmail, StringComparison.OrdinalIgnoreCase)) continue;
                if (r.HasRecentError || r.NeedsResetRefresh) continue;
                if (r.StatusRank > 0 || r.EffectivePct <= thresholdPct) continue;
                // F-30: Only compare RawEffectiveFraction when active itself is healthy (StatusRank == 0)
                if (active != null && active.StatusRank == 0 && r.RawEffectiveFraction <= active.RawEffectiveFraction) continue;
                list.Add(r);
            }

            // Pass 2: Candidates whose resetTime has passed (NeedsResetRefresh == true) — require live refresh to verify 100% recovery
            for (int i = 0; i < sortedRows.Count; i++)
            {
                AccountRowItem r = sortedRows[i];
                if (active != null && string.Equals(r.RawEmail, active.RawEmail, StringComparison.OrdinalIgnoreCase)) continue;
                if (r.HasRecentError || !r.NeedsResetRefresh) continue;
                list.Add(r);
            }

            return list;
        }
    }

    internal sealed class AdaptiveScheduler
    {
        private string _trackedEmail = "";
        private double _prevPct = -1.0;
        private DateTimeOffset _prevSampleUtc = DateTimeOffset.MinValue;
        private double _lastObservedRatePerMin = -1.0;

        public void RecordLiveSample(string activeEmail, double currentPct, DateTimeOffset sampleUtc)
        {
            if (string.Equals(_trackedEmail, activeEmail, StringComparison.OrdinalIgnoreCase)
                && _prevPct >= 0.0
                && _prevSampleUtc > DateTimeOffset.MinValue)
            {
                double mins = (sampleUtc - _prevSampleUtc).TotalMinutes;
                if (mins >= 0.25)
                {
                    double drop = _prevPct - currentPct;
                    if (Math.Abs(drop) < 0.05)
                    {
                        _lastObservedRatePerMin = 0.0;
                    }
                    else if (drop > 0.0)
                    {
                        _lastObservedRatePerMin = drop / mins;
                    }
                    else
                    {
                        _lastObservedRatePerMin = -1.0;
                    }
                }
            }
            else
            {
                _lastObservedRatePerMin = -1.0;
            }

            _trackedEmail = activeEmail ?? "";
            _prevPct = currentPct;
            _prevSampleUtc = sampleUtc;
        }

        public void ResetForAccount(string newEmail)
        {
            _trackedEmail = newEmail ?? "";
            _prevPct = -1.0;
            _prevSampleUtc = DateTimeOffset.MinValue;
            _lastObservedRatePerMin = -1.0;
        }

        public int ComputeNextDelaySeconds(double currentPct, double thresholdPct)
        {
            int baseSec = 1200; // >= 60%: 20m
            if (currentPct < 15.0) baseSec = 120;      // < 15%: 2m
            else if (currentPct < 30.0) baseSec = 300; // 15-29%: 5m
            else if (currentPct < 60.0) baseSec = 600; // 30-59%: 10m

            if (_lastObservedRatePerMin == 0.0)
            {
                return (currentPct >= 15.0) ? 1800 : 600;
            }

            if (_lastObservedRatePerMin > 0.0)
            {
                double margin = Math.Max(0.0, currentPct - thresholdPct);
                double estMins = margin / _lastObservedRatePerMin;
                int predictedSec = (int)Math.Floor(estMins * 60.0 * 0.6);
                if (predictedSec < 90) predictedSec = 90;
                if (predictedSec < baseSec) return predictedSec;
            }

            return baseSec;
        }
    }

    // ============================================================================================
    // 5. IN-PLACE DIFFABLE WPF ROW VIEW HOLDER & DARK CONTROLS (F-09, F-13, F-22)
    // ============================================================================================
    internal static class ThemePalette
    {
        private static readonly Dictionary<string, SolidColorBrush> Brushes = new Dictionary<string, SolidColorBrush>(StringComparer.OrdinalIgnoreCase);
        public static readonly FontFamily UiFont = new FontFamily("Segoe UI");
        public static readonly FontFamily MonoFont = new FontFamily("Consolas, Segoe UI");

        public static SolidColorBrush Brush(string hex)
        {
            SolidColorBrush b;
            if (!Brushes.TryGetValue(hex, out b))
            {
                Color c = (Color)ColorConverter.ConvertFromString(hex);
                b = new SolidColorBrush(c);
                b.Freeze();
                Brushes[hex] = b;
            }
            return b;
        }

        public static Style CreateDarkButtonStyle()
        {
            Style style = new Style(typeof(Button));
            style.Setters.Add(new Setter(Control.BackgroundProperty, Brush("#27272A")));
            style.Setters.Add(new Setter(Control.ForegroundProperty, Brush("#E4E4E7")));
            style.Setters.Add(new Setter(Control.BorderBrushProperty, Brush("#3F3F46")));
            style.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(1)));
            style.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(11, 5, 11, 5)));
            style.Setters.Add(new Setter(FrameworkElement.CursorProperty, Cursors.Hand));
            style.Setters.Add(new Setter(FrameworkElement.SnapsToDevicePixelsProperty, true));

            ControlTemplate tpl = new ControlTemplate(typeof(Button));
            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border), "Bd");
            bd.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            bd.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            bd.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(5));
            bd.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));
            bd.SetValue(UIElement.SnapsToDevicePixelsProperty, true);

            FrameworkElementFactory cp = new FrameworkElementFactory(typeof(ContentPresenter));
            cp.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            cp.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            bd.AppendChild(cp);
            tpl.VisualTree = bd;

            Trigger trHover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            trHover.Setters.Add(new Setter(Border.BackgroundProperty, Brush("#323238"), "Bd"));
            trHover.Setters.Add(new Setter(Border.BorderBrushProperty, Brush("#52525B"), "Bd"));
            tpl.Triggers.Add(trHover);

            Trigger trPress = new Trigger { Property = ButtonBase.IsPressedProperty, Value = true };
            trPress.Setters.Add(new Setter(Border.BackgroundProperty, Brush("#3F3F46"), "Bd"));
            tpl.Triggers.Add(trPress);

            Trigger trDis = new Trigger { Property = UIElement.IsEnabledProperty, Value = false };
            trDis.Setters.Add(new Setter(Border.BackgroundProperty, Brush("#1E1E22"), "Bd"));
            trDis.Setters.Add(new Setter(Border.BorderBrushProperty, Brush("#2C2C32"), "Bd"));
            trDis.Setters.Add(new Setter(Control.ForegroundProperty, Brush("#71717A")));
            tpl.Triggers.Add(trDis);

            style.Setters.Add(new Setter(Control.TemplateProperty, tpl));
            style.Seal();
            return style;
        }
    }

    internal sealed class QuotaCellView
    {
        public readonly StackPanel Root;
        private readonly TextBlock _tbMain;
        private readonly TextBlock _tbSub;
        private readonly Border _barFill;
        private readonly ScaleTransform _barScale;

        private string _lastMain;
        private string _lastSub;
        private string _lastTier;
        private double _lastScale = -1.0;

        public QuotaCellView()
        {
            Root = new StackPanel
            {
                Margin = new Thickness(8, 0, 14, 0),
                VerticalAlignment = VerticalAlignment.Center
            };

            DockPanel topLine = new DockPanel { LastChildFill = true };
            _tbMain = new TextBlock
            {
                FontFamily = ThemePalette.MonoFont,
                FontWeight = FontWeights.SemiBold
            };
            DockPanel.SetDock(_tbMain, Dock.Left);
            topLine.Children.Add(_tbMain);

            _tbSub = new TextBlock
            {
                Foreground = ThemePalette.Brush("#A1A1AA"),
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Bottom,
                Margin = new Thickness(8, 0, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            topLine.Children.Add(_tbSub);
            Root.Children.Add(topLine);

            Border track = new Border
            {
                Height = 4,
                CornerRadius = new CornerRadius(2),
                Background = ThemePalette.Brush("#2A2A30"),
                Margin = new Thickness(0, 5, 0, 0),
                ClipToBounds = true
            };

            _barScale = new ScaleTransform(0.0, 1.0);
            _barFill = new Border
            {
                Height = 4,
                CornerRadius = new CornerRadius(2),
                HorizontalAlignment = HorizontalAlignment.Stretch,
                RenderTransformOrigin = new Point(0.0, 0.5),
                RenderTransform = _barScale
            };
            track.Child = _barFill;
            Root.Children.Add(track);
        }

        public void ApplyScale(double scale)
        {
            _tbMain.FontSize = Math.Round(15.5 * scale, 1);
            _tbSub.FontSize = Math.Round(13.0 * scale, 1);
        }

        public void Bind(string main, string sub, double pct, string tier)
        {
            if (_lastMain != main) { _tbMain.Text = main; _lastMain = main; }
            if (_lastSub != sub) { _tbSub.Text = sub; _lastSub = sub; }

            if (_lastTier != tier)
            {
                _lastTier = tier;
                string textHex = "#71717A";
                string barHex = "#52525B";
                if (tier == "good") { textHex = "#E4E4E7"; barHex = "#5E9E7E"; }
                else if (tier == "warn") { textHex = "#D8B07A"; barHex = "#BA8E52"; }
                else if (tier == "crit") { textHex = "#D88282"; barHex = "#B85C5C"; }

                _tbMain.Foreground = ThemePalette.Brush(textHex);
                _barFill.Background = ThemePalette.Brush(barHex);
            }

            double clamped = Math.Max(0.0, Math.Min(100.0, pct)) / 100.0;
            if (Math.Abs(_lastScale - clamped) > 0.0005)
            {
                _barScale.ScaleX = clamped;
                _lastScale = clamped;
            }
        }
    }

    internal sealed class RowViewHolder
    {
        public readonly Border RootBorder;
        private readonly ColumnDefinition _colRank;
        private readonly ColumnDefinition _colAction;
        private readonly TextBlock _tbRank;
        private readonly TextBlock _tbEmail;
        private readonly Border _tagBorder;
        private readonly TextBlock _tagText;
        private readonly QuotaCellView _cell5h;
        private readonly QuotaCellView _cellWk;
        private readonly Button _btnAction;

        private string _boundEmail;
        private readonly Action<string> _onSelectClick;

        public RowViewHolder(Style buttonStyle, Action<string> onSelectClick)
        {
            _onSelectClick = onSelectClick;
            RootBorder = new Border
            {
                BorderBrush = ThemePalette.Brush("#2B2B31"),
                Padding = new Thickness(14, 11, 14, 11),
                SnapsToDevicePixels = true
            };

            Grid g = new Grid();
            _colRank = new ColumnDefinition { Width = new GridLength(44) };
            _colAction = new ColumnDefinition { Width = new GridLength(132) };
            g.ColumnDefinitions.Add(_colRank);
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2.2, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.5, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.5, GridUnitType.Star) });
            g.ColumnDefinitions.Add(_colAction);

            _tbRank = new TextBlock
            {
                FontFamily = ThemePalette.MonoFont,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(_tbRank, 0);
            g.Children.Add(_tbRank);

            // F-22: 2-column Grid (1* trimmed email + Auto status badge) so badge never clips at narrow widths
            Grid emailGrid = new Grid
            {
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 12, 0)
            };
            emailGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            emailGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _tbEmail = new TextBlock
            {
                VerticalAlignment = VerticalAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            Grid.SetColumn(_tbEmail, 0);
            emailGrid.Children.Add(_tbEmail);

            _tagText = new TextBlock();
            _tagBorder = new Border
            {
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 1, 6, 1),
                Margin = new Thickness(8, 0, 0, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = _tagText,
                Visibility = Visibility.Collapsed
            };
            Grid.SetColumn(_tagBorder, 1);
            emailGrid.Children.Add(_tagBorder);

            Grid.SetColumn(emailGrid, 1);
            g.Children.Add(emailGrid);

            _cell5h = new QuotaCellView();
            Grid.SetColumn(_cell5h.Root, 2);
            g.Children.Add(_cell5h.Root);

            _cellWk = new QuotaCellView();
            Grid.SetColumn(_cellWk.Root, 3);
            g.Children.Add(_cellWk.Root);

            _btnAction = new Button
            {
                Style = buttonStyle,
                Height = 30,
                Padding = new Thickness(10, 0, 10, 0),
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Stretch
            };
            _btnAction.Click += delegate
            {
                if (_onSelectClick != null && !string.IsNullOrEmpty(_boundEmail))
                {
                    _onSelectClick(_boundEmail);
                }
            };
            Grid.SetColumn(_btnAction, 4);
            g.Children.Add(_btnAction);

            RootBorder.Child = g;
        }

        public void ApplyScale(double scale)
        {
            _colRank.Width = new GridLength(Math.Round(42.0 * scale));
            _colAction.Width = new GridLength(Math.Round(128.0 * scale));
            _tbRank.FontSize = Math.Round(15.0 * scale, 1);
            _tbEmail.FontSize = Math.Round(15.5 * scale, 1);
            _tagText.FontSize = Math.Round(11.5 * scale, 1);
            _btnAction.FontSize = Math.Round(13.0 * scale, 1);
            _btnAction.Height = Math.Round(30.0 * scale);
            _cell5h.ApplyScale(scale);
            _cellWk.ApplyScale(scale);
        }

        public void Bind(AccountRowItem r, int rank, bool isLast)
        {
            _boundEmail = r.RawEmail;
            RootBorder.Background = ThemePalette.Brush(r.IsActive ? "#27272D" : "#202024");
            RootBorder.BorderThickness = new Thickness(0, 0, 0, isLast ? 0 : 1);

            _tbRank.Text = rank.ToString();
            _tbRank.FontWeight = (rank == 1) ? FontWeights.Bold : FontWeights.Normal;
            _tbRank.Foreground = ThemePalette.Brush((rank == 1) ? "#F4F4F5" : "#71717A");

            _tbEmail.Text = r.RawEmail;
            _tbEmail.FontWeight = (r.IsActive || rank == 1) ? FontWeights.SemiBold : FontWeights.Normal;
            _tbEmail.Foreground = ThemePalette.Brush((r.EffectivePct < 10.0 && !r.IsActive) ? "#A1A1AA" : "#E4E4E7");

            if (r.IsActive)
            {
                _tagBorder.Visibility = Visibility.Visible;
                _tagBorder.Background = ThemePalette.Brush("#32323A");
                _tagBorder.BorderBrush = ThemePalette.Brush("#4B5563");
                _tagBorder.BorderThickness = new Thickness(1);
                _tagText.Text = "Đang dùng";
                _tagText.Foreground = ThemePalette.Brush("#D4D4D8");
            }
            else if (rank == 1 && r.StatusRank == 0 && r.EffectivePct >= 30.0)
            {
                _tagBorder.Visibility = Visibility.Visible;
                _tagBorder.Background = ThemePalette.Brush("#24302A");
                _tagBorder.BorderThickness = new Thickness(0);
                _tagText.Text = "Ưu tiên";
                _tagText.Foreground = ThemePalette.Brush("#9ED5B5");
            }
            else
            {
                _tagBorder.Visibility = Visibility.Collapsed;
            }

            _cell5h.Bind(r.Main5h, r.Sub5h, r.Bar5h, r.Tier5h);
            _cellWk.Bind(r.MainWk, r.SubWk, r.BarWk, r.TierWk);

            _btnAction.Content = r.IsActive ? "Copy email" : "Dùng & Copy";
            _btnAction.Background = ThemePalette.Brush(r.IsActive ? "#202024" : "#2A2A31");
            _btnAction.Foreground = ThemePalette.Brush(r.IsActive ? "#A1A1AA" : "#D4D4D8");
        }
    }

    // ============================================================================================
    // 6. MAIN QUOTA WINDOW
    // ============================================================================================
    internal sealed class QuotaWindow : Window
    {
        private static readonly int[] ThresholdCycle = new int[] { 0, 5, 10, 15, 20 };

        private readonly string _baseDir;
        private readonly string _prefsPath;
        private readonly AccountStore _store;
        private readonly CloudCodeApiClient _api;
        private readonly AdaptiveScheduler _scheduler = new AdaptiveScheduler();
        private readonly Style _darkBtnStyle;

        private UiPrefs _prefs;
        private List<AccountRowItem> _currentRows = new List<AccountRowItem>();
        private readonly List<RowViewHolder> _rowPool = new List<RowViewHolder>();
        private readonly Dictionary<string, FetchFailureInfo> _failures = new Dictionary<string, FetchFailureInfo>(StringComparer.OrdinalIgnoreCase);

        private int _busyCount;
        private bool _isSwitching;
        private bool _isEvaluatingSwitch;
        private bool _exitRequested;

        private string _manualPinEmail = "";
        private bool _manualPinArmedForDrop;

        private DateTimeOffset _lastActiveCheckUtc = DateTimeOffset.MinValue;
        private DateTimeOffset _nextScheduledCheckUtc = DateTimeOffset.UtcNow.AddMinutes(15);
        private string _silentNote = "";

        private CancellationTokenSource _loginCts;

        private TextBlock _tbTitle;
        private Button _btnRefreshActive;
        private Button _btnRefreshAll;
        private Button _btnAddWeb;
        private Button _btnAddCopy;
        private Button _btnCancelLogin;
        private CheckBox _chkAutoSwitch;
        private TextBlock _tbAutoLabel;
        private Button _btnThreshold;
        private TextBlock _tbFontLabel;
        private Button _btnFontDown;
        private TextBlock _txtFontPct;
        private Button _btnFontUp;
        private Button _btnTray;
        private Button _btnQuit;

        private ColumnDefinition _hdrColRank;
        private ColumnDefinition _hdrColAction;
        private readonly List<TextBlock> _headerLabels = new List<TextBlock>();
        private StackPanel _rowsPanel;
        private TextBlock _emptyLabel;
        private TextBlock _txtStatusLeft;
        private TextBlock _txtStatusRight;

        private DispatcherTimer _bgTimer;
        private Forms.NotifyIcon _trayIcon;
        private Drawing.Icon _customTrayIcon;
        private Forms.ContextMenuStrip _trayMenu;

        public QuotaWindow(AccountStore store, CloudCodeApiClient api)
        {
            _store = store;
            _api = api;
            _baseDir = AppDomain.CurrentDomain.BaseDirectory;
            _prefsPath = Path.Combine(_baseDir, "quota-ui-prefs.json");
            _prefs = LoadPrefs();
            _darkBtnStyle = ThemePalette.CreateDarkButtonStyle();

            Title = "Antigravity Gemini Quota";
            Width = 1040;
            Height = 660;
            MinWidth = 820;
            MinHeight = 460;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            Background = ThemePalette.Brush("#18181B");
            Foreground = ThemePalette.Brush("#E4E4E7");
            FontFamily = ThemePalette.UiFont;
            UseLayoutRounding = true;
            SnapsToDevicePixels = true;
            TextOptions.SetTextFormattingMode(this, TextFormattingMode.Display);
            TextOptions.SetTextRenderingMode(this, TextRenderingMode.ClearType);

            TrySetWindowIcon();
            BuildLayout();
            InitTrayIcon();

            _chkAutoSwitch.IsChecked = _prefs.autoSwitch;
            UpdateThresholdButtonText();
            ApplyTypographyScale(_prefs.fontScale, false);

            Activated += OnWindowActivated;
            KeyDown += OnWindowKeyDown;
            ContentRendered += OnWindowContentRendered;
            Closing += OnWindowClosing;
            Closed += OnWindowClosed;

            _bgTimer = new DispatcherTimer();
            _bgTimer.Interval = TimeSpan.FromSeconds(15);
            _bgTimer.Tick += OnBackgroundTimerTick;
        }

        public void RequestFullExit()
        {
            _exitRequested = true;
            Close();
        }

        public void RestoreFromTray()
        {
            try
            {
                if (!IsVisible) Show();
                if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
                Activate();
            }
            catch { }
        }

        private void TrySetWindowIcon()
        {
            try
            {
                string icoFile = Path.Combine(_baseDir, "quota.ico");
                if (File.Exists(icoFile))
                {
                    Icon = System.Windows.Media.Imaging.BitmapFrame.Create(new Uri(icoFile, UriKind.Absolute));
                }
            }
            catch { }
        }

        private void InitTrayIcon()
        {
            try
            {
                _trayIcon = new Forms.NotifyIcon();
                string icoFile = Path.Combine(_baseDir, "quota.ico");
                if (File.Exists(icoFile))
                {
                    _customTrayIcon = new Drawing.Icon(icoFile);
                    _trayIcon.Icon = _customTrayIcon;
                }
                else
                {
                    _trayIcon.Icon = Drawing.SystemIcons.Application;
                }
                _trayIcon.Text = "Antigravity Gemini Quota";
                _trayIcon.Visible = true;

                _trayMenu = new Forms.ContextMenuStrip();
                Forms.ToolStripMenuItem miOpen = new Forms.ToolStripMenuItem("Mở cửa sổ Quota");
                miOpen.Click += delegate { Dispatcher.BeginInvoke(new Action(RestoreFromTray)); };
                Forms.ToolStripMenuItem miCheck = new Forms.ToolStripMenuItem("Kiểm tra acc đang dùng");
                miCheck.Click += delegate { Dispatcher.BeginInvoke(new Action(delegate { var t = RefreshActiveOnlyAsync(); GC.KeepAlive(t); })); };
                Forms.ToolStripMenuItem miExit = new Forms.ToolStripMenuItem("Thoát hẳn");
                miExit.Click += delegate { Dispatcher.BeginInvoke(new Action(RequestFullExit)); };

                _trayMenu.Items.Add(miOpen);
                _trayMenu.Items.Add(miCheck);
                _trayMenu.Items.Add(new Forms.ToolStripSeparator());
                _trayMenu.Items.Add(miExit);
                _trayIcon.ContextMenuStrip = _trayMenu;
                _trayIcon.MouseClick += delegate(object s, Forms.MouseEventArgs e)
                {
                    if (e.Button == Forms.MouseButtons.Left)
                    {
                        Dispatcher.BeginInvoke(new Action(RestoreFromTray));
                    }
                };
            }
            catch { }
        }

        private Button MakeBtn(string text, string fgHex, Thickness margin)
        {
            return new Button
            {
                Style = _darkBtnStyle,
                Content = text,
                Foreground = ThemePalette.Brush(fgHex),
                Margin = margin
            };
        }

        private void BuildLayout()
        {
            Grid root = new Grid { Margin = new Thickness(20, 14, 20, 14) };
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            // F-22: Responsive 2-row header so zero controls clip at 820..4K or 85%..155% font scale
            StackPanel headerArea = new StackPanel { Orientation = Orientation.Vertical, Margin = new Thickness(0, 0, 0, 12) };

            DockPanel titleRow = new DockPanel { LastChildFill = false, Margin = new Thickness(0, 0, 0, 9) };
            _tbTitle = new TextBlock
            {
                Text = "Gemini Quota",
                FontWeight = FontWeights.SemiBold,
                Foreground = ThemePalette.Brush("#F4F4F5"),
                VerticalAlignment = VerticalAlignment.Center
            };
            DockPanel.SetDock(_tbTitle, Dock.Left);
            titleRow.Children.Add(_tbTitle);

            WrapPanel prefsWrap = new WrapPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            DockPanel.SetDock(prefsWrap, Dock.Right);

            _tbAutoLabel = new TextBlock { Text = "Tự đổi ngầm <=", Foreground = ThemePalette.Brush("#D4D4D8") };
            _chkAutoSwitch = new CheckBox
            {
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 2, 6, 2),
                Cursor = Cursors.Hand,
                Content = _tbAutoLabel
            };
            _chkAutoSwitch.Click += async delegate
            {
                _prefs.autoSwitch = (_chkAutoSwitch.IsChecked == true);
                SavePrefs(_prefs);
                if (_prefs.autoSwitch) await EvaluateSilentAutoSwitchAsync();
            };
            prefsWrap.Children.Add(_chkAutoSwitch);

            _btnThreshold = MakeBtn("5%", "#E4E4E7", new Thickness(0, 2, 12, 2));
            _btnThreshold.MinWidth = 48;
            _btnThreshold.ToolTip = "Bấm để đổi ngưỡng tự động chuyển tài khoản (0% / 5% / 10% / 15% / 20%)";
            _btnThreshold.Click += async delegate
            {
                CycleThreshold();
                SavePrefs(_prefs);
                UpdateNextScheduleFromMemory();
                await EvaluateSilentAutoSwitchAsync();
            };
            prefsWrap.Children.Add(_btnThreshold);

            _tbFontLabel = new TextBlock
            {
                Text = "Chữ:",
                Foreground = ThemePalette.Brush("#A1A1AA"),
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 2, 5, 2)
            };
            prefsWrap.Children.Add(_tbFontLabel);

            _btnFontDown = MakeBtn("-", "#E4E4E7", new Thickness(0, 2, 0, 2));
            _btnFontDown.Padding = new Thickness(0);
            _btnFontDown.Click += delegate { ApplyTypographyScale(_prefs.fontScale - 0.08, true); };
            prefsWrap.Children.Add(_btnFontDown);

            _txtFontPct = new TextBlock
            {
                TextAlignment = TextAlignment.Center,
                Foreground = ThemePalette.Brush("#D4D4D8"),
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(2, 2, 2, 2)
            };
            prefsWrap.Children.Add(_txtFontPct);

            _btnFontUp = MakeBtn("+", "#E4E4E7", new Thickness(0, 2, 12, 2));
            _btnFontUp.Padding = new Thickness(0);
            _btnFontUp.Click += delegate { ApplyTypographyScale(_prefs.fontScale + 0.08, true); };
            prefsWrap.Children.Add(_btnFontUp);

            _btnTray = MakeBtn("Ẩn xuống khay", "#A1A1AA", new Thickness(0, 2, 6, 2));
            _btnTray.Click += delegate { Hide(); };
            prefsWrap.Children.Add(_btnTray);

            _btnQuit = MakeBtn("Thoát", "#A1A1AA", new Thickness(0, 2, 0, 2));
            _btnQuit.Click += delegate { RequestFullExit(); };
            prefsWrap.Children.Add(_btnQuit);

            titleRow.Children.Add(prefsWrap);
            headerArea.Children.Add(titleRow);

            WrapPanel actionsWrap = new WrapPanel { Orientation = Orientation.Horizontal };
            _btnRefreshActive = MakeBtn("Kiểm tra acc đang dùng", "#E4E4E7", new Thickness(0, 2, 7, 2));
            _btnRefreshActive.Click += async delegate { await RefreshActiveOnlyAsync(); };
            actionsWrap.Children.Add(_btnRefreshActive);

            _btnRefreshAll = MakeBtn("Làm mới tất cả", "#A1A1AA", new Thickness(0, 2, 7, 2));
            _btnRefreshAll.Click += async delegate { await RefreshAllParallelAsync(); };
            actionsWrap.Children.Add(_btnRefreshAll);

            _btnAddWeb = MakeBtn("+ Thêm acc", "#D4D4D8", new Thickness(0, 2, 7, 2));
            _btnAddWeb.Click += delegate { StartAddAccount(false); };
            actionsWrap.Children.Add(_btnAddWeb);

            _btnAddCopy = MakeBtn("Copy link thêm acc", "#A1A1AA", new Thickness(0, 2, 7, 2));
            _btnAddCopy.Click += delegate { StartAddAccount(true); };
            actionsWrap.Children.Add(_btnAddCopy);

            _btnCancelLogin = MakeBtn("Hủy đăng nhập", "#F4F4F5", new Thickness(0, 2, 0, 2));
            _btnCancelLogin.Background = ThemePalette.Brush("#3F2428");
            _btnCancelLogin.BorderBrush = ThemePalette.Brush("#6B383E");
            _btnCancelLogin.Visibility = Visibility.Collapsed;
            _btnCancelLogin.Click += delegate { CancelAddAccount(true); };
            actionsWrap.Children.Add(_btnCancelLogin);

            headerArea.Children.Add(actionsWrap);
            Grid.SetRow(headerArea, 0);
            root.Children.Add(headerArea);

            // Header Row
            Border headerBorder = new Border
            {
                Background = ThemePalette.Brush("#202024"),
                BorderBrush = ThemePalette.Brush("#2E2E34"),
                BorderThickness = new Thickness(1, 1, 1, 0),
                CornerRadius = new CornerRadius(8, 8, 0, 0),
                Padding = new Thickness(14, 9, 14, 9),
                SnapsToDevicePixels = true
            };
            Grid headerGrid = new Grid();
            _hdrColRank = new ColumnDefinition { Width = new GridLength(42) };
            _hdrColAction = new ColumnDefinition { Width = new GridLength(128) };
            headerGrid.ColumnDefinitions.Add(_hdrColRank);
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2.2, GridUnitType.Star) });
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.5, GridUnitType.Star) });
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.5, GridUnitType.Star) });
            headerGrid.ColumnDefinitions.Add(_hdrColAction);

            AddColHeader(headerGrid, 0, "#", HorizontalAlignment.Left, new Thickness(0));
            AddColHeader(headerGrid, 1, "Tài khoản (ưu tiên từ cao xuống thấp)", HorizontalAlignment.Left, new Thickness(0));
            AddColHeader(headerGrid, 2, "Gemini 5 giờ", HorizontalAlignment.Left, new Thickness(8, 0, 0, 0));
            AddColHeader(headerGrid, 3, "Gemini 1 tuần", HorizontalAlignment.Left, new Thickness(8, 0, 0, 0));
            AddColHeader(headerGrid, 4, "Thao tác", HorizontalAlignment.Center, new Thickness(0));
            headerBorder.Child = headerGrid;

            Grid.SetRow(headerBorder, 1);
            root.Children.Add(headerBorder);

            // Rows Container
            Border listBorder = new Border
            {
                Background = ThemePalette.Brush("#202024"),
                BorderBrush = ThemePalette.Brush("#2E2E34"),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(0, 0, 8, 8),
                SnapsToDevicePixels = true
            };
            ScrollViewer sv = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
            };
            _rowsPanel = new StackPanel { Orientation = Orientation.Vertical };
            _emptyLabel = new TextBlock
            {
                Text = "Chưa có tài khoản nào. Bấm [+ Thêm acc] phía trên để đăng nhập.",
                Foreground = ThemePalette.Brush("#A1A1AA"),
                Margin = new Thickness(20, 28, 20, 28),
                TextAlignment = TextAlignment.Center,
                Visibility = Visibility.Collapsed
            };
            _rowsPanel.Children.Add(_emptyLabel);
            sv.Content = _rowsPanel;
            listBorder.Child = sv;

            Grid.SetRow(listBorder, 2);
            root.Children.Add(listBorder);

            // Quiet Footer
            Grid footer = new Grid { Margin = new Thickness(2, 10, 2, 0) };
            footer.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            footer.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _txtStatusLeft = new TextBlock
            {
                Text = "Đang khởi tạo...",
                Foreground = ThemePalette.Brush("#A1A1AA"),
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            Grid.SetColumn(_txtStatusLeft, 0);
            footer.Children.Add(_txtStatusLeft);

            _txtStatusRight = new TextBlock
            {
                Text = "",
                Foreground = ThemePalette.Brush("#71717A"),
                Margin = new Thickness(16, 0, 0, 0)
            };
            Grid.SetColumn(_txtStatusRight, 1);
            footer.Children.Add(_txtStatusRight);

            Grid.SetRow(footer, 3);
            root.Children.Add(footer);

            Content = root;
        }

        private void AddColHeader(Grid g, int col, string text, HorizontalAlignment align, Thickness margin)
        {
            TextBlock tb = new TextBlock
            {
                Text = text,
                FontWeight = FontWeights.SemiBold,
                Foreground = ThemePalette.Brush("#A1A1AA"),
                HorizontalAlignment = align,
                Margin = margin
            };
            _headerLabels.Add(tb);
            Grid.SetColumn(tb, col);
            g.Children.Add(tb);
        }

        private void CycleThreshold()
        {
            int idx = Array.IndexOf(ThresholdCycle, _prefs.thresholdPct);
            int nextIdx = (idx < 0 || idx + 1 >= ThresholdCycle.Length) ? 0 : (idx + 1);
            _prefs.thresholdPct = ThresholdCycle[nextIdx];
            UpdateThresholdButtonText();
        }

        private void UpdateThresholdButtonText()
        {
            _btnThreshold.Content = _prefs.thresholdPct.ToString() + "%";
        }

        private void ApplyTypographyScale(double scale, bool persist)
        {
            if (scale < 0.85) scale = 0.85;
            if (scale > 1.55) scale = 1.55;
            _prefs.fontScale = Math.Round(scale, 2);

            double s = _prefs.fontScale;
            _tbTitle.FontSize = Math.Round(18.5 * s, 1);
            double btnFs = Math.Round(13.2 * s, 1);
            double btnH = Math.Round(29.0 * s);

            Button[] topBtns = new Button[] { _btnRefreshActive, _btnRefreshAll, _btnAddWeb, _btnAddCopy, _btnCancelLogin, _btnThreshold, _btnFontDown, _btnFontUp, _btnTray, _btnQuit };
            for (int i = 0; i < topBtns.Length; i++)
            {
                topBtns[i].FontSize = btnFs;
                topBtns[i].Height = btnH;
            }
            _btnFontDown.Width = Math.Round(28.0 * s);
            _btnFontUp.Width = Math.Round(28.0 * s);
            _txtFontPct.Width = Math.Round(46.0 * s);
            _btnThreshold.MinWidth = Math.Round(48.0 * s);

            _hdrColRank.Width = new GridLength(Math.Round(42.0 * s));
            _hdrColAction.Width = new GridLength(Math.Round(128.0 * s));

            _tbAutoLabel.FontSize = btnFs;
            _tbFontLabel.FontSize = btnFs;
            _txtFontPct.FontSize = Math.Round(12.8 * s, 1);
            _txtFontPct.Text = ((int)Math.Round(s * 100.0)).ToString() + "%";

            for (int i = 0; i < _headerLabels.Count; i++)
            {
                _headerLabels[i].FontSize = Math.Round(13.0 * s, 1);
            }
            _emptyLabel.FontSize = Math.Round(14.5 * s, 1);
            _txtStatusLeft.FontSize = Math.Round(13.0 * s, 1);
            _txtStatusRight.FontSize = Math.Round(13.0 * s, 1);

            for (int i = 0; i < _rowPool.Count; i++)
            {
                _rowPool[i].ApplyScale(s);
            }

            if (persist) SavePrefs(_prefs);
        }

        private async void OnWindowContentRendered(object sender, EventArgs e)
        {
            // F-27: Render cached rows first without auto-switching away from stale/post-reset active account
            await ReloadSnapshotsAndRenderAsync(true, false);
            _lastActiveCheckUtc = DateTimeOffset.UtcNow;
            _bgTimer.Start();

            List<string> startupTargets = new List<string>();
            for (int i = 0; i < _currentRows.Count; i++)
            {
                AccountRowItem r = _currentRows[i];
                if (double.IsPositiveInfinity(r.CacheAgeSec))
                {
                    startupTargets.Add(r.RawEmail);
                }
                else if (r.IsActive && (r.CacheAgeSec >= 180.0 || r.NeedsResetRefresh))
                {
                    startupTargets.Add(r.RawEmail);
                }
            }

            if (startupTargets.Count > 0)
            {
                await FetchSpecificAccountsAsync(startupTargets, true);
            }
            else
            {
                UpdateNextScheduleFromMemory();
                await EvaluateSilentAutoSwitchAsync();
            }
        }

        private async void OnWindowActivated(object sender, EventArgs e)
        {
            try
            {
                if (_busyCount > 0 || _lastActiveCheckUtc == DateTimeOffset.MinValue) return;
                // F-18: Sync disk metadata first in case CLI/external updated config.json or cache.json
                await ReloadSnapshotsAndRenderAsync(true, false);

                if ((DateTimeOffset.UtcNow - _lastActiveCheckUtc).TotalMinutes >= 5.0)
                {
                    AccountRowItem active = FindActiveRow();
                    // F-28: Respect 300s failure cooldown (and 900s interval on locked/empty accounts) on window activation
                    double minAge = (active != null && active.EffectivePct < 0.0) ? 900.0 : 300.0;
                    if (active != null && !active.HasRecentError && (active.CacheAgeSec >= minAge || active.NeedsResetRefresh))
                    {
                        await RefreshActiveOnlyAsync();
                    }
                }
            }
            catch { }
        }

        private void OnWindowKeyDown(object sender, KeyEventArgs e)
        {
            try
            {
                if (e.Key == Key.F5)
                {
                    var t = RefreshActiveOnlyAsync();
                    GC.KeepAlive(t);
                    e.Handled = true;
                }
                else if (e.Key == Key.Escape)
                {
                    if (_loginCts != null)
                    {
                        CancelAddAccount(true);
                    }
                    else
                    {
                        Hide();
                    }
                    e.Handled = true;
                }
                else if ((Keyboard.Modifiers & ModifierKeys.Control) != 0)
                {
                    if (e.Key == Key.OemPlus || e.Key == Key.Add)
                    {
                        ApplyTypographyScale(_prefs.fontScale + 0.08, true);
                        e.Handled = true;
                    }
                    else if (e.Key == Key.OemMinus || e.Key == Key.Subtract)
                    {
                        ApplyTypographyScale(_prefs.fontScale - 0.08, true);
                        e.Handled = true;
                    }
                }
            }
            catch { }
        }

        private void OnWindowClosing(object sender, System.ComponentModel.CancelEventArgs e)
        {
            if (!_exitRequested && _trayIcon != null)
            {
                e.Cancel = true;
                Hide();
            }
        }

        private void OnWindowClosed(object sender, EventArgs e)
        {
            try { _bgTimer.Stop(); } catch { }
            CancelAddAccount(false);

            // F-20: Dispose NotifyIcon, ContextMenuStrip, and unmanaged Win32 HICON
            if (_trayIcon != null)
            {
                try { _trayIcon.Visible = false; _trayIcon.Dispose(); } catch { }
                _trayIcon = null;
            }
            if (_trayMenu != null)
            {
                try { _trayMenu.Dispose(); } catch { }
                _trayMenu = null;
            }
            if (_customTrayIcon != null)
            {
                try { _customTrayIcon.Dispose(); } catch { }
                _customTrayIcon = null;
            }
        }

        private async void OnBackgroundTimerTick(object sender, EventArgs e)
        {
            try
            {
                if (_busyCount > 0) return;

                // Zero-I/O memory tick to recompute countdowns & detect expired resetTime
                await ReloadSnapshotsAndRenderAsync(false, false);

                AccountRowItem active = FindActiveRow();
                DateTimeOffset now = DateTimeOffset.UtcNow;

                // F-14: Immediately verify active account when its resetTime passes (don't wait 30m!)
                if (active != null && active.NeedsResetRefresh && !active.HasRecentError)
                {
                    await RefreshActiveOnlyAsync();
                }
                else if (now >= _nextScheduledCheckUtc && (active == null || !active.HasRecentError))
                {
                    await RefreshActiveOnlyAsync();
                }
                else
                {
                    await EvaluateSilentAutoSwitchAsync();
                }
            }
            catch { }
        }

        private void SetBusy(bool delta)
        {
            _busyCount = Math.Max(0, _busyCount + (delta ? 1 : -1));
            bool idle = (_busyCount == 0);
            _btnRefreshActive.IsEnabled = idle;
            _btnRefreshAll.IsEnabled = idle;
            UpdateFooterText();
        }

        private async Task RefreshActiveOnlyAsync()
        {
            if (_busyCount > 0) return;
            AccountRowItem active = FindActiveRow();
            string target = (active != null) ? active.RawEmail : null;
            if (string.IsNullOrEmpty(target) && _currentRows.Count > 0)
            {
                target = _currentRows[0].RawEmail;
            }
            if (!string.IsNullOrEmpty(target))
            {
                await FetchSpecificAccountsAsync(new string[] { target }, true);
            }
        }

        private async Task RefreshAllParallelAsync()
        {
            // F-15: Increment _busyCount synchronously BEFORE awaiting Task.Run to block double-clicks
            if (_busyCount > 0) return;
            SetBusy(true);
            try
            {
                List<AccountStateSnapshot> snaps = await Task.Run(delegate { return _store.GetSnapshotsFast(true); });
                List<string> all = new List<string>();
                for (int i = 0; i < snaps.Count; i++) all.Add(snaps[i].Email);
                if (all.Count > 0)
                {
                    await FetchSpecificAccountsCoreAsync(all, true);
                }
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async Task FetchSpecificAccountsAsync(IList<string> emails, bool evaluateSwitchAfter)
        {
            if (emails == null || emails.Count == 0) return;
            SetBusy(true);
            try
            {
                await FetchSpecificAccountsCoreAsync(emails, evaluateSwitchAfter);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async Task FetchSpecificAccountsCoreAsync(IList<string> emails, bool evaluateSwitchAfter)
        {
            using (SemaphoreSlim sem = new SemaphoreSlim(6))
            {
                List<Task> tasks = new List<Task>(emails.Count);
                for (int i = 0; i < emails.Count; i++)
                {
                    string em = emails[i];
                    if (string.IsNullOrWhiteSpace(em)) continue;
                    tasks.Add(Task.Run(async delegate
                    {
                        await sem.WaitAsync();
                        try
                        {
                            await _api.FetchSingleAccountQuotaAsync(_store, em);
                            lock (_failures)
                            {
                                _failures.Remove(em);
                                _failures.Remove(SecurityUtil.ToSafeDirName(em));
                            }
                        }
                        catch (Exception ex)
                        {
                            lock (_failures)
                            {
                                _failures[em] = new FetchFailureInfo
                                {
                                    FailedAtUtc = DateTimeOffset.UtcNow,
                                    Reason = SecurityUtil.RedactSensitive(ex.Message)
                                };
                            }
                        }
                        finally
                        {
                            sem.Release();
                        }
                    }));
                }
                await Task.WhenAll(tasks.ToArray());
            }

            await ReloadSnapshotsAndRenderAsync(true, false);

            // F-15: Match ONLY current activeRow (RawEmail or DirName) in emails
            AccountRowItem activeRow = FindActiveRow();
            if (activeRow != null)
            {
                bool activeWasFetched = false;
                for (int i = 0; i < emails.Count; i++)
                {
                    if (string.Equals(emails[i], activeRow.RawEmail, StringComparison.OrdinalIgnoreCase)
                        || string.Equals(emails[i], activeRow.DirName, StringComparison.OrdinalIgnoreCase))
                    {
                        activeWasFetched = true;
                        break;
                    }
                }

                if (activeWasFetched && !activeRow.HasRecentError)
                {
                    DateTimeOffset now = DateTimeOffset.UtcNow;
                    _lastActiveCheckUtc = now;
                    if (activeRow.EffectivePct >= 0)
                    {
                        _scheduler.RecordLiveSample(activeRow.RawEmail, activeRow.EffectivePct, now);

                        if (string.Equals(_manualPinEmail, activeRow.RawEmail, StringComparison.OrdinalIgnoreCase)
                            && activeRow.EffectivePct > _prefs.thresholdPct)
                        {
                            _manualPinArmedForDrop = true;
                        }
                    }
                }
            }

            UpdateNextScheduleFromMemory();
            if (evaluateSwitchAfter)
            {
                await EvaluateSilentAutoSwitchAsync();
            }
        }

        private async void OnUserRowSelectClick(string targetEmail)
        {
            if (string.IsNullOrWhiteSpace(targetEmail)) return;

            AccountRowItem clickedRow = FindRowByEmail(targetEmail);
            // F-32: Clicking 'Copy email' on already-active row copies immediately without disk/scheduler/network churn
            if (clickedRow != null && clickedRow.IsActive)
            {
                TrySetClipboardNonBlocking(clickedRow.RawEmail);
                _silentNote = "Đã copy email lúc " + DateTime.Now.ToString("HH:mm");
                UpdateFooterText();
                return;
            }

            if (_isSwitching) return;
            bool needPostSwitchFetch = false;
            _isSwitching = true;
            try
            {
                bool ok = await Task.Run(delegate { return _store.SwitchActiveAccountAtomic(targetEmail); });
                if (!ok)
                {
                    _silentNote = "Không thể lưu cấu hình chuyển tài khoản";
                    UpdateFooterText();
                    return;
                }

                TrySetClipboardNonBlocking(targetEmail);

                _manualPinEmail = targetEmail;
                _manualPinArmedForDrop = (clickedRow != null && clickedRow.StatusRank == 0 && clickedRow.EffectivePct > _prefs.thresholdPct);

                _scheduler.ResetForAccount(targetEmail);
                _silentNote = "Đã chọn & copy email lúc " + DateTime.Now.ToString("HH:mm");

                await ReloadSnapshotsAndRenderAsync(true, false);
                UpdateNextScheduleFromMemory();

                AccountRowItem switchedRow = FindRowByEmail(targetEmail) ?? clickedRow;
                needPostSwitchFetch = (switchedRow == null)
                    || (!switchedRow.HasRecentError && (double.IsPositiveInfinity(switchedRow.CacheAgeSec) || switchedRow.CacheAgeSec >= 180.0 || switchedRow.NeedsResetRefresh));
            }
            finally
            {
                // F-32: Release _isSwitching right after ~5ms atomic config switch + UI render, before optional network fetch
                _isSwitching = false;
            }

            if (needPostSwitchFetch)
            {
                try
                {
                    await FetchSpecificAccountsAsync(new string[] { targetEmail }, false);
                }
                catch { }
            }
        }

        // F-14 & F-15: Re-entrancy guarded auto-switch with post-reset candidate recovery & post-await state re-validation
        private async Task EvaluateSilentAutoSwitchAsync()
        {
            if (!_prefs.autoSwitch || _isSwitching || _isEvaluatingSwitch) return;
            if (_currentRows == null || _currentRows.Count < 2) return;

            _isEvaluatingSwitch = true;
            try
            {
                if (!IsCurrentActiveEligibleForAutoSwitch()) return;

                AccountRowItem initialActive = FindActiveRow();
                List<AccountRowItem> candidates = QuotaEvaluator.SelectOrderedSwitchCandidates(_currentRows, initialActive, _prefs.thresholdPct);
                if (candidates.Count == 0) return;

                // F-27: Refresh stale/post-reset active account once before abandoning it for another candidate
                if (QuotaEvaluator.NeedsActivePreSwitchVerification(initialActive))
                {
                    await FetchSpecificAccountsAsync(new string[] { initialActive.RawEmail }, false);
                    if (!_prefs.autoSwitch || _isSwitching || !IsCurrentActiveEligibleForAutoSwitch())
                    {
                        return;
                    }
                    initialActive = FindActiveRow();
                    candidates = QuotaEvaluator.SelectOrderedSwitchCandidates(_currentRows, initialActive, _prefs.thresholdPct);
                }

                for (int i = 0; i < candidates.Count; i++)
                {
                    AccountRowItem candidate = candidates[i];

                    if (candidate.CacheAgeSec > 900.0 || candidate.NeedsResetRefresh)
                    {
                        await FetchSpecificAccountsAsync(new string[] { candidate.RawEmail }, false);

                        // F-15: Re-validate user didn't turn off autoSwitch or manually switch while awaiting network!
                        if (!_prefs.autoSwitch || _isSwitching || !IsCurrentActiveEligibleForAutoSwitch())
                        {
                            return;
                        }
                    }

                    AccountRowItem nowActive = FindActiveRow();
                    AccountRowItem verified = FindRowByEmail(candidate.RawEmail);
                    if (verified == null || verified.StatusRank > 0 || verified.HasRecentError) continue;
                    if (verified.EffectivePct <= _prefs.thresholdPct) continue;
                    if (nowActive != null && string.Equals(verified.RawEmail, nowActive.RawEmail, StringComparison.OrdinalIgnoreCase)) return;
                    // F-30: Only require higher RawEffectiveFraction when nowActive itself is healthy (StatusRank == 0)
                    if (nowActive != null && nowActive.StatusRank == 0 && verified.RawEffectiveFraction <= nowActive.RawEffectiveFraction) continue;

                    _isSwitching = true;
                    try
                    {
                        bool ok = await Task.Run(delegate { return _store.SwitchActiveAccountAtomic(verified.RawEmail); });
                        if (ok)
                        {
                            _manualPinEmail = "";
                            _manualPinArmedForDrop = false;
                            _scheduler.ResetForAccount(verified.RawEmail);
                            _silentNote = "Đã tự đổi ngầm lúc " + DateTime.Now.ToString("HH:mm");
                            await ReloadSnapshotsAndRenderAsync(true, false);
                            UpdateNextScheduleFromMemory();
                        }
                    }
                    finally
                    {
                        _isSwitching = false;
                    }
                    return;
                }
            }
            finally
            {
                _isEvaluatingSwitch = false;
            }
        }

        private bool IsCurrentActiveEligibleForAutoSwitch()
        {
            AccountRowItem active = FindActiveRow();
            if (active == null) return true;
            if (string.Equals(_manualPinEmail, active.RawEmail, StringComparison.OrdinalIgnoreCase) && !_manualPinArmedForDrop)
            {
                return false;
            }
            return (active.StatusRank > 0) || (active.EffectivePct <= _prefs.thresholdPct);
        }

        private void UpdateNextScheduleFromMemory()
        {
            AccountRowItem active = FindActiveRow();
            DateTimeOffset now = DateTimeOffset.UtcNow;
            int cooldownSec = (int)QuotaEvaluator.FailureCooldownSeconds;
            if (active == null || active.EffectivePct < 0)
            {
                int fallbackSec = (active != null && active.HasRecentError) ? cooldownSec : 900;
                _nextScheduledCheckUtc = now.AddSeconds(fallbackSec);
            }
            else
            {
                int sec = _scheduler.ComputeNextDelaySeconds(active.EffectivePct, _prefs.thresholdPct);
                // F-28: Never schedule automatic retry shorter than 300s failure cooldown
                if (active.HasRecentError && sec < cooldownSec)
                {
                    sec = cooldownSec;
                }
                _nextScheduledCheckUtc = now.AddSeconds(sec);
            }
            UpdateFooterText();
        }

        private async Task ReloadSnapshotsAndRenderAsync(bool syncDisk, bool evaluateSwitch)
        {
            List<AccountRowItem> sorted = await Task.Run(delegate
            {
                List<AccountStateSnapshot> snaps = _store.GetSnapshotsFast(syncDisk);
                Dictionary<string, FetchFailureInfo> failCopy;
                lock (_failures)
                {
                    failCopy = new Dictionary<string, FetchFailureInfo>(_failures, StringComparer.OrdinalIgnoreCase);
                }
                return QuotaEvaluator.EvaluateAndSort(snaps, failCopy, DateTimeOffset.UtcNow);
            });

            _currentRows = sorted;
            RenderRowsDiff(_currentRows);
            UpdateFooterText();

            if (evaluateSwitch)
            {
                await EvaluateSilentAutoSwitchAsync();
            }
        }

        private void RenderRowsDiff(List<AccountRowItem> rows)
        {
            int count = (rows != null) ? rows.Count : 0;
            if (count == 0)
            {
                _emptyLabel.Visibility = Visibility.Visible;
                for (int i = 0; i < _rowPool.Count; i++)
                {
                    _rowPool[i].RootBorder.Visibility = Visibility.Collapsed;
                }
                return;
            }

            _emptyLabel.Visibility = Visibility.Collapsed;

            while (_rowPool.Count < count)
            {
                RowViewHolder holder = new RowViewHolder(_darkBtnStyle, OnUserRowSelectClick);
                holder.ApplyScale(_prefs.fontScale);
                _rowPool.Add(holder);
                _rowsPanel.Children.Add(holder.RootBorder);
            }

            for (int i = 0; i < count; i++)
            {
                RowViewHolder h = _rowPool[i];
                if (h.RootBorder.Visibility != Visibility.Visible) h.RootBorder.Visibility = Visibility.Visible;
                h.Bind(rows[i], i + 1, i == count - 1);
            }

            for (int i = count; i < _rowPool.Count; i++)
            {
                if (_rowPool[i].RootBorder.Visibility != Visibility.Collapsed)
                {
                    _rowPool[i].RootBorder.Visibility = Visibility.Collapsed;
                }
            }
        }

        private AccountRowItem FindActiveRow()
        {
            for (int i = 0; i < _currentRows.Count; i++)
            {
                if (_currentRows[i].IsActive) return _currentRows[i];
            }
            return null;
        }

        private AccountRowItem FindRowByEmail(string email)
        {
            for (int i = 0; i < _currentRows.Count; i++)
            {
                if (string.Equals(_currentRows[i].RawEmail, email, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(_currentRows[i].DirName, email, StringComparison.OrdinalIgnoreCase))
                {
                    return _currentRows[i];
                }
            }
            return null;
        }

        private void UpdateFooterText()
        {
            AccountRowItem active = FindActiveRow();
            List<string> leftParts = new List<string>();
            if (active != null)
            {
                leftParts.Add("Đang dùng: " + active.RawEmail + " (5h: " + active.Main5h + " • Tuần: " + active.MainWk + ")");
                if (_trayIcon != null)
                {
                    string tip = "Quota • " + active.RawEmail + " (" + active.Main5h + "/" + active.MainWk + ")";
                    if (tip.Length > 63) tip = tip.Substring(0, char.IsHighSurrogate(tip[62]) ? 62 : 63);
                    try { _trayIcon.Text = tip; } catch { }
                }
            }
            if (!string.IsNullOrEmpty(_silentNote))
            {
                leftParts.Add(_silentNote);
            }
            _txtStatusLeft.Text = (leftParts.Count > 0) ? string.Join("   •   ", leftParts.ToArray()) : "Sẵn sàng";

            if (_busyCount > 0)
            {
                _txtStatusRight.Text = "Đang cập nhật...";
            }
            else
            {
                int minsWait = Math.Max(1, (int)Math.Round((_nextScheduledCheckUtc - DateTimeOffset.UtcNow).TotalMinutes));
                _txtStatusRight.Text = "Kiểm tra tiếp sau ~" + minsWait.ToString() + " phút (1 acc đang dùng)";
            }
        }

        private async void StartAddAccount(bool noBrowser)
        {
            if (_loginCts != null) return;
            CancellationTokenSource loginCts = new CancellationTokenSource();
            _loginCts = loginCts;
            _btnAddWeb.IsEnabled = false;
            _btnAddCopy.IsEnabled = false;
            _btnCancelLogin.Visibility = Visibility.Visible;
            _silentNote = "Đang chờ đăng nhập tài khoản Google...";
            UpdateFooterText();

            try
            {
                string addedEmail = await _api.RunOAuthLoginAsync(
                    _store,
                    noBrowser,
                    delegate(string authUrl)
                    {
                        if (noBrowser)
                        {
                            var op = Dispatcher.BeginInvoke(new Action(delegate
                            {
                                if (!object.ReferenceEquals(_loginCts, loginCts)) return;
                                TrySetClipboardNonBlocking(authUrl);
                                _silentNote = "Đã copy link đăng nhập vào Clipboard";
                                UpdateFooterText();
                            }));
                            GC.KeepAlive(op);
                        }
                    },
                    loginCts.Token
                );

                loginCts.Token.ThrowIfCancellationRequested();
                // F-26: Release login UI lock immediately once OAuth succeeds (before post-login quota fetch)
                ResetLoginUiIfOwner(loginCts);

                string cleanEmail = addedEmail ?? "";
                lock (_failures)
                {
                    _failures.Remove(cleanEmail);
                    _failures.Remove(SecurityUtil.ToSafeDirName(cleanEmail));
                }

                _manualPinEmail = cleanEmail;
                _manualPinArmedForDrop = false;
                _scheduler.ResetForAccount(cleanEmail);
                if (_loginCts == null) _silentNote = "Đã thêm tài khoản mới";
                await ReloadSnapshotsAndRenderAsync(true, false);

                if (!string.IsNullOrEmpty(cleanEmail))
                {
                    await FetchSpecificAccountsAsync(new string[] { cleanEmail }, false);
                    AccountRowItem addedRow = FindRowByEmail(cleanEmail);
                    if (string.Equals(_manualPinEmail, cleanEmail, StringComparison.OrdinalIgnoreCase))
                    {
                        _manualPinArmedForDrop = (addedRow != null && addedRow.StatusRank == 0 && addedRow.EffectivePct > _prefs.thresholdPct);
                    }
                }
                UpdateNextScheduleFromMemory();
            }
            catch (OperationCanceledException)
            {
                bool userCancelled = loginCts.IsCancellationRequested;
                ResetLoginUiIfOwner(loginCts);
                if (_loginCts == null)
                {
                    _silentNote = userCancelled ? "Đã hủy thêm tài khoản" : "Hết thời gian chờ đăng nhập";
                    UpdateFooterText();
                }
            }
            catch (Exception ex)
            {
                ResetLoginUiIfOwner(loginCts);
                if (_loginCts == null)
                {
                    _silentNote = "Lỗi đăng nhập: " + SecurityUtil.RedactSensitive(ex.Message);
                    UpdateFooterText();
                }
            }
            finally
            {
                ResetLoginUiIfOwner(loginCts);
                try { loginCts.Dispose(); } catch { }
            }
        }

        private void ResetLoginUiIfOwner(CancellationTokenSource ownedCts)
        {
            if (ownedCts != null && object.ReferenceEquals(_loginCts, ownedCts))
            {
                _loginCts = null;
                _btnAddWeb.IsEnabled = true;
                _btnAddCopy.IsEnabled = true;
                _btnCancelLogin.Visibility = Visibility.Collapsed;
            }
        }

        private void CancelAddAccount(bool userCancelled)
        {
            CancellationTokenSource cts = _loginCts;
            if (cts != null)
            {
                _loginCts = null;
                try { cts.Cancel(); } catch { }
            }
            _btnAddWeb.IsEnabled = true;
            _btnAddCopy.IsEnabled = true;
            _btnCancelLogin.Visibility = Visibility.Collapsed;
            if (userCancelled)
            {
                _silentNote = "Đã hủy thêm tài khoản";
                UpdateFooterText();
            }
        }

        private static void TrySetClipboardNonBlocking(string text)
        {
            if (string.IsNullOrEmpty(text)) return;
            try
            {
                Clipboard.SetDataObject(text, false);
            }
            catch { }
        }

        private UiPrefs LoadPrefs()
        {
            UiPrefs p = new UiPrefs();
            try
            {
                if (File.Exists(_prefsPath))
                {
                    Dictionary<string, object> d = AccountStore.CreateSerializer().Deserialize<Dictionary<string, object>>(File.ReadAllText(_prefsPath, Encoding.UTF8));
                    if (d != null)
                    {
                        if (d.ContainsKey("fontScale") && d["fontScale"] != null)
                        {
                            double fs = Convert.ToDouble(d["fontScale"], CultureInfo.InvariantCulture);
                            if (fs >= 0.85 && fs <= 1.55) p.fontScale = Math.Round(fs, 2);
                        }
                        if (d.ContainsKey("autoSwitch") && d["autoSwitch"] != null)
                        {
                            p.autoSwitch = Convert.ToBoolean(d["autoSwitch"]);
                        }
                        if (d.ContainsKey("thresholdPct") && d["thresholdPct"] != null)
                        {
                            int th = Convert.ToInt32(d["thresholdPct"]);
                            if (Array.IndexOf(ThresholdCycle, th) >= 0) p.thresholdPct = th;
                        }
                    }
                }
            }
            catch { }
            return p;
        }

        private void SavePrefs(UiPrefs p)
        {
            try
            {
                string json = AccountStore.CreateSerializer().Serialize(new Dictionary<string, object>
                {
                    { "fontScale", p.fontScale },
                    { "autoSwitch", p.autoSwitch },
                    { "thresholdPct", p.thresholdPct }
                });
                SecurityUtil.WriteTextAtomic(_prefsPath, json, false);
            }
            catch { }
        }
    }

    // ============================================================================================
    // 7. CONSOLE REPORTER (--no-pause) & ISOLATED SELF-TEST / BENCHMARK SUITE (--self-test)
    // ============================================================================================
    internal static class ConsoleOutputHelper
    {
        private const int STD_OUTPUT_HANDLE = -11;

        [System.Runtime.InteropServices.DllImport("kernel32.dll")]
        private static extern IntPtr GetStdHandle(int nStdHandle);

        [System.Runtime.InteropServices.DllImport("kernel32.dll")]
        private static extern bool AttachConsole(int dwProcessId);

        // F-17: Preserve redirected pipe stdout on /target:winexe; attach parent console only when handle is absent
        public static void WriteUtf8Text(string content)
        {
            try
            {
                IntPtr hOut = GetStdHandle(STD_OUTPUT_HANDLE);
                if (hOut == IntPtr.Zero || hOut == new IntPtr(-1))
                {
                    AttachConsole(-1);
                }
                using (Stream stdout = Console.OpenStandardOutput())
                {
                    if (stdout != null && stdout != Stream.Null)
                    {
                        byte[] bytes = new UTF8Encoding(false).GetBytes(content ?? "");
                        stdout.Write(bytes, 0, bytes.Length);
                        stdout.Flush();
                    }
                }
            }
            catch { }
        }
    }

    internal static class ConsoleReporter
    {
        public static int RunNoPause()
        {
            AccountStore store = new AccountStore(null);
            CloudCodeApiClient api = new CloudCodeApiClient();
            List<AccountStateSnapshot> snaps = store.GetSnapshotsFast(true);
            List<AccountRowItem> initial = QuotaEvaluator.EvaluateAndSort(snaps, null, DateTimeOffset.UtcNow);

            List<string> toFetch = new List<string>();
            for (int i = 0; i < initial.Count; i++)
            {
                if (double.IsPositiveInfinity(initial[i].CacheAgeSec)
                    || (initial[i].IsActive && (initial[i].CacheAgeSec >= 180.0 || initial[i].NeedsResetRefresh)))
                {
                    toFetch.Add(initial[i].RawEmail);
                }
            }

            Dictionary<string, FetchFailureInfo> fails = new Dictionary<string, FetchFailureInfo>(StringComparer.OrdinalIgnoreCase);
            if (toFetch.Count > 0)
            {
                Task.Run(async delegate
                {
                    for (int i = 0; i < toFetch.Count; i++)
                    {
                        string em = toFetch[i];
                        try { await api.FetchSingleAccountQuotaAsync(store, em); }
                        catch (Exception ex) { fails[em] = new FetchFailureInfo { FailedAtUtc = DateTimeOffset.UtcNow, Reason = SecurityUtil.RedactSensitive(ex.Message) }; }
                    }
                }).GetAwaiter().GetResult();
            }

            List<AccountRowItem> rows = QuotaEvaluator.EvaluateAndSort(store.GetSnapshotsFast(true), fails, DateTimeOffset.UtcNow);
            StringBuilder sb = new StringBuilder();
            sb.AppendLine();
            sb.AppendLine("  ANTIGRAVITY GEMINI QUOTA (5 GIỜ & 1 TUẦN)  —  " + DateTime.Now.ToString("dd/MM/yyyy HH:mm"));
            sb.AppendLine("  ----------------------------------------------------------------------------------------------------");
            sb.AppendLine(string.Format("  {0,-3} | {1,-30} | {2,-26} | {3,-28}", "#", "TÀI KHOẢN", "GEMINI 5 GIỜ", "GEMINI 1 TUẦN"));
            sb.AppendLine("  ----+--------------------------------+----------------------------+-----------------------------");
            for (int i = 0; i < rows.Count; i++)
            {
                AccountRowItem r = rows[i];
                string em = r.IsActive ? (r.RawEmail + " *") : r.RawEmail;
                if (em.Length > 30) em = em.Substring(0, 29) + "~";
                string c5 = r.Main5h + " (" + r.Sub5h + ")";
                string cw = r.MainWk + " (" + r.SubWk + ")";
                sb.AppendLine(string.Format("  {0,-3} | {1,-30} | {2,-26} | {3,-28}", i + 1, em, c5, cw));
            }
            sb.AppendLine();
            ConsoleOutputHelper.WriteUtf8Text(sb.ToString());
            return 0;
        }
    }

    internal static class SelfTestRunner
    {
        public static int RunIsolatedSuite(string reportPath, bool runLiveReadOnlyBench)
        {
            StringBuilder log = new StringBuilder();
            string tempDir = Path.Combine(Path.GetTempPath(), "agq-selftest-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(tempDir);
                TestOAuthConfigDiscovery(tempDir);
                AccountStore store = new AccountStore(tempDir);
                DateTimeOffset nowUtc = new DateTimeOffset(2026, 12, 6, 6, 0, 0, TimeSpan.Zero);
                double fixedNowMs = (nowUtc - new DateTimeOffset(1970, 1, 1, 0, 0, 0, TimeSpan.Zero)).TotalMilliseconds;

                // Seed 7 deterministic mock accounts (including '+' alias & Proto3 omitted 0% fraction)
                SeedMockAccount(store, "pro+alias@example.com", nowUtc.AddMinutes(-2), new Dictionary<string, object>[]
                {
                    MakeModel("claude-opus-5-5-high", "Claude Opus", 1.0, false, nowUtc.AddHours(5).ToString("o"), false, true),
                    MakeModel("models/gemini-3-flash", "Gemini 3 Flash", 1.0, false, nowUtc.AddHours(4.8).ToString("o"), false, true)
                });

                SeedMockAccount(store, "wkfinal@example.com", nowUtc.AddDays(-4), new Dictionary<string, object>[]
                {
                    MakeModel("gemini-3-flash", "Gemini 3 Flash", 0.08, false, nowUtc.AddHours(3.0).ToString("o"), false, true)
                });

                SeedMockAccount(store, "tiny@example.com", nowUtc.AddMinutes(-5), new Dictionary<string, object>[]
                {
                    MakeModel("gemini-3-flash", "Gemini 3 Flash", 0.0004, false, nowUtc.AddHours(2.0).ToString("o"), false, true)
                });

                // Proto3 omitted remainingPercentage (hasRem=false, isExhausted=false, resetTime present -> 0% exhausted!)
                SeedMockAccount(store, "exh_5h_4h@example.com", nowUtc.AddMinutes(-10), new Dictionary<string, object>[]
                {
                    MakeModel("gemini-3-flash", "Gemini 3 Flash", 0.0, false, nowUtc.AddHours(4.0).ToString("o"), false, false)
                });
                SeedMockAccount(store, "exh_wk_20m@example.com", nowUtc.AddDays(-6), new Dictionary<string, object>[]
                {
                    MakeModel("gemini-3-flash", "Gemini 3 Flash", 0.0, true, nowUtc.AddMinutes(20.0).ToString("o"), true, true)
                });

                // Depleted 0% account whose resetTime has PASSED -> NeedsResetRefresh=true, must be picked in Pass 2!
                SeedMockAccount(store, "post_reset_zero@example.com", nowUtc.AddHours(-6), new Dictionary<string, object>[]
                {
                    MakeModel("gemini-3-flash", "Gemini 3 Flash", 0.0, true, nowUtc.AddMinutes(-10.0).ToString("o"), false, true)
                });

                // F-23: Snapshot fetched 20s AFTER resetTime (clock skew / lazy rollover, CacheAgeSec=20s < 120s) + expired autocomplete model
                Dictionary<string, object> autoExpired = MakeModel("gemini-2.5-flash", "Gemini 2.5 Flash", 0.0, true, nowUtc.AddHours(-2.0).ToString("o"), false, true);
                autoExpired["isAutocompleteOnly"] = true;
                SeedMockAccount(store, "clock_skew_post@example.com", nowUtc.AddSeconds(-20.0), new Dictionary<string, object>[]
                {
                    autoExpired,
                    MakeModel("gemini-3-flash", "Gemini 3 Flash", 0.05, false, nowUtc.AddMinutes(-1.0).ToString("o"), false, true)
                });

                // 1. Benchmark atomic switch latency + '+' alias matching (F-18, F-21)
                Stopwatch swSwitch = Stopwatch.StartNew();
                for (int i = 0; i < 10; i++)
                {
                    Assert(store.SwitchActiveAccountAtomic("pro+alias@example.com"), "Atomic switch failed");
                }
                swSwitch.Stop();
                double avgSwitchMs = swSwitch.Elapsed.TotalMilliseconds / 10.0;
                log.AppendLine(string.Format(CultureInfo.InvariantCulture, "BENCH_ATOMIC_SWITCH_MS={0:0.000}", avgSwitchMs));
                Assert(avgSwitchMs < 50.0, "Switch latency ceiling exceeded: " + avgSwitchMs.ToString());

                // 2. Clock-independent snapshot & tick evaluation (F-21)
                List<AccountStateSnapshot> snapsDisk = store.GetSnapshotsFast(true, fixedNowMs);
                Assert(snapsDisk.Count == 7, "Expected 7 mock accounts");

                // F-23 assertion: clock_skew_post shows "Đến giờ reset" but NeedsResetRefresh == false (suppresses 15s poll loop!)
                List<AccountRowItem> skewCheckRows = QuotaEvaluator.EvaluateAndSort(snapsDisk, null, nowUtc);
                AccountRowItem skewRow = FindRow(skewCheckRows, "clock_skew_post@example.com");
                Assert(!skewRow.NeedsResetRefresh && skewRow.Sub5h.IndexOf("Đến giờ reset", StringComparison.Ordinal) >= 0, "F-23 post-reset loop suppression failed");

                // F-23 autocomplete filter check: healthy main model + expired autocomplete model -> NeedsResetRefresh == false
                SeedMockAccount(store, "auto_ignore@example.com", nowUtc.AddHours(-3.0), new Dictionary<string, object>[]
                {
                    autoExpired,
                    MakeModel("gemini-3-flash", "Gemini 3 Flash", 0.90, false, nowUtc.AddHours(2.0).ToString("o"), false, true)
                });
                List<AccountRowItem> autoCheckRows = QuotaEvaluator.EvaluateAndSort(store.GetSnapshotsFast(true, fixedNowMs), null, nowUtc);
                Assert(!FindRow(autoCheckRows, "auto_ignore@example.com").NeedsResetRefresh, "F-23 expired autocomplete triggered NeedsResetRefresh");

                // F-24 assertion: AddNewAccount immediately visible as IsActive in GetSnapshotsFast(false) without disk resync!
                store.AddNewAccount(new AccountTokens { AccessToken = "m", RefreshToken = "m", ExpiresAtMs = AccountStore.UtcNowEpochMs() + 60000L, Email = "brandnew@example.com" }, "brandnew@example.com");
                List<AccountStateSnapshot> memAfterAdd = store.GetSnapshotsFast(false, fixedNowMs);
                bool foundNewActive = false;
                for (int i = 0; i < memAfterAdd.Count; i++)
                {
                    if (memAfterAdd[i].Email == "brandnew@example.com" && memAfterAdd[i].IsActive) foundNewActive = true;
                }
                Assert(foundNewActive, "F-24 AddNewAccount missing from in-memory cache");
                Assert(store.SwitchActiveAccountAtomic("pro+alias@example.com"), "Restore pro+alias active failed");

                Stopwatch swMemTick = Stopwatch.StartNew();
                List<AccountRowItem> rows = null;
                for (int i = 0; i < 100; i++)
                {
                    List<AccountStateSnapshot> snapsMem = store.GetSnapshotsFast(false, fixedNowMs);
                    rows = QuotaEvaluator.EvaluateAndSort(snapsMem, null, nowUtc);
                }
                swMemTick.Stop();
                double avgMemMs = swMemTick.Elapsed.TotalMilliseconds / 100.0;
                log.AppendLine(string.Format(CultureInfo.InvariantCulture, "BENCH_MEM_TICK_MS={0:0.000}", avgMemMs));
                Assert(avgMemMs < 5.0, "Memory tick ceiling exceeded");

                // Assert '+' alias matched as active & Rank #1 (F-18)
                Assert(rows[0].RawEmail == "pro+alias@example.com" && rows[0].IsActive && Math.Abs(rows[0].CacheAgeSec - 120.0) < 1.0, "Rank #1 / '+' alias / clock-independent CacheAgeSec failed");

                // Assert F-04/F-14: post_reset_zero has StatusRank=1, NeedsResetRefresh=true, and IS selected as switch candidate when active is depleted!
                AccountRowItem postResetRow = FindRow(rows, "post_reset_zero@example.com");
                Assert(postResetRow.StatusRank == 1 && postResetRow.NeedsResetRefresh, "F-14 post_reset_zero state mismatch");

                AccountRowItem exhActive = FindRow(rows, "exh_5h_4h@example.com");
                List<AccountRowItem> onlyDepletedAndPostReset = new List<AccountRowItem> { exhActive, postResetRow };
                List<AccountRowItem> recoveryCands = QuotaEvaluator.SelectOrderedSwitchCandidates(onlyDepletedAndPostReset, exhActive, 5);
                Assert(recoveryCands.Count == 1 && recoveryCands[0].RawEmail == "post_reset_zero@example.com", "F-14 post-reset candidate not selected for recovery!");

                // Assert F-04 <6h weekly lockout classification
                AccountRowItem wkRow = FindRow(rows, "wkfinal@example.com");
                Assert(wkRow.IsWeeklyBottleneck == 1 && wkRow.Main5h.StartsWith("Trần", StringComparison.Ordinal), "F-04 <6h weekly lockout misclassified");

                // Assert F-05 unrounded 0.04% StatusRank == 0
                Assert(FindRow(rows, "tiny@example.com").StatusRank == 0, "F-05 0.04% marked exhausted");

                // Assert F-18 Proto3 omitted 0% fraction parsed as StatusRank == 1 & F-05 exhausted sort order
                Assert(exhActive.StatusRank == 1, "F-18 Proto3 omitted 0% not marked exhausted");
                Assert(IndexOfRow(rows, "exh_wk_20m@example.com") < IndexOfRow(rows, "exh_5h_4h@example.com"), "F-05 exhausted sort order wrong");

                // Assert F-27 pre-switch active verification gate
                Assert(!QuotaEvaluator.NeedsActivePreSwitchVerification(rows[0]), "F-27 fresh active (<300s) flagged for pre-switch refresh");
                Assert(QuotaEvaluator.NeedsActivePreSwitchVerification(postResetRow), "F-27 post-reset active not flagged for pre-switch refresh");
                Assert(QuotaEvaluator.NeedsActivePreSwitchVerification(exhActive), "F-27 stale (>=300s) active not flagged for pre-switch refresh");

                // Assert F-02, F-28 & F-30 failure cooldown demotes broken #1 at 299s, allows healthy failover despite stale 100% cache, and expires cleanly at 301s
                Dictionary<string, FetchFailureInfo> fails = new Dictionary<string, FetchFailureInfo>(StringComparer.OrdinalIgnoreCase);
                fails["pro+alias@example.com"] = new FetchFailureInfo { FailedAtUtc = nowUtc.AddSeconds(-299), Reason = "HTTP 500" };
                List<AccountRowItem> rowsWithFail = QuotaEvaluator.EvaluateAndSort(snapsDisk, fails, nowUtc);
                AccountRowItem failRow299 = FindRow(rowsWithFail, "pro+alias@example.com");
                Assert(rowsWithFail[0].RawEmail != "pro+alias@example.com"
                    && failRow299.StatusRank == 2
                    && failRow299.HasRecentError
                    && !QuotaEvaluator.NeedsActivePreSwitchVerification(failRow299), "F-02/F-28 299s failure cooldown not enforced");

                List<AccountRowItem> errFailoverCands = QuotaEvaluator.SelectOrderedSwitchCandidates(rowsWithFail, failRow299, 5);
                Assert(errFailoverCands.Count >= 1 && errFailoverCands[0].StatusRank == 0 && errFailoverCands[0].RawEmail == "wkfinal@example.com", "F-30 broken 100% active blocked healthy failover");

                fails["pro+alias@example.com"] = new FetchFailureInfo { FailedAtUtc = nowUtc.AddSeconds(-301), Reason = "HTTP 500" };
                List<AccountRowItem> rowsAfterCooldown = QuotaEvaluator.EvaluateAndSort(snapsDisk, fails, nowUtc);
                AccountRowItem recoveredRow301 = FindRow(rowsAfterCooldown, "pro+alias@example.com");
                Assert(rowsAfterCooldown[0].RawEmail == "pro+alias@example.com"
                    && recoveredRow301.StatusRank == 0
                    && !recoveredRow301.HasRecentError, "F-28 301s expired failure cooldown did not recover");

                // Assert F-29 empty-model HTTP 200 cache.json does NOT set NeedsResetRefresh (suppresses 15s loop), while uncached account DOES
                SeedMockAccount(store, "empty_models@example.com", nowUtc.AddMinutes(-1.0), new Dictionary<string, object>[0]);
                List<AccountRowItem> emptyCheckRows = QuotaEvaluator.EvaluateAndSort(store.GetSnapshotsFast(true, fixedNowMs), null, nowUtc);
                AccountRowItem emptyModelRow = FindRow(emptyCheckRows, "empty_models@example.com");
                AccountRowItem uncachedBrandNewRow = FindRow(emptyCheckRows, "brandnew@example.com");
                Assert(!emptyModelRow.NeedsResetRefresh && emptyModelRow.Main5h == "Không có model", "F-29 empty-model snapshot triggered NeedsResetRefresh");
                Assert(uncachedBrandNewRow.NeedsResetRefresh && uncachedBrandNewRow.Main5h == "Chưa tải", "F-29 uncached account missing initial NeedsResetRefresh");

                // Assert BuildSnapshotFromQuotaSummary parses separate 5h & weekly buckets, filters 3p-*, and invalidates legacy pre-v2 cache.json
                Dictionary<string, object> mockSummaryResp = new Dictionary<string, object>
                {
                    { "groups", new object[]
                        {
                            new Dictionary<string, object>
                            {
                                { "displayName", "Gemini Models" },
                                { "buckets", new object[]
                                    {
                                        new Dictionary<string, object> { { "bucketId", "gemini-weekly" }, { "window", "weekly" }, { "remainingFraction", 0.567 }, { "resetTime", nowUtc.AddDays(6).ToString("o") } },
                                        new Dictionary<string, object> { { "bucketId", "gemini-5h" }, { "window", "5h" }, { "remainingFraction", 0.743 }, { "resetTime", nowUtc.AddHours(4).ToString("o") } }
                                    }
                                }
                            },
                            new Dictionary<string, object>
                            {
                                { "displayName", "Claude and GPT models" },
                                { "buckets", new object[]
                                    {
                                        new Dictionary<string, object> { { "bucketId", "3p-weekly" }, { "window", "weekly" }, { "remainingFraction", 0.0 }, { "resetTime", nowUtc.AddDays(4).ToString("o") } }
                                    }
                                }
                            }
                        }
                    }
                };
                Dictionary<string, object> summarySnap = CloudCodeApiClient.BuildSnapshotFromQuotaSummary(mockSummaryResp, "summary_test@example.com");
                store.SaveTokens("summary_test@example.com", new AccountTokens { AccessToken = "m", RefreshToken = "m", ExpiresAtMs = AccountStore.UtcNowEpochMs() + 60000L, Email = "summary_test@example.com", ProjectId = "p" });
                store.SaveQuotaCacheSnapshot("summary_test@example.com", summarySnap);

                // Also test persisted 403 VALIDATION_REQUIRED snapshot & legacy pre-v2 cache invalidation
                store.SaveTokens("val_locked@example.com", new AccountTokens { AccessToken = "m", RefreshToken = "m", ExpiresAtMs = AccountStore.UtcNowEpochMs() + 60000L, Email = "val_locked@example.com", ProjectId = "p" });
                store.SaveQuotaCacheSnapshot("val_locked@example.com", new Dictionary<string, object>
                {
                    { "timestamp", nowUtc.ToString("o") },
                    { "method", "google" },
                    { "endpoint", AccountStore.QuotaCacheSchemaTag },
                    { "email", "val_locked@example.com" },
                    { "accountError", "Cần xác minh TK Google" },
                    { "models", new object[0] }
                });

                List<AccountRowItem> v2CheckRows = QuotaEvaluator.EvaluateAndSort(store.GetSnapshotsFast(true, fixedNowMs), null, nowUtc);
                AccountRowItem sumRow = FindRow(v2CheckRows, "summary_test@example.com");
                Assert(sumRow.Main5h == "74.3%" && sumRow.MainWk == "56.7%" && sumRow.EffectivePct == 56.7 && sumRow.StatusRank == 0, "Summary 5h/weekly bucket evaluation mismatch");
                AccountRowItem valRow = FindRow(v2CheckRows, "val_locked@example.com");
                Assert(valRow.Main5h == "Cần xác minh" && valRow.StatusRank == 2 && !valRow.NeedsResetRefresh && !QuotaEvaluator.NeedsActivePreSwitchVerification(valRow), "403 VALIDATION_REQUIRED row state mismatch");
                Assert(!store.SwitchActiveAccountAtomic("nonexistent_ghost@example.com"), "SwitchActiveAccountAtomic allowed missing account");

                // Assert F-31 canonical '+' email preserved when legacy tokens.json omits 'email' and metadata.json holds 'legacy+plus@example.com'
                string legacyDir = Path.Combine(tempDir, "accounts", "legacy_plus@example.com");
                Directory.CreateDirectory(legacyDir);
                SecurityUtil.WriteTextAtomic(Path.Combine(legacyDir, "tokens.json"), "{\"accessToken\":\"m\",\"refreshToken\":\"m\",\"expiresAt\":9999999999999}", true);
                SecurityUtil.WriteTextAtomic(Path.Combine(legacyDir, "metadata.json"), "{\"email\":\"legacy+plus@example.com\",\"addedAt\":\"2026-12-06T00:00:00Z\"}", true);
                AccountTokens legacyTok = store.LoadTokens("legacy_plus@example.com");
                Assert(legacyTok != null && legacyTok.Email == "legacy+plus@example.com", "F-31 LoadTokens lost '+' email from metadata.json");
                store.SaveQuotaCacheSnapshot("legacy_plus@example.com", new Dictionary<string, object> { { "method", "google" }, { "models", new object[0] } });
                List<AccountStateSnapshot> afterLegacySave = store.GetSnapshotsFast(true, fixedNowMs);
                bool foundLegacyCanonical = false;
                for (int i = 0; i < afterLegacySave.Count; i++)
                {
                    if (afterLegacySave[i].Email == "legacy+plus@example.com") foundLegacyCanonical = true;
                }
                Assert(foundLegacyCanonical, "F-31 SaveQuotaCacheSnapshot/GetSnapshotsFast lost '+' email");

                // Assert F-16 & F-26 OAuth loopback cancellation tears down listener promptly without store mutation
                int countBeforeCancelTest = store.GetSnapshotsFast(true, fixedNowMs).Count;
                string prevEnvId = Environment.GetEnvironmentVariable("ANTIGRAVITY_OAUTH_CLIENT_ID");
                string prevEnvSec = Environment.GetEnvironmentVariable("ANTIGRAVITY_OAUTH_CLIENT_SECRET");
                try
                {
                    Environment.SetEnvironmentVariable("ANTIGRAVITY_OAUTH_CLIENT_ID", "fixture-cancel-id");
                    Environment.SetEnvironmentVariable("ANTIGRAVITY_OAUTH_CLIENT_SECRET", "fixture-cancel-secret");
                    CloudCodeApiClient mockOAuthApi = new CloudCodeApiClient();
                    bool canceledCleanly = false;
                    string capturedAuthUrl = null;
                    using (CancellationTokenSource ctsCancel = new CancellationTokenSource(60))
                    {
                        try
                        {
                            Task.Run(async delegate
                            {
                                return await mockOAuthApi.RunOAuthLoginAsync(store, true, delegate(string u) { capturedAuthUrl = u; }, ctsCancel.Token);
                            }).GetAwaiter().GetResult();
                        }
                        catch (OperationCanceledException)
                        {
                            canceledCleanly = true;
                        }
                    }
                    Assert(canceledCleanly && !string.IsNullOrEmpty(capturedAuthUrl), "F-26 OAuth cancellation failed");
                    Assert(store.GetSnapshotsFast(true, fixedNowMs).Count == countBeforeCancelTest, "F-26 cancelled OAuth mutated store");
                }
                finally
                {
                    Environment.SetEnvironmentVariable("ANTIGRAVITY_OAUTH_CLIENT_ID", prevEnvId);
                    Environment.SetEnvironmentVariable("ANTIGRAVITY_OAUTH_CLIENT_SECRET", prevEnvSec);
                }

                // Assert F-05 AdaptiveScheduler drain-rate preservation
                AdaptiveScheduler sched = new AdaptiveScheduler();
                sched.RecordLiveSample("pro+alias@example.com", 50.0, nowUtc);
                sched.RecordLiveSample("pro+alias@example.com", 40.0, nowUtc.AddMinutes(2.0));
                Assert(sched.ComputeNextDelaySeconds(40.0, 5.0) == 252 && sched.ComputeNextDelaySeconds(40.0, 10.0) == 216, "F-05 drain rate wiped");

                // Assert F-19 comprehensive secret redaction (Bearer, ya29.c.b0 dots, camelCase)
                string rawSecretSample = "Authorization: Bearer ya29.c.b0Aaekm1K_secret accessToken\":\"tok_abc\" refreshToken=1//0g_ref.123 GOCSPX-sec_99 https://accounts.google.com/o/oauth2?code=secretcode";
                string redacted = SecurityUtil.RedactSensitive(rawSecretSample);
                Assert(redacted.IndexOf("ya29", StringComparison.Ordinal) < 0
                    && redacted.IndexOf("Aaekm1K", StringComparison.Ordinal) < 0
                    && redacted.IndexOf("tok_abc", StringComparison.Ordinal) < 0
                    && redacted.IndexOf("0g_ref", StringComparison.Ordinal) < 0
                    && redacted.IndexOf("sec_99", StringComparison.Ordinal) < 0
                    && redacted.IndexOf("secretcode", StringComparison.Ordinal) < 0, "F-19 redaction incomplete: " + redacted);

                // 3. Benchmark WPF RowViewHolder in-place diff update
                Style darkStyle = ThemePalette.CreateDarkButtonStyle();
                List<RowViewHolder> holders = new List<RowViewHolder>();
                for (int i = 0; i < rows.Count; i++)
                {
                    RowViewHolder h = new RowViewHolder(darkStyle, null);
                    h.ApplyScale(1.0);
                    h.Bind(rows[i], i + 1, i == rows.Count - 1);
                    holders.Add(h);
                }
                Stopwatch swDiff = Stopwatch.StartNew();
                for (int iter = 0; iter < 100; iter++)
                {
                    for (int i = 0; i < rows.Count; i++)
                    {
                        holders[i].Bind(rows[i], i + 1, i == rows.Count - 1);
                    }
                }
                swDiff.Stop();
                double avgDiffMs = swDiff.Elapsed.TotalMilliseconds / 100.0;
                log.AppendLine(string.Format(CultureInfo.InvariantCulture, "BENCH_UI_DIFF_RENDER_MS={0:0.000}", avgDiffMs));
                Assert(avgDiffMs < 5.0, "UI diff render ceiling exceeded");

                if (runLiveReadOnlyBench)
                {
                    AccountStore liveStore = new AccountStore(null);
                    string origActive = liveStore.GetActiveEmail();
                    List<AccountStateSnapshot> liveSnaps = liveStore.GetSnapshotsFast(true);
                    if (liveSnaps.Count > 0)
                    {
                        CloudCodeApiClient api = new CloudCodeApiClient();
                        Stopwatch swSingle = Stopwatch.StartNew();
                        api.FetchSingleAccountQuotaAsync(liveStore, liveSnaps[0].Email).GetAwaiter().GetResult();
                        swSingle.Stop();
                        log.AppendLine(string.Format(CultureInfo.InvariantCulture, "BENCH_LIVE_SINGLE_FETCH_MS={0}", swSingle.ElapsedMilliseconds));

                        Stopwatch swAll = Stopwatch.StartNew();
                        Task.Run(async delegate
                        {
                            using (SemaphoreSlim sem = new SemaphoreSlim(6))
                            {
                                List<Task> tasks = new List<Task>();
                                for (int i = 0; i < liveSnaps.Count; i++)
                                {
                                    string em = liveSnaps[i].Email;
                                    tasks.Add(Task.Run(async delegate
                                    {
                                        await sem.WaitAsync();
                                        try { await api.FetchSingleAccountQuotaAsync(liveStore, em); }
                                        finally { sem.Release(); }
                                    }));
                                }
                                await Task.WhenAll(tasks.ToArray());
                            }
                        }).GetAwaiter().GetResult();
                        swAll.Stop();
                        log.AppendLine(string.Format(CultureInfo.InvariantCulture, "BENCH_LIVE_ALL_{0}ACC_PARALLEL_MS={1}", liveSnaps.Count, swAll.ElapsedMilliseconds));

                        string afterActive = liveStore.GetActiveEmail();
                        Assert(string.Equals(origActive, afterActive, StringComparison.OrdinalIgnoreCase), "F-01 config.json activeAccount mutated!");
                    }
                }

                log.AppendLine("SELFTEST_ALL_PASSED=TRUE");
                EmitReport(reportPath, log.ToString());
                return 0;
            }
            catch (Exception ex)
            {
                log.AppendLine("SELFTEST_FAILED=" + SecurityUtil.RedactSensitive(ex.Message));
                EmitReport(reportPath, log.ToString());
                return 2;
            }
            finally
            {
                try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch { }
            }
        }

        private static void EmitReport(string reportPath, string text)
        {
            if (!string.IsNullOrEmpty(reportPath))
            {
                try { SecurityUtil.WriteTextAtomic(reportPath, text, false); } catch { }
            }
            else
            {
                ConsoleOutputHelper.WriteUtf8Text(text);
            }
        }

        private static void SeedMockAccount(AccountStore store, string email, DateTimeOffset cachedAtUtc, Dictionary<string, object>[] models)
        {
            AccountTokens tok = new AccountTokens
            {
                AccessToken = "mock",
                RefreshToken = "mock",
                ExpiresAtMs = AccountStore.UtcNowEpochMs() + 3600000L,
                Email = email,
                ProjectId = "mock-proj"
            };
            store.SaveTokens(email, tok);

            string dir = store.ResolveAccountDirPath(email);
            Dictionary<string, object> snap = new Dictionary<string, object>
            {
                { "timestamp", cachedAtUtc.ToString("o") },
                { "method", "google" },
                { "endpoint", AccountStore.QuotaCacheSchemaTag },
                { "email", email },
                { "models", models }
            };
            Dictionary<string, object> wrapper = new Dictionary<string, object>
            {
                { "cachedAt", cachedAtUtc.ToString("o") },
                { "ttl", 300 },
                { "data", snap }
            };
            SecurityUtil.WriteTextAtomic(Path.Combine(dir, "cache.json"), AccountStore.CreateSerializer().Serialize(wrapper), false);
        }

        private static Dictionary<string, object> MakeModel(string id, string label, double rem, bool exh, string resetIso, bool isWk, bool includeRem)
        {
            Dictionary<string, object> d = new Dictionary<string, object>
            {
                { "modelId", id },
                { "label", label },
                { "isExhausted", exh },
                { "resetTime", resetIso },
                { "isAutocompleteOnly", false }
            };
            if (includeRem) d["remainingPercentage"] = rem;
            if (isWk) d["isWeeklyWindow"] = true;
            return d;
        }

        private static AccountRowItem FindRow(List<AccountRowItem> rows, string email)
        {
            for (int i = 0; i < rows.Count; i++)
            {
                if (string.Equals(rows[i].RawEmail, email, StringComparison.OrdinalIgnoreCase)) return rows[i];
            }
            throw new InvalidOperationException("Missing row: " + email);
        }

        private static int IndexOfRow(List<AccountRowItem> rows, string email)
        {
            for (int i = 0; i < rows.Count; i++)
            {
                if (string.Equals(rows[i].RawEmail, email, StringComparison.OrdinalIgnoreCase)) return i;
            }
            return -1;
        }

        private static void TestOAuthConfigDiscovery(string tempDir)
        {
            string root = Path.Combine(tempDir, "oauth-discovery");
            string appData = Path.Combine(root, "app-data");
            string baseDir = Path.Combine(root, "base");
            string overrideDir = Path.Combine(root, "override");
            string appJson = Path.Combine(appData, @"antigravity-usage\oauth-client.json");
            string baseJson = Path.Combine(baseDir, "oauth-client.json");
            string overrideJson = Path.Combine(overrideDir, "oauth-client.json");
            WriteOAuthFixture(appJson, @"{""clientId"":"" fixture-app-id "",""clientSecret"":"" fixture-app-secret ""}");
            WriteOAuthFixture(baseJson, @"{""clientId"":""fixture-base-id"",""clientSecret"":""fixture-base-secret""}");
            WriteOAuthFixture(overrideJson, @"{""clientId"":""fixture-override-id"",""clientSecret"":""fixture-override-secret""}");

            AssertOAuthPair(CloudCodeApiClient.DiscoverOAuthConfig(" fixture-env-id ", " fixture-env-secret ", appData, baseDir, null, null, null, null, overrideDir),
                "fixture-env-id", "fixture-env-secret", "environment pair");
            AssertOAuthPair(CloudCodeApiClient.DiscoverOAuthConfig("fixture-partial-id", null, appData, baseDir, null, null, null, null, overrideDir),
                "fixture-override-id", "fixture-override-secret", "override after partial environment");
            AssertOAuthPair(CloudCodeApiClient.DiscoverOAuthConfig(null, null, appData, baseDir, null, null, null, null, null),
                "fixture-app-id", "fixture-app-secret", "AppData before base directory");

            WriteOAuthFixture(appJson, "{");
            AssertOAuthPair(CloudCodeApiClient.DiscoverOAuthConfig(null, null, appData, baseDir, null, null, null, null, null),
                "fixture-base-id", "fixture-base-secret", "base directory after invalid JSON");
            WriteOAuthFixture(appJson, @"{clientId:""fixture-invalid-id"",clientSecret:""fixture-invalid-secret""}");
            AssertOAuthPair(CloudCodeApiClient.DiscoverOAuthConfig(null, null, appData, baseDir, null, null, null, null, null),
                "fixture-base-id", "fixture-base-secret", "base directory after unquoted JSON keys");

            WriteOAuthFixture(appJson, @"{""clientId"":""fixture-camel-id"",""clientSecret"":""fixture-camel-secret"",""client_id"":""fixture-snake-id"",""client_secret"":""fixture-snake-secret""}");
            AssertOAuthPair(CloudCodeApiClient.DiscoverOAuthConfig(null, null, appData, null, null, null, null, null, null),
                "fixture-camel-id", "fixture-camel-secret", "camelCase before snake_case");
            WriteOAuthFixture(appJson, @"{""clientId"":""fixture-partial-id"",""clientSecret"":"" "",""client_id"":""fixture-snake-id"",""client_secret"":""fixture-snake-secret""}");
            AssertOAuthPair(CloudCodeApiClient.DiscoverOAuthConfig(null, null, appData, null, null, null, null, null, null),
                "fixture-snake-id", "fixture-snake-secret", "snake_case after incomplete camelCase");
            WriteOAuthFixture(appJson, @"{""__type"":""ignored"",""nested"":{""__type"":true},""clientId"":""fixture-json-id"",""clientSecret"":""\/Date(0)\/""}");
            AssertOAuthPair(CloudCodeApiClient.DiscoverOAuthConfig(null, null, appData, null, null, null, null, null, null),
                "fixture-json-id", "/Date(0)/", "ignored JSON metadata and a date-shaped string");
            File.WriteAllText(appJson, @"{""clientId"":""fixture-utf16-id"",""clientSecret"":""fixture-utf16-secret""}", Encoding.Unicode);
            AssertOAuthPair(CloudCodeApiClient.DiscoverOAuthConfig(null, null, appData, baseDir, null, null, null, null, null),
                "fixture-base-id", "fixture-base-secret", "UTF-16 falls through");
            byte[] invalidUtf8 = Encoding.UTF8.GetBytes(@"{""clientId"":""~"",""clientSecret"":""fixture-invalid-secret""}");
            invalidUtf8[Array.IndexOf(invalidUtf8, (byte)'~')] = 0xff;
            File.WriteAllBytes(appJson, invalidUtf8);
            AssertOAuthPair(CloudCodeApiClient.DiscoverOAuthConfig(null, null, appData, baseDir, null, null, null, null, null),
                "fixture-base-id", "fixture-base-secret", "invalid UTF-8 falls through");
            File.WriteAllText(appJson, @"{""clientId"":""fixture-bom-id"",""clientSecret"":""fixture-bom-secret""}", new UTF8Encoding(true));
            AssertOAuthPair(CloudCodeApiClient.DiscoverOAuthConfig(null, null, appData, baseDir, null, null, null, null, null),
                "fixture-bom-id", "fixture-bom-secret", "optional UTF-8 BOM");

            const string packageIndex = @"node_modules\antigravity-usage\dist\index.js";
            string packageParent = Path.Combine(root, "custom package");
            string packageEntry = Path.Combine(packageParent, "bin");
            string entryJs = Path.Combine(packageEntry, packageIndex);
            string parentJs = Path.Combine(packageParent, packageIndex);
            WriteOAuthFixture(entryJs, "ANTIGRAVITY_OAUTH_CLIENT_ID || ' fixture-entry-id '\nANTIGRAVITY_OAUTH_CLIENT_SECRET||\" fixture-entry-secret \"");
            WriteOAuthFixture(parentJs, "ANTIGRAVITY_OAUTH_CLIENT_ID||\"fixture-parent-id\"\nANTIGRAVITY_OAUTH_CLIENT_SECRET || 'fixture-parent-secret'");
            string path = " ;relative;%UNRESOLVED_FIXTURE%; \"" + packageEntry + "\" ;";
            WriteOAuthFixture(appJson, @"{""clientId"":""fixture-partial-id"",""client_secret"":""fixture-partial-secret""}");
            AssertOAuthPair(CloudCodeApiClient.DiscoverOAuthConfig(null, null, appData, null, null, null, null, path, null),
                "fixture-entry-id", "fixture-entry-secret", "PATH entry after mixed aliases");
            WriteOAuthFixture(appJson, @"{""clientId"":""fixture-partial-id"",""clientSecret"":123,""CLIENTSECRET"":""fixture-wrong-case-secret""}");
            AssertOAuthPair(CloudCodeApiClient.DiscoverOAuthConfig(null, null, appData, null, null, null, null, path, null),
                "fixture-entry-id", "fixture-entry-secret", "PATH entry after non-string and wrong-case keys");
            File.Delete(entryJs);
            AssertOAuthPair(CloudCodeApiClient.DiscoverOAuthConfig(null, null, null, null, null, null, null, path, null),
                "fixture-parent-id", "fixture-parent-secret", "PATH parent after missing entry package");

            string npmJs = Path.Combine(appData, @"npm\" + packageIndex);
            WriteOAuthFixture(npmJs, "ANTIGRAVITY_OAUTH_CLIENT_ID || 'fixture-partial-id'\nOTHER_ANTIGRAVITY_OAUTH_CLIENT_SECRET || 'fixture-wrong-identifier'");
            AssertOAuthPair(CloudCodeApiClient.DiscoverOAuthConfig(null, null, appData, null, null, null, null, path, null),
                "fixture-parent-id", "fixture-parent-secret", "later complete JavaScript pair");
            WriteOAuthFixture(npmJs,
                "// ANTIGRAVITY_OAUTH_CLIENT_ID || 'fixture-line-id';\n" +
                "/* ANTIGRAVITY_OAUTH_CLIENT_SECRET || 'fixture-block-secret' */\n" +
                "const text = \"ANTIGRAVITY_OAUTH_CLIENT_ID || 'fixture-string-id'\";\n" +
                "const tmpl = \u0060description \u0024{\u0060nested\u0060} ANTIGRAVITY_OAUTH_CLIENT_SECRET || 'fixture-template-secret'\u0060;\n" +
                "const pattern = /ANTIGRAVITY_OAUTH_CLIENT_ID || 'fixture-regex-id'/;\n" +
                "const other = env.ANTIGRAVITY_OAUTH_CLIENT_ID || 'fixture-concat-id' + suffix;\n" +
                "const id = env.ANTIGRAVITY_OAUTH_CLIENT_ID /* comment */ || 'fixture-live-id';\n" +
                "const secret = env.ANTIGRAVITY_OAUTH_CLIENT_SECRET || \"fixture-live-secret\";");
            AssertOAuthPair(CloudCodeApiClient.DiscoverOAuthConfig(null, null, appData, null, null, null, null, path, null),
                "fixture-live-id", "fixture-live-secret", "only standalone JavaScript fallbacks outside comments and literals");
            File.Delete(npmJs);

            string localAppData = Path.Combine(root, "local-app-data");
            WriteOAuthFixture(Path.Combine(localAppData, @"pnpm\global\Z-last\" + packageIndex),
                "ANTIGRAVITY_OAUTH_CLIENT_ID || 'fixture-last-id'\nANTIGRAVITY_OAUTH_CLIENT_SECRET||'fixture-last-secret'");
            WriteOAuthFixture(Path.Combine(localAppData, @"pnpm\global\a-first\" + packageIndex),
                "ANTIGRAVITY_OAUTH_CLIENT_ID||\"fixture-first-id\"\nANTIGRAVITY_OAUTH_CLIENT_SECRET||\"fixture-first-secret\"");
            AssertOAuthPair(CloudCodeApiClient.DiscoverOAuthConfig(null, null, null, null, null, null, localAppData, null, null),
                "fixture-first-id", "fixture-first-secret", "pnpm child ordering");

            WriteOAuthFixture(appJson, "{");
            string failureMessage = null;
            try
            {
                CloudCodeApiClient.DiscoverOAuthConfig(null, "fixture-partial-secret", appData, null, null, null, null, " ;relative", null);
            }
            catch (InvalidOperationException ex)
            {
                failureMessage = ex.Message;
            }
            Assert(failureMessage == "Hãy cài 'npm install -g antigravity-usage', tạo file oauth-client.json, hoặc đặt biến môi trường ANTIGRAVITY_OAUTH_CLIENT_ID và ANTIGRAVITY_OAUTH_CLIENT_SECRET.",
                "OAuth discovery exhaustion diagnostic");
        }

        private static void WriteOAuthFixture(string path, string content)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            File.WriteAllText(path, content, new UTF8Encoding(false));
        }

        private static void AssertOAuthPair(OAuthClientConfig pair, string id, string secret, string scenario)
        {
            Assert(pair != null && pair.ClientId == id && pair.ClientSecret == secret, "OAuth discovery: " + scenario);
        }

        private static void Assert(bool cond, string message)
        {
            if (!cond) throw new InvalidOperationException("ASSERT_FAIL: " + message);
        }
    }

    // ============================================================================================
    // 8. PROGRAM ENTRYPOINT & SINGLE-INSTANCE LIFECYCLE (F-06)
    // ============================================================================================
    internal static class Program
    {
        private const string MutexName = @"Local\AntigravityQuotaSingleInstanceMutex";
        private const string ShowEventName = @"Local\AntigravityQuotaShowWindowEvent";

        [STAThread]
        private static int Main(string[] args)
        {
            bool noPause = false;
            bool selfTest = false;
            bool liveBench = false;
            string reportPath = null;

            if (args != null)
            {
                for (int i = 0; i < args.Length; i++)
                {
                    string a = args[i] ?? "";
                    if (string.Equals(a, "--no-pause", StringComparison.OrdinalIgnoreCase)) noPause = true;
                    else if (string.Equals(a, "--self-test", StringComparison.OrdinalIgnoreCase)) selfTest = true;
                    else if (string.Equals(a, "--bench-live", StringComparison.OrdinalIgnoreCase)) liveBench = true;
                    else if (string.Equals(a, "--report", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    {
                        reportPath = args[++i];
                    }
                }
            }

            if (selfTest)
            {
                return SelfTestRunner.RunIsolatedSuite(reportPath, liveBench);
            }

            if (noPause)
            {
                return ConsoleReporter.RunNoPause();
            }

            bool ownsMutex = false;
            Mutex mutex = null;
            EventWaitHandle showEvent = null;
            RegisteredWaitHandle registeredWait = null;

            try
            {
                bool createdNew;
                mutex = new Mutex(true, MutexName, out createdNew);
                if (createdNew)
                {
                    ownsMutex = true;
                }
                else
                {
                    try
                    {
                        ownsMutex = mutex.WaitOne(0, false);
                    }
                    catch (AbandonedMutexException)
                    {
                        ownsMutex = true;
                    }
                }

                if (!ownsMutex)
                {
                    try
                    {
                        using (EventWaitHandle existingEvt = EventWaitHandle.OpenExisting(ShowEventName))
                        {
                            existingEvt.Set();
                        }
                    }
                    catch { }
                    return 0;
                }

                showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowEventName);

                Application app = new Application();
                app.DispatcherUnhandledException += delegate(object s, DispatcherUnhandledExceptionEventArgs e)
                {
                    e.Handled = true;
                };
                TaskScheduler.UnobservedTaskException += delegate(object s, UnobservedTaskExceptionEventArgs e)
                {
                    e.SetObserved();
                };

                AccountStore store = new AccountStore(null);
                CloudCodeApiClient api = new CloudCodeApiClient();
                QuotaWindow win = new QuotaWindow(store, api);

                registeredWait = ThreadPool.RegisterWaitForSingleObject(
                    showEvent,
                    delegate
                    {
                        try
                        {
                            var op = win.Dispatcher.BeginInvoke(new Action(win.RestoreFromTray));
                            GC.KeepAlive(op);
                        }
                        catch { }
                    },
                    null,
                    -1,
                    false
                );

                app.Run(win);
                return 0;
            }
            catch
            {
                return 1;
            }
            finally
            {
                if (registeredWait != null)
                {
                    try { registeredWait.Unregister(null); } catch { }
                }
                if (showEvent != null)
                {
                    try { showEvent.Dispose(); } catch { }
                }
                if (mutex != null)
                {
                    if (ownsMutex)
                    {
                        try { mutex.ReleaseMutex(); } catch { }
                    }
                    try { mutex.Dispose(); } catch { }
                }
            }
        }
    }
}
