#requires -Version 5.1

<#
.SYNOPSIS
    HIBP Pwned Passwords downloader with verified range cache and ETag-based incremental updates.

.DESCRIPTION
    Reimplements the core behavior of Have I Been Pwned's PwnedPasswordsDownloader in PowerShell,
    while fixing the failure modes discussed:
      - no tiny 5-second global timeout
      - every range is addressed by its explicit prefix, never by a progress counter
      - each range is downloaded to a .part file, validated, and atomically moved into place
      - per-range metadata stores ETag / Last-Modified / SHA256 / length / line count
      - update mode uses If-None-Match and handles 304 Not Modified to save bandwidth
      - single-file mode writes only the monolithic export; update mode is available only in directory/range-cache mode

.PARAMETER OutputFile
    Name of the output. Defaults to pwnedpasswords.
    With -Single, the export becomes OutputFile.txt and no persistent range cache is kept.
    With -Single:$false, OutputFile is used as the range directory.

.PARAMETER Parallelism
    Number of parallel range requests. Alias: -p.
    If omitted or less than 2, defaults to 8.

.PARAMETER Overwrite
    Overwrite existing range files and/or export. Alias: -o.

.PARAMETER Single
    Write a single combined .txt export after ranges are downloaded. Alias: -s.
    Defaults to true, matching the original downloader. Use -Single:$false for directory/range mode only.

.PARAMETER Ntlm
    Fetch NTLM hashes instead of SHA1. Alias: -n.
    For your use case, include -Ntlm.

.PARAMETER Update
    Use cached ETags and conditional GET requests. Only valid with -Single:$false directory/range mode. Unchanged ranges return 304 and do not download the body.

.PARAMETER VerifyOnly
    Do not contact HIBP. Validate local range files and manifest metadata.

.PARAMETER RebuildExport
    Rebuild a single-file export from an existing local range cache. This is a manual export operation, not an update operation.

.PARAMETER CacheDirectory
    Optional explicit directory for the range cache.

.PARAMETER RequestTimeoutSeconds
    Per-request connect/read timeout. Defaults to 120 seconds.

.PARAMETER Retries
    Number of retry attempts per range. Defaults to 10.

.PARAMETER Prefix
    Optional test subset of prefixes, for example: -Prefix 00000,00001,ABCDE,FFFFF.
    Also supports inclusive hexadecimal ranges, for example: -Prefix 00000-000FF.
    Windows PowerShell treats unquoted leading-zero values like 00000 as numeric 0, so this script normalizes numeric prefix inputs by left-padding to 5 characters.
    If omitted, processes all 1,048,576 ranges.

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\Invoke-HibpPwnedPasswordsDownload.ps1 -n -p 8 -o

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\Invoke-HibpPwnedPasswordsDownload.ps1 -n -Update -p 8

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\Invoke-HibpPwnedPasswordsDownload.ps1 -n -Single:$false -OutputFile .\pwnedpasswords-ntlm-ranges -p 8

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\Invoke-HibpPwnedPasswordsDownload.ps1 -n -Prefix 00000,00001,ABCDE,FFFFF -Update -p 4
#>

[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$OutputFile = "pwnedpasswords",

    [Alias("p")]
    [int]$Parallelism = 0,

    [Alias("o")]
    [switch]$Overwrite,

    [Alias("s")]
    [switch]$Single = $true,

    [Alias("n")]
    [switch]$Ntlm,

    [switch]$Update,

    [switch]$VerifyOnly,

    [switch]$RebuildExport,

    [string]$CacheDirectory,

    [int]$RequestTimeoutSeconds = 120,

    [int]$Retries = 10,

    [string[]]$Prefix,

    [string]$UserAgent = "hibp-powershell-downloader/2.8",

    [switch]$ContinueOnError
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

if ($Parallelism -lt 2) {
    $Parallelism = 8
}

if ($RequestTimeoutSeconds -lt 10) {
    throw "RequestTimeoutSeconds must be at least 10 seconds."
}

if ($Retries -lt 1) {
    throw "Retries must be at least 1."
}

$Mode = if ($Ntlm) { "ntlm" } else { "sha1" }
$SuffixLength = if ($Ntlm) { 27 } else { 35 }
$RangeQuerySuffix = if ($Ntlm) { "?mode=ntlm" } else { "" }

if ($Update -and $Single) {
    throw "Update mode is only supported with directory/range mode. Use -Single:`$false for ETag-based incremental updates. Single-file mode is a straight monolithic download and cannot be incrementally updated."
}

if ($VerifyOnly -and $Single -and -not $RebuildExport) {
    throw "VerifyOnly is only supported against a directory/range cache. Use -Single:`$false, or specify -RebuildExport with -CacheDirectory if you are exporting from an existing range cache."
}

if ([string]::IsNullOrWhiteSpace($CacheDirectory)) {
    if ($Single) {
        # Single-file mode does not maintain a persistent range cache. This default is used only for explicit -RebuildExport.
        $CacheDirectory = "{0}.ranges-{1}" -f $OutputFile, $Mode
    }
    else {
        $CacheDirectory = $OutputFile
    }
}

function Resolve-HibpFileSystemPath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}

# Use absolute filesystem paths before handing paths to the embedded .NET code.
# Windows PowerShell's provider location and .NET's current directory can differ,
# which can cause relative paths like .\file.txt to be written somewhere other
# than the visible PowerShell prompt location.
$CacheDirectory = Resolve-HibpFileSystemPath -Path $CacheDirectory
$ExportPath = Resolve-HibpFileSystemPath -Path ("{0}.txt" -f $OutputFile)
$ManifestDirectory = Join-Path $CacheDirectory "_manifest"
$ManifestPath = Join-Path $ManifestDirectory ("{0}-manifest.tsv" -f $Mode)

$NeedsRangeCache = ((-not $Single) -or $VerifyOnly -or $RebuildExport)
if ($NeedsRangeCache) {
    if (-not (Test-Path $CacheDirectory)) {
        New-Item -ItemType Directory -Path $CacheDirectory -Force | Out-Null
    }
    if (-not (Test-Path $ManifestDirectory)) {
        New-Item -ItemType Directory -Path $ManifestDirectory -Force | Out-Null
    }
}

$source = @"
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace HibpPwDownloaderV28
{
public sealed class HibpRangeManifestEntry
{
    public string Prefix;
    public string Mode;
    public string ETag;
    public string LastModified;
    public long Length;
    public string Sha256;
    public long LineCount;
    public string DownloadedUtc;
    public string Status;

    public string ToTsv()
    {
        return string.Join("\t", new string[] {
            Prefix ?? "",
            Mode ?? "",
            Escape(ETag),
            Escape(LastModified),
            Length.ToString(CultureInfo.InvariantCulture),
            Sha256 ?? "",
            LineCount.ToString(CultureInfo.InvariantCulture),
            DownloadedUtc ?? "",
            Status ?? ""
        });
    }

    public static HibpRangeManifestEntry FromTsv(string line)
    {
        string[] p = line.Split('\t');
        if (p.Length < 9) return null;

        long length = 0;
        long lineCount = 0;
        long.TryParse(p[4], NumberStyles.Any, CultureInfo.InvariantCulture, out length);
        long.TryParse(p[6], NumberStyles.Any, CultureInfo.InvariantCulture, out lineCount);

        return new HibpRangeManifestEntry {
            Prefix = p[0],
            Mode = p[1],
            ETag = Unescape(p[2]),
            LastModified = Unescape(p[3]),
            Length = length,
            Sha256 = p[5],
            LineCount = lineCount,
            DownloadedUtc = p[7],
            Status = p[8]
        };
    }

    private static string Escape(string value)
    {
        if (value == null) return "";
        return value.Replace("\\", "\\\\").Replace("\t", "\\t").Replace("\r", "\\r").Replace("\n", "\\n");
    }

    private static string Unescape(string value)
    {
        if (value == null) return "";
        StringBuilder sb = new StringBuilder();
        bool slash = false;
        foreach (char c in value)
        {
            if (slash)
            {
                if (c == 't') sb.Append('\t');
                else if (c == 'r') sb.Append('\r');
                else if (c == 'n') sb.Append('\n');
                else sb.Append(c);
                slash = false;
            }
            else if (c == '\\') slash = true;
            else sb.Append(c);
        }
        if (slash) sb.Append('\\');
        return sb.ToString();
    }
}

public sealed class HibpDownloaderOptions
{
    public string CacheDirectory;
    public string ManifestPath;
    public string Mode;
    public bool IsNtlm;
    public bool Update;
    public bool VerifyOnly;
    public bool Overwrite;
    public int Parallelism;
    public int TimeoutSeconds;
    public int Retries;
    public int SuffixLength;
    public string RangeQuerySuffix;
    public string UserAgent;
    public string[] Prefixes;
}

public sealed class HibpDownloaderStats
{
    public long Checked;
    public long Downloaded;
    public long Updated;
    public long Unchanged;
    public long SkippedExisting;
    public long Verified;
    public long Failed;
    public long BytesDownloaded;
    public long Invalid;
    public long StartedTicks;
    public ConcurrentBag<string> FailureDetails = new ConcurrentBag<string>();
}

public static class HibpDownloader
{
    private static readonly object ManifestWriteLock = new object();

    public static HibpDownloaderStats Run(HibpDownloaderOptions options)
    {
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        ServicePointManager.DefaultConnectionLimit = Math.Max(options.Parallelism * 4, 64);

        if (!Directory.Exists(options.CacheDirectory))
            Directory.CreateDirectory(options.CacheDirectory);

        ConcurrentDictionary<string, HibpRangeManifestEntry> manifest = LoadManifest(options.ManifestPath, options.Mode);
        HibpDownloaderStats stats = new HibpDownloaderStats();
        stats.StartedTicks = Stopwatch.GetTimestamp();

        ParallelOptions po = new ParallelOptions { MaxDegreeOfParallelism = options.Parallelism };
        Parallel.ForEach(options.Prefixes, po, delegate(string prefix)
        {
            try
            {
                Interlocked.Increment(ref stats.Checked);

                if (options.VerifyOnly)
                {
                    VerifyLocalRange(prefix, options, manifest, stats);
                    return;
                }

                ProcessRange(prefix, options, manifest, stats);
            }
            catch (Exception ex)
            {
                Interlocked.Increment(ref stats.Failed);
                stats.FailureDetails.Add(prefix + ": " + ex.GetType().Name + ": " + ex.Message);
            }
        });

        SaveManifest(options.ManifestPath, manifest);
        return stats;
    }

    public static string[] GeneratePrefixes()
    {
        string[] prefixes = new string[1024 * 1024];
        for (int i = 0; i < prefixes.Length; i++)
        {
            prefixes[i] = i.ToString("X5", CultureInfo.InvariantCulture);
        }
        return prefixes;
    }

    public static void BuildExport(string cacheDirectory, string outputPath, bool isNtlm, bool overwrite, string[] prefixes)
    {
        if (File.Exists(outputPath))
        {
            if (!overwrite)
                throw new IOException("Export file already exists. Use -Overwrite to replace it: " + outputPath);

            File.Delete(outputPath);
        }

        string partPath = outputPath + ".part";
        if (File.Exists(partPath)) File.Delete(partPath);

        using (FileStream fs = new FileStream(partPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1024 * 1024))
        using (StreamWriter writer = new StreamWriter(fs, Encoding.ASCII))
        {
            foreach (string prefix in prefixes)
            {
                string rangePath = Path.Combine(cacheDirectory, prefix + ".txt");
                if (!File.Exists(rangePath))
                    throw new FileNotFoundException("Missing range file while building export: " + rangePath);

                using (FileStream rfs = new FileStream(rangePath, FileMode.Open, FileAccess.Read, FileShare.Read, 1024 * 1024))
                using (StreamReader reader = new StreamReader(rfs, Encoding.ASCII, false))
                {
                    string line;
                    while ((line = reader.ReadLine()) != null)
                    {
                        if (line.Length > 0)
                            writer.WriteLine(prefix + line);
                    }
                }
            }
        }

        if (File.Exists(outputPath)) File.Delete(outputPath);
        File.Move(partPath, outputPath);
    }


    public static HibpDownloaderStats RunSingleExport(HibpDownloaderOptions options, string outputPath, bool overwrite)
    {
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        ServicePointManager.DefaultConnectionLimit = Math.Max(options.Parallelism * 4, 64);

        if (File.Exists(outputPath))
        {
            if (!overwrite)
                throw new IOException("Export file already exists. Use -Overwrite to replace it: " + outputPath);
            File.Delete(outputPath);
        }

        string partPath = outputPath + ".part";
        if (File.Exists(partPath)) File.Delete(partPath);

        HibpDownloaderStats stats = new HibpDownloaderStats();
        stats.StartedTicks = Stopwatch.GetTimestamp();

        Dictionary<int, Task<RangeMemoryResult>> active = new Dictionary<int, Task<RangeMemoryResult>>();
        int nextToStart = 0;
        int total = options.Prefixes.Length;

        Action startNext = delegate()
        {
            if (nextToStart >= total) return;
            int idx = nextToStart;
            string prefix = options.Prefixes[idx];
            active[idx] = Task.Factory.StartNew(delegate() { return DownloadRangeToMemory(prefix, options, stats); });
            nextToStart++;
        };

        using (FileStream fs = new FileStream(partPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1024 * 1024))
        using (StreamWriter writer = new StreamWriter(fs, Encoding.ASCII))
        {
            while (nextToStart < Math.Min(options.Parallelism, total)) startNext();

            for (int writeIndex = 0; writeIndex < total; writeIndex++)
            {
                Task<RangeMemoryResult> task = active[writeIndex];
                RangeMemoryResult result = task.Result;
                active.Remove(writeIndex);
                startNext();

                using (MemoryStream ms = new MemoryStream(result.Data, false))
                using (StreamReader reader = new StreamReader(ms, Encoding.ASCII, false))
                {
                    string line;
                    while ((line = reader.ReadLine()) != null)
                    {
                        if (line.Length > 0)
                            writer.WriteLine(result.Prefix + line);
                    }
                }
            }
        }

        if (File.Exists(outputPath)) File.Delete(outputPath);
        File.Move(partPath, outputPath);
        return stats;
    }

    private sealed class RangeMemoryResult
    {
        public string Prefix;
        public byte[] Data;
    }

    private static RangeMemoryResult DownloadRangeToMemory(string prefix, HibpDownloaderOptions options, HibpDownloaderStats stats)
    {
        Interlocked.Increment(ref stats.Checked);
        int attempt = 0;
        while (true)
        {
            attempt++;
            try
            {
                HttpWebRequest request = CreateRequest(prefix, options);
                using (HttpWebResponse response = (HttpWebResponse)request.GetResponse())
                {
                    if ((int)response.StatusCode != 200)
                        throw new WebException("Unexpected HTTP status: " + ((int)response.StatusCode).ToString(CultureInfo.InvariantCulture));

                    using (Stream input = response.GetResponseStream())
                    using (MemoryStream output = new MemoryStream())
                    {
                        byte[] buffer = new byte[1024 * 128];
                        int read;
                        while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                        {
                            output.Write(buffer, 0, read);
                            Interlocked.Add(ref stats.BytesDownloaded, read);
                        }

                        byte[] data = output.ToArray();
                        long lineCount = 0;
                        if (!IsRangeDataValid(data, options.SuffixLength, out lineCount))
                        {
                            Interlocked.Increment(ref stats.Invalid);
                            throw new InvalidDataException("Downloaded range failed validation: " + prefix);
                        }

                        Interlocked.Increment(ref stats.Downloaded);
                        return new RangeMemoryResult { Prefix = prefix, Data = data };
                    }
                }
            }
            catch (Exception ex)
            {
                if (attempt >= options.Retries)
                {
                    Interlocked.Increment(ref stats.Failed);
                    stats.FailureDetails.Add(prefix + ": " + ex.GetType().Name + ": " + ex.Message);
                    throw;
                }
                SleepBeforeRetry(attempt);
            }
        }
    }

    private static bool IsRangeDataValid(byte[] data, int suffixLength, out long lineCount)
    {
        lineCount = 0;
        if (data == null || data.Length <= 0) return false;
        Regex regex = new Regex("^[0-9A-F]{" + suffixLength.ToString(CultureInfo.InvariantCulture) + "}:[0-9]+$", RegexOptions.Compiled);
        using (MemoryStream ms = new MemoryStream(data, false))
        using (StreamReader reader = new StreamReader(ms, Encoding.ASCII, false))
        {
            string line;
            while ((line = reader.ReadLine()) != null)
            {
                if (line.Length == 0) continue;
                if (!regex.IsMatch(line)) return false;
                lineCount++;
            }
        }
        return lineCount > 0;
    }

    private static void ProcessRange(string prefix, HibpDownloaderOptions options, ConcurrentDictionary<string, HibpRangeManifestEntry> manifest, HibpDownloaderStats stats)
    {
        string finalPath = Path.Combine(options.CacheDirectory, prefix + ".txt");
        string partPath = finalPath + ".part";
        HibpRangeManifestEntry entry;
        manifest.TryGetValue(prefix, out entry);

        if (!options.Update && !options.Overwrite && File.Exists(finalPath))
        {
            if (IsLocalFileValid(finalPath, options.SuffixLength, null))
            {
                Interlocked.Increment(ref stats.SkippedExisting);
                return;
            }
        }

        bool useConditional = options.Update &&
                              File.Exists(finalPath) &&
                              entry != null &&
                              !string.IsNullOrWhiteSpace(entry.ETag);

        int attempt = 0;
        while (true)
        {
            attempt++;
            try
            {
                HttpWebRequest request = CreateRequest(prefix, options);
                if (useConditional)
                {
                    request.Headers[HttpRequestHeader.IfNoneMatch] = entry.ETag;
                }

                using (HttpWebResponse response = (HttpWebResponse)request.GetResponse())
                {
                    if ((int)response.StatusCode == 200)
                    {
                        if (File.Exists(partPath)) File.Delete(partPath);
                        using (Stream input = response.GetResponseStream())
                        using (FileStream output = new FileStream(partPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1024 * 1024))
                        {
                            byte[] buffer = new byte[1024 * 128];
                            int read;
                            while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                            {
                                output.Write(buffer, 0, read);
                                Interlocked.Add(ref stats.BytesDownloaded, read);
                            }
                        }

                        long lineCount = 0;
                        if (!IsLocalFileValid(partPath, options.SuffixLength, out lineCount))
                        {
                            Interlocked.Increment(ref stats.Invalid);
                            throw new InvalidDataException("Downloaded range failed validation: " + prefix);
                        }

                        string sha = ComputeSha256(partPath);
                        long downloadedLength = new FileInfo(partPath).Length;

                        if (File.Exists(finalPath)) File.Delete(finalPath);
                        File.Move(partPath, finalPath);

                        string etag = response.Headers["ETag"] ?? "";
                        string lastModified = response.Headers["Last-Modified"] ?? "";

                        HibpRangeManifestEntry newEntry = new HibpRangeManifestEntry {
                            Prefix = prefix,
                            Mode = options.Mode,
                            ETag = etag,
                            LastModified = lastModified,
                            Length = downloadedLength,
                            Sha256 = sha,
                            LineCount = lineCount,
                            DownloadedUtc = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture),
                            Status = useConditional ? "updated-or-refreshed" : "downloaded"
                        };

                        manifest[prefix] = newEntry;
                        Interlocked.Increment(ref stats.Downloaded);
                        if (useConditional) Interlocked.Increment(ref stats.Updated);
                        return;
                    }

                    throw new WebException("Unexpected HTTP status: " + ((int)response.StatusCode).ToString(CultureInfo.InvariantCulture));
                }
            }
            catch (WebException wex)
            {
                HttpWebResponse errorResponse = wex.Response as HttpWebResponse;
                if (errorResponse != null && (int)errorResponse.StatusCode == 304)
                {
                    Interlocked.Increment(ref stats.Unchanged);
                    if (entry != null)
                    {
                        entry.Status = "not-modified";
                        manifest[prefix] = entry;
                    }
                    errorResponse.Close();
                    return;
                }

                if (attempt >= options.Retries)
                    throw;

                SleepBeforeRetry(attempt);
            }
            catch
            {
                if (attempt >= options.Retries)
                    throw;

                SleepBeforeRetry(attempt);
            }
        }
    }

    private static void VerifyLocalRange(string prefix, HibpDownloaderOptions options, ConcurrentDictionary<string, HibpRangeManifestEntry> manifest, HibpDownloaderStats stats)
    {
        string finalPath = Path.Combine(options.CacheDirectory, prefix + ".txt");
        if (!File.Exists(finalPath))
            throw new FileNotFoundException("Missing range file: " + finalPath);

        long lineCount = 0;
        if (!IsLocalFileValid(finalPath, options.SuffixLength, out lineCount))
        {
            Interlocked.Increment(ref stats.Invalid);
            throw new InvalidDataException("Invalid range file: " + finalPath);
        }

        string sha = ComputeSha256(finalPath);
        FileInfo fi = new FileInfo(finalPath);
        HibpRangeManifestEntry entry;
        if (!manifest.TryGetValue(prefix, out entry))
        {
            entry = new HibpRangeManifestEntry {
                Prefix = prefix,
                Mode = options.Mode,
                ETag = "",
                LastModified = "",
                DownloadedUtc = "",
                Status = "verified-no-etag"
            };
        }

        entry.Length = fi.Length;
        entry.LineCount = lineCount;
        entry.Sha256 = sha;
        entry.Status = "verified";
        manifest[prefix] = entry;
        Interlocked.Increment(ref stats.Verified);
    }

    private static HttpWebRequest CreateRequest(string prefix, HibpDownloaderOptions options)
    {
        string uri = "https://api.pwnedpasswords.com/range/" + prefix + options.RangeQuerySuffix;
        HttpWebRequest request = (HttpWebRequest)WebRequest.Create(uri);
        request.Method = "GET";
        request.UserAgent = options.UserAgent;
        request.Timeout = options.TimeoutSeconds * 1000;
        request.ReadWriteTimeout = options.TimeoutSeconds * 1000;
        request.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
        request.Headers["Accept-Encoding"] = "gzip, deflate";
        request.Accept = "text/plain";
        return request;
    }

    private static void SleepBeforeRetry(int attempt)
    {
        int seconds = Math.Min(2 * attempt, 15);
        Thread.Sleep(TimeSpan.FromSeconds(seconds));
    }

    private static bool IsLocalFileValid(string path, int suffixLength, out long lineCount)
    {
        lineCount = 0;
        return IsLocalFileValid(path, suffixLength, (long?)null, out lineCount);
    }

    private static bool IsLocalFileValid(string path, int suffixLength, long? unused)
    {
        long lineCount;
        return IsLocalFileValid(path, suffixLength, unused, out lineCount);
    }

    private static bool IsLocalFileValid(string path, int suffixLength, long? unused, out long lineCount)
    {
        lineCount = 0;
        if (!File.Exists(path)) return false;

        FileInfo fi = new FileInfo(path);
        if (fi.Length <= 0) return false;

        Regex regex = new Regex("^[0-9A-F]{" + suffixLength.ToString(CultureInfo.InvariantCulture) + "}:[0-9]+$", RegexOptions.Compiled);

        using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1024 * 1024))
        using (StreamReader reader = new StreamReader(fs, Encoding.ASCII, false))
        {
            string line;
            while ((line = reader.ReadLine()) != null)
            {
                if (line.Length == 0) continue;
                if (!regex.IsMatch(line)) return false;
                lineCount++;
            }
        }

        return lineCount > 0;
    }

    private static string ComputeSha256(string path)
    {
        using (SHA256 sha = SHA256.Create())
        using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1024 * 1024))
        {
            byte[] hash = sha.ComputeHash(fs);
            StringBuilder sb = new StringBuilder(hash.Length * 2);
            foreach (byte b in hash)
                sb.Append(b.ToString("x2", CultureInfo.InvariantCulture));
            return sb.ToString();
        }
    }

    private static ConcurrentDictionary<string, HibpRangeManifestEntry> LoadManifest(string manifestPath, string mode)
    {
        ConcurrentDictionary<string, HibpRangeManifestEntry> result = new ConcurrentDictionary<string, HibpRangeManifestEntry>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(manifestPath))
            return result;

        string[] lines = File.ReadAllLines(manifestPath);
        foreach (string line in lines)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            if (line.StartsWith("Prefix\t", StringComparison.OrdinalIgnoreCase)) continue;

            HibpRangeManifestEntry entry = HibpRangeManifestEntry.FromTsv(line);
            if (entry == null) continue;
            if (!string.Equals(entry.Mode, mode, StringComparison.OrdinalIgnoreCase)) continue;
            if (!string.IsNullOrWhiteSpace(entry.Prefix))
                result[entry.Prefix] = entry;
        }

        return result;
    }

    private static void SaveManifest(string manifestPath, ConcurrentDictionary<string, HibpRangeManifestEntry> manifest)
    {
        string dir = Path.GetDirectoryName(manifestPath);
        if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);

        string part = manifestPath + ".part";
        List<string> keys = new List<string>(manifest.Keys);
        keys.Sort(StringComparer.OrdinalIgnoreCase);

        using (FileStream fs = new FileStream(part, FileMode.Create, FileAccess.Write, FileShare.None, 1024 * 1024))
        using (StreamWriter writer = new StreamWriter(fs, Encoding.UTF8))
        {
            writer.WriteLine("Prefix\tMode\tETag\tLastModified\tLength\tSha256\tLineCount\tDownloadedUtc\tStatus");
            foreach (string key in keys)
            {
                HibpRangeManifestEntry entry;
                if (manifest.TryGetValue(key, out entry))
                    writer.WriteLine(entry.ToTsv());
            }
        }

        if (File.Exists(manifestPath)) File.Delete(manifestPath);
        File.Move(part, manifestPath);
    }
}
}
"@

Write-Host "Compiling helper code..." -ForegroundColor Cyan
if (-not ("HibpPwDownloaderV28.HibpDownloader" -as [type])) {
    Add-Type -TypeDefinition $source -Language CSharp
}
else {
    Write-Host "Helper code already loaded in this PowerShell session; reusing existing v2.7 helper types." -ForegroundColor DarkGray
}

function ConvertTo-HibpPrefix {
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Value
    )

    $normalized = $Value.Trim().ToUpperInvariant()

    # Windows PowerShell argument parsing treats unquoted leading-zero values such as
    # 00000 and 00001 as numeric values 0 and 1 before they reach the script.
    # Accept numeric-looking shortened input and left-pad it back to a 5-character range prefix.
    if ($normalized -match '^[0-9A-F]{1,4}$') {
        $normalized = $normalized.PadLeft(5, '0')
    }

    if ($normalized -notmatch '^[0-9A-F]{5}$') {
        throw "Invalid prefix '$Value'. Prefixes must be exactly 5 hexadecimal characters after normalization. Examples: -Prefix '00000','00001','ABCDE','FFFFF' or -Prefix '00000-000FF'."
    }

    return $normalized
}

function Expand-HibpPrefixToken {
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Value,

        [Parameter(Mandatory = $true)]
        [object]$OutputList
    )

    $token = $Value.Trim()
    if ([string]::IsNullOrWhiteSpace($token)) {
        return
    }

    # Support either PowerShell arrays or a single quoted comma-separated string.
    if ($token.IndexOf(',') -ge 0) {
        foreach ($part in $token.Split(',')) {
            Expand-HibpPrefixToken -Value $part -OutputList $OutputList
        }
        return
    }

    # Support inclusive hexadecimal ranges, for example: 00000-000FF.
    # Short forms like 0-FF also work and normalize to 00000-000FF.
    if ($token -match '^(.+)-(.+)$') {
        $startPrefix = ConvertTo-HibpPrefix -Value $Matches[1]
        $endPrefix = ConvertTo-HibpPrefix -Value $Matches[2]
        $startValue = [Convert]::ToInt32($startPrefix, 16)
        $endValue = [Convert]::ToInt32($endPrefix, 16)

        if ($endValue -lt $startValue) {
            throw "Invalid prefix range '$Value'. Range end must be greater than or equal to range start."
        }

        for ($i = $startValue; $i -le $endValue; $i++) {
            $OutputList.Add($i.ToString('X5')) | Out-Null
        }
        return
    }

    $OutputList.Add((ConvertTo-HibpPrefix -Value $token)) | Out-Null
}

if ($Prefix -and $Prefix.Count -gt 0) {
    $prefixList = New-Object 'System.Collections.Generic.List[string]'
    foreach ($p in $Prefix) {
        Expand-HibpPrefixToken -Value $p -OutputList $prefixList
    }

    # De-duplicate while preserving first-seen order.
    $seen = @{}
    $Prefixes = @()
    foreach ($p in $prefixList) {
        if (-not $seen.ContainsKey($p)) {
            $seen[$p] = $true
            $Prefixes += $p
        }
    }
}
else {
    $Prefixes = [HibpPwDownloaderV28.HibpDownloader]::GeneratePrefixes()
}


Write-Host "HIBP Pwned Passwords Downloader - PowerShell Edition" -ForegroundColor Green
Write-Host "Mode:                  $($Mode.ToUpperInvariant())"
if ($Single -and -not $RebuildExport) {
    Write-Host "Storage mode:          Single monolithic file"
    Write-Host "Export path:           $ExportPath"
    Write-Host "Update available:      False"
}
else {
    Write-Host "Storage mode:          Directory/range cache"
    Write-Host "Range cache:           $CacheDirectory"
    Write-Host "Manifest:              $ManifestPath"
    Write-Host "Update available:      True"
    if ($Single -and $RebuildExport) {
        Write-Host "Export path:           $ExportPath"
    }
}
Write-Host "Prefix count:          $($Prefixes.Count)"
Write-Host "Parallelism:           $Parallelism"
Write-Host "Request timeout:       $RequestTimeoutSeconds seconds"
Write-Host "Retries:               $Retries"
Write-Host "Update mode:           $Update"
Write-Host "Verify only:           $VerifyOnly"
Write-Host "Single-file mode:      $Single"
Write-Host ""

if ($Single -and -not $RebuildExport -and (Test-Path $ExportPath) -and -not $Overwrite) {
    throw "Output file '$ExportPath' already exists. Use -Overwrite to replace it. Single-file mode does not support -Update."
}

$options = New-Object HibpPwDownloaderV28.HibpDownloaderOptions
if ($NeedsRangeCache) {
    $options.CacheDirectory = (Resolve-Path $CacheDirectory).Path
}
else {
    $options.CacheDirectory = $null
}
$options.ManifestPath = $ManifestPath
$options.Mode = $Mode
$options.IsNtlm = [bool]$Ntlm
$options.Update = [bool]$Update
$options.VerifyOnly = [bool]$VerifyOnly
$options.Overwrite = [bool]$Overwrite
$options.Parallelism = $Parallelism
$options.TimeoutSeconds = $RequestTimeoutSeconds
$options.Retries = $Retries
$options.SuffixLength = $SuffixLength
$options.RangeQuerySuffix = $RangeQuerySuffix
$options.UserAgent = $UserAgent
$options.Prefixes = [string[]]$Prefixes

$sw = [System.Diagnostics.Stopwatch]::StartNew()

try {
    if ($Single -and -not $RebuildExport) {
        $stats = [HibpPwDownloaderV28.HibpDownloader]::RunSingleExport($options, $ExportPath, [bool]$Overwrite)
        if (-not (Test-Path -LiteralPath $ExportPath)) {
            throw "Single-file mode reported completion, but the expected output file was not found: $ExportPath"
        }
    }
    elseif ($RebuildExport) {
        $stats = $null
    }
    else {
        $stats = [HibpPwDownloaderV28.HibpDownloader]::Run($options)
    }

    $sw.Stop()

    if ($null -ne $stats) {
        Write-Host ""
        if ($Single -and -not $RebuildExport) {
            Write-Host "Single-file download complete." -ForegroundColor Green
        }
        else {
            Write-Host "Range operation complete." -ForegroundColor Green
        }
        Write-Host ("Checked:          {0:N0}" -f $stats.Checked)
        Write-Host ("Downloaded:       {0:N0}" -f $stats.Downloaded)
        Write-Host ("Updated:          {0:N0}" -f $stats.Updated)
        Write-Host ("Unchanged 304:    {0:N0}" -f $stats.Unchanged)
        Write-Host ("Skipped existing: {0:N0}" -f $stats.SkippedExisting)
        Write-Host ("Verified:         {0:N0}" -f $stats.Verified)
        Write-Host ("Invalid:          {0:N0}" -f $stats.Invalid)
        Write-Host ("Failed:           {0:N0}" -f $stats.Failed)
        Write-Host ("Bytes downloaded: {0:N0}" -f $stats.BytesDownloaded)
        Write-Host ("Elapsed:          {0}" -f $sw.Elapsed)

        if ($stats.Failed -gt 0) {
            if ($NeedsRangeCache) {
                $failureLog = Join-Path $ManifestDirectory ("{0}-failures-{1}.log" -f $Mode, (Get-Date -Format "yyyyMMdd-HHmmss"))
            }
            else {
                $failureLog = "{0}.failures-{1}.log" -f $OutputFile, (Get-Date -Format "yyyyMMdd-HHmmss")
            }
            $stats.FailureDetails | Sort-Object | Set-Content -Path $failureLog -Encoding UTF8
            Write-Warning "Some ranges failed. Failure log: $failureLog"

            if (-not $ContinueOnError) {
                throw "One or more ranges failed. Use -ContinueOnError to allow completion despite failures."
            }
        }
    }

    if ($Single -and $RebuildExport) {
        Write-Host ""
        Write-Host "Building single-file export from existing range cache..." -ForegroundColor Cyan
        $exportSw = [System.Diagnostics.Stopwatch]::StartNew()
        [HibpPwDownloaderV28.HibpDownloader]::BuildExport((Resolve-Path $CacheDirectory).Path, $ExportPath, [bool]$Ntlm, [bool]$Overwrite, [string[]]$Prefixes)
        $exportSw.Stop()
        Write-Host "Export complete: $ExportPath" -ForegroundColor Green
        Write-Host ("Export elapsed: {0}" -f $exportSw.Elapsed)
    }
    elseif ((-not $Single) -and $Update) {
        Write-Host ""
        Write-Host "Directory/range update completed. No single-file export was built." -ForegroundColor Green
    }

    Write-Host ""
    Write-Host "Done." -ForegroundColor Green
    exit 0
}
catch {
    Write-Error $_
    exit 1
}
