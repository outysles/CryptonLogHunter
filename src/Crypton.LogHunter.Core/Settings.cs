using System.Text.Json;
using System.Text.RegularExpressions;

namespace Crypton.LogHunter.Core;

/// <summary>Bilinen-zararsız istisnalar. '*' joker karakteri desteklenir; büyük/küçük harf duyarsız.</summary>
public sealed class Allowlist
{
    public List<string> Accounts { get; set; } = [];
    public List<string> Hosts { get; set; } = [];
    public List<string> Paths { get; set; } = [];
    public List<string> Ips { get; set; } = [];
    public List<string> Signers { get; set; } = [];

    public bool IsAllowed(RuleMatch m)
    {
        if (AnyAccount(m.Account)) return true;
        if (Any(Hosts, m.Host) || Any(Hosts, ShortHost(m.Host))) return true;
        if (Any(Ips, m.SourceIp)) return true;
        if (Paths.Count > 0)
        {
            foreach (var p in new[] { m.Path, m.Event["Image"], m.Event["NewProcessName"], m.Event["ImagePath"], m.Event["ServiceFileName"], m.Event["Path"] })
                if (p.Length > 0 && Paths.Any(a => a.Length > 0 && (a.Contains('*') ? Glob(a).IsMatch(p) : p.Contains(a, StringComparison.OrdinalIgnoreCase))))
                    return true;
        }
        if (Signers.Count > 0)
        {
            foreach (var s in new[] { m.Event["Signature"], m.Event["Signer"], m.Event["Company"] })
                if (Any(Signers, s)) return true;
        }
        return false;
    }

    private bool AnyAccount(string account)
    {
        if (account.Length == 0) return false;
        if (Any(Accounts, account)) return true;
        var i = account.LastIndexOf('\\');
        if (i >= 0 && Any(Accounts, account[(i + 1)..])) return true;
        var at = account.IndexOf('@');
        return at > 0 && Any(Accounts, account[..at]);
    }

    private static string ShortHost(string h) { var i = h.IndexOf('.'); return i > 0 ? h[..i] : h; }

    private static bool Any(List<string> list, string value) =>
        value.Length > 0 && list.Any(a => a.Length > 0 && (a.Contains('*') ? Glob(a).IsMatch(value) : string.Equals(a.Trim(), value, StringComparison.OrdinalIgnoreCase)));

    private static Regex Glob(string pattern) =>
        new("^" + Regex.Escape(pattern.Trim()).Replace("\\*", ".*") + "$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));
}

public sealed class DetectionSettings
{
    public int BruteForceCount { get; set; } = 15;
    public int BruteForceMinutes { get; set; } = 5;
    public int SprayAccounts { get; set; } = 8;
    public int SprayMinutes { get; set; } = 30;
    public int KerberoastServices { get; set; } = 3;
    public int LateralHosts { get; set; } = 3;
    public int LateralMinutes { get; set; } = 60;
    public int CorrelationMinutes { get; set; } = 720;

    /// <summary>Tek başına yüksek önemli sayılan PowerShell anahtar kelimeleri.</summary>
    public List<string> StrongKeywords { get; set; } =
    [
        "Invoke-Mimikatz", "sekurlsa", "lsadump", "Invoke-Kerberoast", "Rubeus", "SharpHound", "Invoke-BloodHound",
        "AmsiUtils", "amsiInitFailed", "Invoke-Shellcode", "Invoke-ReflectivePEInjection", "PowerSploit", "Get-GPPPassword",
        "Invoke-TheHash", "Invoke-SMBExec", "Invoke-WMIExec", "Out-Minidump",
    ];

    /// <summary>Birlikte görüldüğünde anlam kazanan anahtar kelimeler (1 = Düşük, 2 = Orta, 3+ = Yüksek).</summary>
    public List<string> Keywords { get; set; } =
    [
        "EncodedCommand", "DownloadString", "DownloadFile", "DownloadData", "IEX", "Invoke-Expression", "FromBase64String",
        "Net.WebClient", "-nop", "-w hidden", "-WindowStyle Hidden", "VirtualAlloc", "Reflection.Assembly",
        "Add-MpPreference", "Set-MpPreference", "DisableRealtimeMonitoring", "Start-BitsTransfer", "System.IO.Compression.GzipStream",
    ];

    public List<string> DisabledRules { get; set; } = [];
    public Allowlist Allowlist { get; set; } = new();

    public DetectionSettings Clone() => JsonSerializer.Deserialize<DetectionSettings>(JsonSerializer.Serialize(this))!;
}

/// <summary>Ayarlar yalnızca bu bilgisayarda (%LOCALAPPDATA%\CryptonLogHunter) JSON olarak tutulur. Telemetri yoktur.</summary>
public sealed class SettingsStore
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };
    public string DataDir { get; }
    public string SettingsPath => Path.Combine(DataDir, "settings.json");

    public SettingsStore(string? dataDir = null)
    {
        DataDir = dataDir
            ?? Environment.GetEnvironmentVariable("CRYPTON_LH_DATA_DIR")
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CryptonLogHunter");
    }

    public DetectionSettings Load()
    {
        try
        {
            if (File.Exists(SettingsPath))
                return JsonSerializer.Deserialize<DetectionSettings>(File.ReadAllText(SettingsPath), Json) ?? new();
        }
        catch (JsonException) { }
        return new DetectionSettings();
    }

    public void Save(DetectionSettings s)
    {
        Directory.CreateDirectory(DataDir);
        var tmp = SettingsPath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(s, Json));
        File.Move(tmp, SettingsPath, true);
    }
}
