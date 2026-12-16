namespace Crypton.LogHunter.Core;

public enum Severity { Bilgi = 0, Dusuk = 1, Orta = 2, Yuksek = 3, Kritik = 4 }

public static class SeverityExtensions
{
    public static string Tr(this Severity s) => s switch
    {
        Severity.Kritik => "Kritik",
        Severity.Yuksek => "Yüksek",
        Severity.Orta => "Orta",
        Severity.Dusuk => "Düşük",
        _ => "Bilgi",
    };

    public static Severity Bump(this Severity s) => s >= Severity.Kritik ? Severity.Kritik : s + 1;
}

/// <summary>Kullanıcıya gösterilecek Türkçe hata (yığın izi olmadan).</summary>
public sealed class UserException(string message) : Exception(message);

public static class Channels
{
    public const string Security = "Security";
    public const string System = "System";
    public const string Sysmon = "Microsoft-Windows-Sysmon/Operational";
    public const string PowerShell = "Microsoft-Windows-PowerShell/Operational";
    public const string TaskScheduler = "Microsoft-Windows-TaskScheduler/Operational";
    public const string WinRM = "Microsoft-Windows-WinRM/Operational";
    public const string Defender = "Microsoft-Windows-Windows Defender/Operational";
    public const string RdpRcm = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational";
    public const string RdpLsm = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";

    public static readonly string[] All = [Security, System, Sysmon, PowerShell, TaskScheduler, WinRM, Defender, RdpRcm, RdpLsm];

    public static string Short(string channel) => channel switch
    {
        Sysmon => "Sysmon",
        PowerShell => "PowerShell",
        TaskScheduler => "Görev Zamanlayıcı",
        WinRM => "WinRM",
        Defender => "Defender",
        RdpRcm => "RDP bağlantıları",
        RdpLsm => "RDP oturumları",
        _ => channel,
    };
}

/// <summary>Bir olay kaydının ayrıştırılmış, kaynaktan bağımsız hâli. Testlerde doğrudan oluşturulabilir.</summary>
public sealed class LogEvent
{
    public string Channel { get; init; } = "";
    public string Provider { get; init; } = "";
    public int EventId { get; init; }
    public DateTime TimeUtc { get; init; }
    public string Computer { get; init; } = "";
    public long RecordId { get; init; }
    public string? Xml { get; set; }
    public Dictionary<string, string> Data { get; init; } = new(StringComparer.OrdinalIgnoreCase);

    public string this[string key] => Data.TryGetValue(key, out var v) ? v ?? "" : "";
}

/// <summary>Bir kuralın tek olay için ürettiği isabet; motor kural/olay/host alanlarını doldurur.</summary>
public sealed record Hit(string Account = "", string SourceIp = "", string Detail = "", Severity? Severity = null, string Path = "", string? Host = null);

public sealed class RuleMatch
{
    public required Rule Rule { get; init; }
    public required LogEvent Event { get; init; }
    public string Account { get; init; } = "";
    public string Host { get; init; } = "";
    public string SourceIp { get; init; } = "";
    public string Path { get; init; } = "";
    public string Detail { get; init; } = "";
    public Severity Severity { get; init; }
}

public sealed class Finding
{
    public required string RuleId { get; init; }
    public required string Title { get; init; }
    public required string Mitre { get; init; }
    public required string Rationale { get; init; }
    public string Guidance { get; init; } = "";
    public Severity Severity { get; set; }
    public string Account { get; init; } = "";
    public string Host { get; init; } = "";
    public string SourceIp { get; init; } = "";
    public DateTime FirstUtc { get; set; }
    public DateTime LastUtc { get; set; }
    public int Count { get; set; }
    public SortedSet<int> EventIds { get; } = [];
    public List<string> Details { get; } = [];
    public string SampleXml { get; set; } = "";

    public string SeverityText => Severity.Tr();
    public string EventIdsText => string.Join(", ", EventIds);
    public string DetailText => string.Join(" | ", Details);
}

public enum ChannelState { Var, Yok, ErisimYok, Hata }

public sealed record ChannelStatus(string Channel, ChannelState State, string Message = "");

public sealed record CoverageItem(Rule Rule, bool Active, string Message)
{
    public string StatusText => Active ? "Aktif" : "Kapsam dışı";
}
