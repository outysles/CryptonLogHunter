using Crypton.LogHunter.Core;

namespace Crypton.LogHunter.Tests;

/// <summary>Sahte (sentetik) olay üretimi; gerçek günlük verisi kullanılmaz.</summary>
internal static class T
{
    public static readonly DateTime Base = new(2026, 11, 1, 8, 0, 0, DateTimeKind.Utc);

    public static LogEvent Ev(string channel, int id, DateTime? time = null, string computer = "WS01.corp.local", string provider = "", params (string K, string V)[] data)
    {
        var e = new LogEvent { Channel = channel, EventId = id, TimeUtc = time ?? Base, Computer = computer, Provider = provider, Xml = $"<Event><System><EventID>{id}</EventID></System></Event>" };
        foreach (var (k, v) in data) e.Data[k] = v;
        return e;
    }

    public static LogEvent Sec(int id, DateTime? time = null, params (string, string)[] data) => Ev(Channels.Security, id, time, data: data);

    public static Dictionary<string, ChannelStatus> AllPresent() =>
        Channels.All.ToDictionary(c => c, c => new ChannelStatus(c, ChannelState.Var), StringComparer.OrdinalIgnoreCase);

    public static ScanResult Run(IEnumerable<LogEvent> events, DetectionSettings? s = null, Dictionary<string, ChannelStatus>? ch = null) =>
        new DetectionEngine(s ?? new DetectionSettings()).Run(events, ch ?? AllPresent());

    public static List<RuleMatch> Hits(string ruleId, IEnumerable<LogEvent> events, DetectionSettings? s = null) =>
        Run(events, s).Matches.Where(m => m.Rule.Id == ruleId).ToList();

    public static RuleMatch? One(string ruleId, params LogEvent[] events) => Hits(ruleId, events).FirstOrDefault();

    public static LogEvent Proc(string cmd, string image = @"C:\Windows\System32\cmd.exe", string parent = @"C:\Windows\explorer.exe") =>
        Sec(4688, null, ("NewProcessName", image), ("CommandLine", cmd), ("ParentProcessName", parent), ("SubjectUserName", "bob"));

    public static LogEvent Logon(DateTime t, string user, string type, string ip, string logonId = "0x1", string computer = "WS01.corp.local") =>
        Ev(Channels.Security, 4624, t, computer, data: [("TargetUserName", user), ("LogonType", type), ("IpAddress", ip), ("TargetLogonId", logonId), ("TargetUserSid", "S-1-5-21-1-2-3-1105")]);

    public static LogEvent Priv(DateTime t, string user, string logonId, string computer = "WS01.corp.local") =>
        Ev(Channels.Security, 4672, t, computer, data: [("SubjectUserName", user), ("SubjectLogonId", logonId), ("SubjectUserSid", "S-1-5-21-1-2-3-1105")]);
}
