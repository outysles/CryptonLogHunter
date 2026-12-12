using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace Crypton.LogHunter.Core;

/// <summary>Kapsam kontrolü için motorun topladığı istatistikler.</summary>
public sealed class CoverageContext
{
    public required IReadOnlyDictionary<string, ChannelStatus> Channels { get; init; }
    public required IReadOnlyDictionary<(string, int), long> Counts { get; init; }
    public long CommandLinePopulated { get; init; }

    public bool Has(string channel) =>
        Channels.TryGetValue(channel, out var s) && s.State == ChannelState.Var;

    public long Count(string channel, int id) => Counts.TryGetValue((channel.ToLowerInvariant(), id), out var c) ? c : 0;
}

/// <summary>Toplu kurallar için olay tamponu (kanal + olay kimliğine göre, zaman sıralı).</summary>
public sealed class EventBuffer
{
    private readonly Dictionary<(string, int), List<LogEvent>> _map = [];
    private readonly HashSet<(string, int)> _sorted = [];
    public DateTime MinUtc { get; private set; } = DateTime.MaxValue;
    public DateTime MaxUtc { get; private set; } = DateTime.MinValue;

    public void Add(LogEvent e)
    {
        var k = (e.Channel.ToLowerInvariant(), e.EventId);
        if (!_map.TryGetValue(k, out var l)) _map[k] = l = [];
        l.Add(e);
        _sorted.Remove(k);
    }

    public void Observe(DateTime t)
    {
        if (t == default) return;
        if (t < MinUtc) MinUtc = t;
        if (t > MaxUtc) MaxUtc = t;
    }

    public IReadOnlyList<LogEvent> Get(string channel, int id)
    {
        var k = (channel.ToLowerInvariant(), id);
        if (!_map.TryGetValue(k, out var l)) return [];
        if (_sorted.Add(k)) l.Sort((a, b) => a.TimeUtc.CompareTo(b.TimeUtc));
        return l;
    }

    public int CountFor(string channel, int id) => _map.TryGetValue((channel.ToLowerInvariant(), id), out var l) ? l.Count : 0;
}

public sealed class DetectionContext
{
    public required DetectionSettings Settings { get; init; }
    public required KeywordMatcher Keywords { get; init; }
}

public sealed class Rule
{
    public required string Id { get; init; }
    public required string Title { get; init; }
    public required Severity Severity { get; init; }
    public required string Mitre { get; init; }
    public required string Rationale { get; init; }
    public required (string Channel, int EventId)[] Keys { get; init; }
    /// <summary>Kuralın çalışması için gereken günlük/denetim ayarı (kapsam dışı uyarısında gösterilir).</summary>
    public string Requirement { get; init; } = "";
    public Func<LogEvent, DetectionContext, Hit?>? Match { get; init; }
    public Func<EventBuffer, DetectionContext, IEnumerable<(LogEvent Event, Hit Hit)>>? Aggregate { get; init; }
    /// <summary>Kanal mevcut olsa bile kuralın çalışamayacağını gösteren ek kontrol (null = sorun yok).</summary>
    public Func<CoverageContext, string?>? CoverageCheck { get; init; }

    public string KeysText => string.Join(", ", Keys.GroupBy(k => k.Channel).Select(g => $"{Channels.Short(g.Key)}: {string.Join("/", g.Select(x => x.EventId))}"));
    public string SeverityText => Severity.Tr();
}

/// <summary>Kelime sınırlarına saygılı, düzenlenebilir anahtar kelime eşleştirici.</summary>
public sealed class KeywordMatcher
{
    private readonly List<(string Word, Regex Rx, bool Strong)> _items = [];

    public KeywordMatcher(IEnumerable<string> strong, IEnumerable<string> normal)
    {
        foreach (var w in strong.Select(x => x.Trim()).Where(x => x.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase)) _items.Add((w, Build(w), true));
        foreach (var w in normal.Select(x => x.Trim()).Where(x => x.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase)) _items.Add((w, Build(w), false));
    }

    private static Regex Build(string word) =>
        new(@"(?<![\w-])" + Regex.Escape(word).Replace(@"\ ", @"\s+") + @"(?![\w-])",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>Eş anlamlılar (IEX = Invoke-Expression vb.) tek kelime sayılır; şiddet hesabı şişmez.</summary>
    private static readonly Dictionary<string, string> Family = new(StringComparer.OrdinalIgnoreCase)
    {
        ["IEX"] = "Invoke-Expression",
        ["DownloadFile"] = "DownloadString",
        ["DownloadData"] = "DownloadString",
        ["-WindowStyle Hidden"] = "-w hidden",
    };

    public (List<string> Strong, List<string> Normal) Find(string text)
    {
        var s = new List<string>(); var n = new List<string>();
        if (string.IsNullOrEmpty(text)) return (s, n);
        var families = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (w, rx, strong) in _items)
        {
            bool hit;
            try { hit = rx.IsMatch(text); } catch (RegexMatchTimeoutException) { hit = false; }
            if (!hit) continue;
            if (strong) s.Add(w);
            else if (families.Add(Family.GetValueOrDefault(w, w))) n.Add(w);
        }
        return (s, n);
    }
}

public static class NetUtil
{
    public static string Clean(string ip)
    {
        ip = (ip ?? "").Trim();
        if (ip.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase)) ip = ip[7..];
        return ip is "-" ? "" : ip;
    }

    public static bool IsLocal(string ip)
    {
        ip = Clean(ip);
        return ip.Length == 0 || ip is "127.0.0.1" or "::1" or "0.0.0.0" or "::" or "LOCAL";
    }

    /// <summary>Ayrıştırılabilen ve özel/yerel aralıkta olmayan (internete ait) adres mi?</summary>
    public static bool IsPublic(string ip)
    {
        ip = Clean(ip);
        if (!IPAddress.TryParse(ip, out var a)) return false;
        if (IPAddress.IsLoopback(a)) return false;
        if (a.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = a.GetAddressBytes();
            if (b[0] == 10 || b[0] == 0 || b[0] == 127) return false;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return false;
            if (b[0] == 192 && b[1] == 168) return false;
            if (b[0] == 169 && b[1] == 254) return false;
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return false;
            if (b[0] >= 224) return false;
            return true;
        }
        if (a.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (a.IsIPv6LinkLocal || a.IsIPv6SiteLocal || a.IsIPv6Multicast) return false;
            var b = a.GetAddressBytes();
            if ((b[0] & 0xFE) == 0xFC) return false;
            return !a.Equals(IPAddress.IPv6Any);
        }
        return false;
    }
}
