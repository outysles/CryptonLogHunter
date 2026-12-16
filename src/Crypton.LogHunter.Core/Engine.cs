namespace Crypton.LogHunter.Core;

public sealed class ScanResult
{
    public List<Finding> Findings { get; init; } = [];
    public List<RuleMatch> Matches { get; init; } = [];
    public List<CoverageItem> Coverage { get; init; } = [];
    public Dictionary<string, long> EventsPerChannel { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, ChannelStatus> Channels { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public long EventsRead { get; set; }
    public int Suppressed { get; set; }
    public List<string> Warnings { get; init; } = [];
    public DateTime? FromUtc { get; set; }
    public DateTime ScannedUtc { get; set; } = DateTime.UtcNow;
    public string SourceText { get; set; } = "";

    /// <summary>Varsayılan görünüm: korelasyonlu, Orta ve üstü bulgular. Daha Fazla Bilgi: tüm ham eşleşmeler (Düşük/Bilgi dahil).</summary>
    public List<Finding> Visible(bool noise) => noise
        ? Matches.OrderByDescending(m => m.Severity).ThenBy(m => m.Event.TimeUtc).Select(DetectionEngine.ToFinding).ToList()
        : Findings.Where(f => f.Severity >= Severity.Orta).ToList();

    public int HighCount => Findings.Count(f => f.Severity >= Severity.Yuksek);
}

public sealed class DetectionEngine
{
    /// <summary>Toplu kural tamponunda XML'i saklanan olay sınırı (bellek koruması).</summary>
    public const int XmlKeepPerKey = 2000;
    public const int MaxBufferedEvents = 1_500_000;

    private readonly DetectionSettings _settings;
    private readonly List<Rule> _rules;
    private readonly DetectionContext _ctx;

    public DetectionEngine(DetectionSettings settings, IEnumerable<Rule>? rules = null)
    {
        _settings = settings;
        _rules = (rules ?? RuleCatalog.All).Where(r => !settings.DisabledRules.Contains(r.Id, StringComparer.OrdinalIgnoreCase)).ToList();
        _ctx = new DetectionContext { Settings = settings, Keywords = new KeywordMatcher(settings.StrongKeywords, settings.Keywords) };
    }

    public IReadOnlyList<Rule> Rules => _rules;

    /// <summary>Kuralların ihtiyaç duyduğu kanal → olay kimlikleri.</summary>
    public static Dictionary<string, SortedSet<int>> RequiredIds(IEnumerable<Rule> rules)
    {
        var d = new Dictionary<string, SortedSet<int>>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in rules)
            foreach (var (ch, id) in r.Keys)
            {
                if (!d.TryGetValue(ch, out var s)) d[ch] = s = [];
                s.Add(id);
            }
        return d;
    }

    public ScanResult Run(IEnumerable<LogEvent> events, IReadOnlyDictionary<string, ChannelStatus> channels,
        IProgress<long>? progress = null, CancellationToken ct = default)
    {
        var single = new Dictionary<(string, int), List<Rule>>();
        var aggKeys = new HashSet<(string, int)>();
        foreach (var r in _rules)
            foreach (var (ch, id) in r.Keys)
            {
                var k = (ch.ToLowerInvariant(), id);
                if (r.Match != null) { if (!single.TryGetValue(k, out var l)) single[k] = l = []; l.Add(r); }
                if (r.Aggregate != null) aggKeys.Add(k);
            }

        var result = new ScanResult();
        var counts = new Dictionary<(string, int), long>();
        var buffer = new EventBuffer();
        var raw = new List<RuleMatch>();
        long cmdLines = 0, buffered = 0;
        var keptXml = new Dictionary<(string, int), int>();
        bool overflow = false;

        foreach (var e in events)
        {
            ct.ThrowIfCancellationRequested();
            result.EventsRead++;
            if ((result.EventsRead & 0x3FF) == 0) progress?.Report(result.EventsRead);
            var k = (e.Channel.ToLowerInvariant(), e.EventId);
            counts[k] = counts.GetValueOrDefault(k) + 1;
            result.EventsPerChannel[e.Channel] = result.EventsPerChannel.GetValueOrDefault(e.Channel) + 1;
            buffer.Observe(e.TimeUtc);
            if (e.EventId == 4688 && e["CommandLine"].Length > 0) cmdLines++;

            if (single.TryGetValue(k, out var rules))
                foreach (var r in rules)
                {
                    Hit? h;
                    try { h = r.Match!(e, _ctx); } catch (Exception ex) when (ex is not OperationCanceledException) { h = null; }
                    if (h != null) raw.Add(Make(r, e, h));
                }

            if (aggKeys.Contains(k))
            {
                if (buffered >= MaxBufferedEvents) { overflow = true; continue; }
                var n = keptXml.GetValueOrDefault(k);
                if (n >= XmlKeepPerKey) e.Xml = null; else keptXml[k] = n + 1;
                buffer.Add(e);
                buffered++;
            }
        }
        progress?.Report(result.EventsRead);
        if (overflow) result.Warnings.Add($"Korelasyon tamponu {MaxBufferedEvents:N0} olayla sınırlandı; zaman aralığını daraltın.");

        foreach (var r in _rules.Where(r => r.Aggregate != null))
        {
            ct.ThrowIfCancellationRequested();
            foreach (var (e, h) in r.Aggregate!(buffer, _ctx)) raw.Add(Make(r, e, h));
        }

        foreach (var m in raw)
        {
            if (_settings.Allowlist.IsAllowed(m)) result.Suppressed++;
            else result.Matches.Add(m);
        }

        result.Findings.AddRange(Correlate(result.Matches, TimeSpan.FromMinutes(Math.Max(1, _settings.CorrelationMinutes))));
        foreach (var kv in channels) result.Channels[kv.Key] = kv.Value;
        result.Coverage.AddRange(Coverage(_rules, new CoverageContext { Channels = result.Channels, Counts = counts, CommandLinePopulated = cmdLines }));
        return result;
    }

    private static RuleMatch Make(Rule r, LogEvent e, Hit h) => new()
    {
        Rule = r, Event = e, Account = h.Account ?? "", SourceIp = h.SourceIp ?? "", Detail = h.Detail ?? "", Path = h.Path ?? "",
        Host = h.Host ?? e.Computer, Severity = h.Severity ?? r.Severity,
    };

    /// <summary>Kural + hesap + host + kaynak IP'ye göre gruplar; aradaki boşluk pencereyi aşınca yeni bulgu başlar.</summary>
    public static List<Finding> Correlate(IEnumerable<RuleMatch> matches, TimeSpan window)
    {
        var list = new List<Finding>();
        foreach (var g in matches.GroupBy(m => (m.Rule.Id, m.Severity, m.Account.ToLowerInvariant(), m.Host.ToLowerInvariant(), m.SourceIp.ToLowerInvariant())))
        {
            Finding? cur = null;
            foreach (var m in g.OrderBy(m => m.Event.TimeUtc))
            {
                if (cur == null || m.Event.TimeUtc - cur.LastUtc > window)
                {
                    cur = NewFinding(m);
                    list.Add(cur);
                }
                else
                {
                    cur.Count++;
                    if (m.Event.TimeUtc > cur.LastUtc) cur.LastUtc = m.Event.TimeUtc;
                    if (m.Severity > cur.Severity) { cur.Severity = m.Severity; if (m.Event.Xml != null) cur.SampleXml = m.Event.Xml; }
                    cur.EventIds.Add(m.Event.EventId);
                    if (cur.Details.Count < 5 && m.Detail.Length > 0 && !cur.Details.Contains(m.Detail)) cur.Details.Add(m.Detail);
                    if (cur.SampleXml.Length == 0 && m.Event.Xml != null) cur.SampleXml = m.Event.Xml;
                }
            }
        }
        return list.OrderByDescending(f => f.Severity).ThenByDescending(f => f.LastUtc).ToList();
    }

    internal static Finding ToFinding(RuleMatch m) => NewFinding(m);

    private static Finding NewFinding(RuleMatch m)
    {
        var f = new Finding
        {
            RuleId = m.Rule.Id, Title = m.Rule.Title, Mitre = m.Rule.Mitre, Rationale = m.Rule.Rationale,
            Guidance = RuleGuidance.For(m.Rule.Id), Severity = m.Severity,
            Account = m.Account, Host = m.Host, SourceIp = m.SourceIp, FirstUtc = m.Event.TimeUtc, LastUtc = m.Event.TimeUtc, Count = 1,
            SampleXml = m.Event.Xml ?? "",
        };
        f.EventIds.Add(m.Event.EventId);
        if (m.Detail.Length > 0) f.Details.Add(m.Detail);
        return f;
    }

    public static List<CoverageItem> Coverage(IEnumerable<Rule> rules, CoverageContext c)
    {
        var list = new List<CoverageItem>();
        foreach (var r in rules)
        {
            var chans = r.Keys.Select(k => k.Channel).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (!chans.Any(c.Has))
            {
                var why = string.Join("; ", chans.Select(ch => c.Channels.TryGetValue(ch, out var s)
                    ? $"{Channels.Short(ch)}: {StateText(s)}" : $"{Channels.Short(ch)}: taranmadı"));
                list.Add(new CoverageItem(r, false, $"kapsam dışı: ilgili günlük/denetim kapalı — {why}. Gerekli: {Fallback(r)}"));
                continue;
            }
            string? extra;
            try { extra = r.CoverageCheck?.Invoke(c); } catch { extra = null; }
            list.Add(extra == null
                ? new CoverageItem(r, true, "Aktif")
                : new CoverageItem(r, false, $"kapsam dışı: {extra} Gerekli: {Fallback(r)}"));
        }
        return list;
    }

    private static string Fallback(Rule r) => r.Requirement.Length > 0 ? r.Requirement : "ilgili günlüğün etkin olması.";

    public static string StateText(ChannelStatus s) => s.State switch
    {
        ChannelState.Var => "var",
        ChannelState.Yok => "günlük yok" + (s.Message.Length > 0 ? $" ({s.Message})" : ""),
        ChannelState.ErisimYok => "erişim reddedildi (yönetici olarak çalıştırın)",
        _ => "hata" + (s.Message.Length > 0 ? $": {s.Message}" : ""),
    };
}
