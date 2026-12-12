using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Security;

namespace Crypton.LogHunter.Core;

/// <summary>Uzak bilgisayar bağlantı bilgisi. Parola yalnızca bellekte (SecureString) tutulur, diske yazılmaz.</summary>
public sealed class RemoteTarget : IDisposable
{
    public required string Computer { get; init; }
    public string? Domain { get; init; }
    public string? User { get; init; }
    public SecureString? Password { get; init; }
    public void Dispose() => Password?.Dispose();
}

public sealed class ScanRequest
{
    public List<string> EvtxFiles { get; init; } = [];
    public List<string> ChannelList { get; init; } = [.. Channels.All];
    public DateTime? FromUtc { get; init; }
    public DateTime? ToUtc { get; init; }
    public RemoteTarget? Remote { get; init; }

    public string Describe() =>
        EvtxFiles.Count > 0 ? $".evtx: {string.Join(", ", EvtxFiles.Select(Path.GetFileName))}"
        : Remote != null ? $"Uzak: {Remote.Computer}" : $"Yerel: {Environment.MachineName}";
}

/// <summary>Olay günlüklerini salt-okunur ve akış hâlinde okur (EventLogReader + XPath). Hiçbir günlüğü değiştirmez/silmez.</summary>
public static class EventSource
{
    private const int IdsPerQuery = 20;

    public static string BuildXPath(IEnumerable<int> ids, DateTime? fromUtc, DateTime? toUtc)
    {
        var idPart = string.Join(" or ", ids.Select(i => "EventID=" + i.ToString(CultureInfo.InvariantCulture)));
        var conds = new List<string>();
        if (idPart.Length > 0) conds.Add("(" + idPart + ")");
        if (fromUtc != null) conds.Add($"TimeCreated[@SystemTime>='{fromUtc.Value.ToUniversalTime():yyyy-MM-ddTHH:mm:ss.fffZ}']");
        if (toUtc != null) conds.Add($"TimeCreated[@SystemTime<='{toUtc.Value.ToUniversalTime():yyyy-MM-ddTHH:mm:ss.fffZ}']");
        return conds.Count == 0 ? "*" : "*[System[" + string.Join(" and ", conds) + "]]";
    }

    public static IEnumerable<int[]> Chunk(IEnumerable<int> ids) => ids.Distinct().Order().Chunk(IdsPerQuery);

    /// <summary>İsteğe göre olayları akıtır; kanal durumlarını <paramref name="status"/> içine yazar.</summary>
    public static IEnumerable<LogEvent> Read(ScanRequest req, IReadOnlyDictionary<string, SortedSet<int>> required,
        Dictionary<string, ChannelStatus> status, CancellationToken ct = default)
    {
        if (req.EvtxFiles.Count > 0)
        {
            var allIds = required.Values.SelectMany(x => x).Distinct().ToList();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var file in req.EvtxFiles)
            {
                if (!File.Exists(file)) throw new UserException($"Dosya bulunamadı: {file}");
                foreach (var chunk in Chunk(allIds))
                    foreach (var e in Query(file, PathType.FilePath, null, BuildXPath(chunk, req.FromUtc, req.ToUtc), ct))
                    {
                        seen.Add(e.Channel);
                        yield return e;
                    }
            }
            foreach (var ch in required.Keys)
                status[ch] = seen.Contains(ch) ? new ChannelStatus(ch, ChannelState.Var) : new ChannelStatus(ch, ChannelState.Yok, "dosyada bu kanala ait ilgili kayıt yok");
            yield break;
        }

        using var session = CreateSession(req.Remote);
        foreach (var ch in req.ChannelList.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!required.TryGetValue(ch, out var ids)) continue;
            var st = Probe(session, ch);
            status[ch] = st;
            if (st.State != ChannelState.Var) continue;
            foreach (var chunk in Chunk(ids))
            {
                IEnumerator<LogEvent> it;
                try { it = Query(ch, PathType.LogName, session, BuildXPath(chunk, req.FromUtc, req.ToUtc), ct).GetEnumerator(); }
                catch (Exception ex) { status[ch] = Fail(ch, ex); break; }
                using (it)
                {
                    while (true)
                    {
                        bool ok;
                        try { ok = it.MoveNext(); }
                        catch (Exception ex) when (ex is not OperationCanceledException) { status[ch] = Fail(ch, ex); break; }
                        if (!ok) break;
                        yield return it.Current;
                    }
                }
            }
        }
        foreach (var ch in required.Keys)
            status.TryAdd(ch, new ChannelStatus(ch, ChannelState.Yok, "taranacak kanallar arasında seçilmedi"));
    }

    private static ChannelStatus Fail(string ch, Exception ex) => ex switch
    {
        UnauthorizedAccessException => new ChannelStatus(ch, ChannelState.ErisimYok),
        EventLogNotFoundException => new ChannelStatus(ch, ChannelState.Yok),
        _ => new ChannelStatus(ch, ChannelState.Hata, ex.Message),
    };

    private static EventLogSession CreateSession(RemoteTarget? r)
    {
        if (r == null) return new EventLogSession();
        if (string.IsNullOrWhiteSpace(r.User)) return new EventLogSession(r.Computer);
        return new EventLogSession(r.Computer, r.Domain ?? "", r.User, r.Password ?? new SecureString(), SessionAuthentication.Default);
    }

    public static ChannelStatus Probe(EventLogSession session, string channel)
    {
        try
        {
            using var cfg = new EventLogConfiguration(channel, session);
            var info = session.GetLogInformation(channel, PathType.LogName);
            if (!cfg.IsEnabled && (info.RecordCount ?? 0) == 0) return new ChannelStatus(channel, ChannelState.Yok, "günlük devre dışı");
            return new ChannelStatus(channel, ChannelState.Var);
        }
        catch (Exception ex) { return Fail(channel, ex); }
    }

    /// <summary>Yerel makinede kanalların durumunu döndürür (arayüzdeki ön kontrol için).</summary>
    public static List<ChannelStatus> ProbeLocal(IEnumerable<string> channels)
    {
        using var s = new EventLogSession();
        return channels.Select(c => Probe(s, c)).ToList();
    }

    private static IEnumerable<LogEvent> Query(string path, PathType type, EventLogSession? session, string xpath, CancellationToken ct)
    {
        var q = new EventLogQuery(path, type, xpath) { ReverseDirection = false };
        if (session != null) q.Session = session;
        using var reader = new EventLogReader(q);
        int errors = 0;
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            EventRecord? rec;
            try { rec = reader.ReadEvent(); errors = 0; }
            catch (EventLogException) when (++errors < 50) { continue; }
            if (rec == null) yield break;
            LogEvent? e = null;
            using (rec)
            {
                try { e = EventXml.Parse(rec.ToXml()); }
                catch (Exception ex) when (ex is System.Xml.XmlException or FormatException or EventLogException) { }
            }
            if (e != null) yield return e;
        }
    }
}
