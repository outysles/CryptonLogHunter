using System.Globalization;

namespace Crypton.LogHunter.Core;

public static class CliExitCodes
{
    public const int Ok = 0;
    public const int Error = 1;
    public const int HighFindings = 2;
    public const int Usage = 64;
}

public sealed class CliOptions
{
    public bool Help { get; set; }
    public bool Scan { get; set; }
    public List<string> Evtx { get; } = [];
    public List<string> Channels { get; } = [];
    public TimeSpan? Since { get; set; } = TimeSpan.FromDays(7);
    public string? ReportPath { get; set; }
    public bool Noise { get; set; }
    public string? Computer { get; set; }
}

public static class CliParser
{
    public const string Usage = """
        Kullanım:
          CryptonLogHunter.exe --scan [--evtx <dosya.evtx>]... [--channels Security,System,...]
                               [--since 24h|7d|30d|all] [--report <yol.md|.html|.csv>] [--noise] [--computer <ad>]

          --scan       Başsız tarama yapar (arayüz açılmaz).
          --evtx       Yerel günlük yerine .evtx dosyası okur (birden çok kez verilebilir). Varsayılan aralık: tümü.
          --channels   Taranacak kanallar (virgülle). Varsayılan: tüm desteklenen kanallar.
          --since      Zaman aralığı: 90m, 24h, 7d, 30d veya all. Varsayılan (yerel): 7d.
          --report     Rapor dosyası; biçim uzantıdan belirlenir.
          --noise      Gürültü modu: ham eşleşmeleri (Düşük/Bilgi dahil) rapora yazar.
          --computer   Uzak bilgisayar (geçerli Windows oturumunun kimliğiyle; parola komut satırından alınmaz).

        Çıkış kodu: 0 = yüksek önemli bulgu yok, 2 = Kritik/Yüksek bulgu var, 1 = hata, 64 = hatalı kullanım.
        """;

    public static CliOptions Parse(string[] args)
    {
        var o = new CliOptions();
        bool sinceGiven = false;
        for (int i = 0; i < args.Length; i++)
        {
            var a = args[i];
            string Next() => i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal)
                ? args[++i] : throw new UserException($"'{a}' için değer eksik.");
            switch (a.ToLowerInvariant())
            {
                case "--help" or "-h" or "/?": o.Help = true; break;
                case "--scan": o.Scan = true; break;
                case "--evtx": o.Evtx.Add(Next()); break;
                case "--channels":
                    o.Channels.AddRange(Next().Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(ResolveChannel));
                    break;
                case "--since": o.Since = ParseSince(Next()); sinceGiven = true; break;
                case "--report": o.ReportPath = Next(); break;
                case "--noise": o.Noise = true; break;
                case "--computer": o.Computer = Next(); break;
                default: throw new UserException($"Bilinmeyen argüman: {a}");
            }
        }
        if (!o.Help && !o.Scan) throw new UserException("Başsız mod için --scan gereklidir.");
        if (o.Evtx.Count > 0 && o.Computer != null) throw new UserException("--evtx ve --computer birlikte kullanılamaz.");
        if (o.Evtx.Count > 0 && !sinceGiven) o.Since = null;
        return o;
    }

    public static TimeSpan? ParseSince(string s)
    {
        s = s.Trim().ToLowerInvariant();
        if (s is "all" or "tümü" or "tumu") return null;
        if (s.Length >= 2 && int.TryParse(s[..^1], NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n > 0)
        {
            switch (s[^1])
            {
                case 'm': return TimeSpan.FromMinutes(n);
                case 'h': return TimeSpan.FromHours(n);
                case 'd': return TimeSpan.FromDays(n);
            }
        }
        throw new UserException($"Geçersiz --since değeri: '{s}' (ör. 24h, 7d, 30d, all).");
    }

    private static string ResolveChannel(string s)
    {
        var hit = Core.Channels.All.FirstOrDefault(c => c.Equals(s, StringComparison.OrdinalIgnoreCase) || Core.Channels.Short(c).Equals(s, StringComparison.OrdinalIgnoreCase));
        return hit ?? s;
    }
}

/// <summary>Tarama + motor + rapor; arayüz ve CLI ortak kullanır.</summary>
public static class ScanRunner
{
    public static ScanResult Run(ScanRequest req, DetectionSettings settings, IProgress<long>? progress = null, CancellationToken ct = default)
    {
        var engine = new DetectionEngine(settings);
        var required = DetectionEngine.RequiredIds(engine.Rules);
        var status = new Dictionary<string, ChannelStatus>(StringComparer.OrdinalIgnoreCase);
        var events = EventSource.Read(req, required, status, ct);
        var result = engine.Run(events, status, progress, ct);
        result.FromUtc = req.FromUtc;
        result.SourceText = req.Describe();
        return result;
    }

    public static ScanRequest FromCli(CliOptions o) => new()
    {
        EvtxFiles = [.. o.Evtx],
        ChannelList = o.Channels.Count > 0 ? [.. o.Channels] : [.. Channels.All],
        FromUtc = o.Since is { } s ? DateTime.UtcNow - s : null,
        Remote = o.Computer != null ? new RemoteTarget { Computer = o.Computer } : null,
    };
}
