using System.Globalization;
using System.Net;
using System.Text;

namespace Crypton.LogHunter.Core;

public static class Reports
{
    private static string T(DateTime d) => d.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    /// <summary>CSV hücresi: formül enjeksiyonuna karşı = + - @ sekme/CR ile başlayan değerlere ' öneki eklenir; her hücre tırnaklanır.</summary>
    public static string CsvCell(string? s)
    {
        s ??= "";
        if (s.Length > 0 && "=+-@\t\r\n".Contains(s[0])) s = "'" + s;
        return "\"" + s.Replace("\"", "\"\"") + "\"";
    }

    public static string Csv(IEnumerable<Finding> findings)
    {
        var sb = new StringBuilder();
        sb.AppendLine(string.Join(";", new[] { "Önem", "Kural", "Başlık", "MITRE", "Hesap", "Host", "Kaynak IP", "Olay ID", "İlk (UTC)", "Son (UTC)", "Adet", "Ayrıntı" }.Select(CsvCell)));
        foreach (var f in findings)
            sb.AppendLine(string.Join(";", new[] { f.SeverityText, f.RuleId, f.Title, f.Mitre, f.Account, f.Host, f.SourceIp, f.EventIdsText, T(f.FirstUtc), T(f.LastUtc),
                f.Count.ToString(CultureInfo.InvariantCulture), f.DetailText }.Select(CsvCell)));
        return sb.ToString();
    }

    private static string Md(string? s) => (s ?? "").Replace("\\", "\\\\").Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ").Replace("<", "&lt;");

    public static string Markdown(ScanResult r, bool noise)
    {
        var list = r.Visible(noise);
        var sb = new StringBuilder();
        sb.AppendLine("# Crypton LogHunter raporu");
        sb.AppendLine();
        sb.AppendLine($"- Kaynak: {Md(r.SourceText)}");
        sb.AppendLine($"- Tarama: {T(r.ScannedUtc)} UTC; başlangıç: {(r.FromUtc is { } f ? T(f) + " UTC" : "tümü")}");
        sb.AppendLine($"- Okunan ilgili olay: {r.EventsRead:N0}; bulgu: {list.Count} (Kritik/Yüksek: {list.Count(x => x.Severity >= Severity.Yuksek)}); izin listesiyle bastırılan eşleşme: {r.Suppressed}");
        sb.AppendLine($"- Görünüm: {(noise ? "Daha Fazla Bilgi (ham eşleşmeler)" : "yalnızca korelasyonlu, Orta ve üstü bulgular")}");
        foreach (var w in r.Warnings) sb.AppendLine($"- Uyarı: {Md(w)}");
        sb.AppendLine();
        sb.AppendLine("## Bulgular");
        sb.AppendLine();
        if (list.Count == 0) sb.AppendLine("Anlamlı bulgu yok. (Kapsam dışı kurallara aşağıda bakın — kapalı denetim, olmayan bulgu demek değildir.)");
        else
        {
            sb.AppendLine("| Önem | Kural | Başlık | MITRE | Hesap | Host | Kaynak IP | Olay | İlk (UTC) | Son (UTC) | Adet |");
            sb.AppendLine("|---|---|---|---|---|---|---|---|---|---|---|");
            foreach (var x in list)
                sb.AppendLine($"| {x.SeverityText} | {x.RuleId} | {Md(x.Title)} | {x.Mitre} | {Md(x.Account)} | {Md(x.Host)} | {Md(x.SourceIp)} | {x.EventIdsText} | {T(x.FirstUtc)} | {T(x.LastUtc)} | {x.Count} |");
            sb.AppendLine();
            sb.AppendLine("### Ayrıntılar");
            foreach (var x in list.Take(200))
            {
                sb.AppendLine();
                sb.AppendLine($"**{x.RuleId} — {Md(x.Title)}** ({x.SeverityText}, {x.Mitre})");
                foreach (var d in x.Details) sb.AppendLine($"- {Md(d)}");
            }
        }
        var off = r.Coverage.Where(c => !c.Active).ToList();
        sb.AppendLine();
        sb.AppendLine("## Kapsam dışı kurallar");
        sb.AppendLine();
        if (off.Count == 0) sb.AppendLine("Tüm kurallar aktif.");
        foreach (var c in off) sb.AppendLine($"- **{c.Rule.Id} {Md(c.Rule.Title)}** — {Md(c.Message)}");
        return sb.ToString();
    }

    private static string H(string? s) => WebUtility.HtmlEncode(s ?? "");

    public static string Html(ScanResult r, bool noise)
    {
        var list = r.Visible(noise);
        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\"><title>Crypton LogHunter raporu</title><style>")
          .Append("body{background:#121315;color:#E6E8EC;font-family:Segoe UI,Arial,sans-serif;margin:24px}h1{color:#A6FF00;font-size:22px}")
          .Append("table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #30333A;padding:5px 7px;text-align:left;vertical-align:top}")
          .Append("th{background:#222428}.Kritik{background:#5A1717}.Yüksek{background:#4A1E1E}.Orta{background:#3D3414}.Düşük,.Bilgi{background:#1B2B3D}")
          .Append("pre{white-space:pre-wrap;word-break:break-all;background:#1A1B1E;padding:8px;font-size:11px}.dim{color:#9CA1AA}</style></head><body>");
        sb.Append("<h1>Crypton LogHunter raporu</h1><p class=\"dim\">")
          .Append(H($"Kaynak: {r.SourceText} · Tarama: {T(r.ScannedUtc)} UTC · Okunan ilgili olay: {r.EventsRead:N0} · Bulgu: {list.Count} · Bastırılan: {r.Suppressed}"))
          .Append("</p>");
        foreach (var w in r.Warnings) sb.Append("<p>").Append(H("Uyarı: " + w)).Append("</p>");
        sb.Append("<h2>Bulgular</h2>");
        if (list.Count == 0) sb.Append("<p>Anlamlı bulgu yok. Kapalı denetim, olmayan bulgu demek değildir; kapsam dışı kurallara bakın.</p>");
        else
        {
            sb.Append("<table><tr><th>Önem</th><th>Kural</th><th>Başlık</th><th>MITRE</th><th>Hesap</th><th>Host</th><th>Kaynak IP</th><th>Olay</th><th>İlk (UTC)</th><th>Son (UTC)</th><th>Adet</th><th>Ayrıntı</th></tr>");
            foreach (var x in list)
            {
                sb.Append($"<tr class=\"{H(x.SeverityText)}\"><td>{H(x.SeverityText)}</td><td>{H(x.RuleId)}</td><td>{H(x.Title)}</td><td>{H(x.Mitre)}</td><td>{H(x.Account)}</td><td>{H(x.Host)}</td><td>{H(x.SourceIp)}</td><td>{H(x.EventIdsText)}</td><td>{H(T(x.FirstUtc))}</td><td>{H(T(x.LastUtc))}</td><td>{x.Count}</td><td>{H(x.DetailText)}");
                if (x.SampleXml.Length > 0) sb.Append("<details><summary>Örnek ham XML</summary><pre>").Append(H(x.SampleXml)).Append("</pre></details>");
                sb.Append("</td></tr>");
            }
            sb.Append("</table>");
        }
        sb.Append("<h2>Kapsam dışı kurallar</h2><ul>");
        foreach (var c in r.Coverage.Where(c => !c.Active)) sb.Append("<li><b>").Append(H(c.Rule.Id + " " + c.Rule.Title)).Append("</b> — ").Append(H(c.Message)).Append("</li>");
        sb.Append("</ul></body></html>");
        return sb.ToString();
    }

    /// <summary>Uzantıya göre (.csv / .html / .htm / .md) rapor yazar.</summary>
    public static void Write(string path, ScanResult r, bool noise)
    {
        var ext = Path.GetExtension(path).ToLowerInvariant();
        var text = ext switch
        {
            ".csv" => Csv(r.Visible(noise)),
            ".html" or ".htm" => Html(r, noise),
            _ => Markdown(r, noise),
        };
        var dir = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(path, text, new UTF8Encoding(true));
    }
}
