using System.Text.RegularExpressions;
using Crypton.LogHunter.Core;

namespace Crypton.LogHunter.App.ViewModels;

public sealed record DetailField(string Label, string Value);

public sealed class DetailCard
{
    public required string Index { get; init; }
    public string HeadlineLabel { get; init; } = "";
    public required string Headline { get; init; }
    public string Tag { get; init; } = "";
    public bool HasTag => Tag.Length > 0;
    public List<DetailField> Fields { get; init; } = [];
}

/// <summary>Bulgu ayrıntı metinlerini ("başlık — değer; değer [etiket]") okunabilir kartlara ayırır; veri kaybı olmadan.</summary>
public static partial class FindingDetails
{
    [GeneratedRegex(@"\s*\[([^\[\]]+)\]\s*$")]
    private static partial Regex TrailingTag();

    [GeneratedRegex(@"^(?<k>[A-Za-z]+):_(?<v>.+)$")]
    private static partial Regex DefenderResource();

    public static List<DetailField> Facts(Finding f)
    {
        var list = new List<DetailField>();
        void Add(string label, string value) { if (!string.IsNullOrWhiteSpace(value)) list.Add(new DetailField(label, value)); }
        Add("Hesap", f.Account);
        Add("Host", f.Host);
        Add("Kaynak IP", f.SourceIp);
        Add("İlk görülme (UTC)", f.FirstUtc.ToString("yyyy-MM-dd HH:mm:ss"));
        if (f.LastUtc != f.FirstUtc) Add("Son görülme (UTC)", f.LastUtc.ToString("yyyy-MM-dd HH:mm:ss"));
        return list;
    }

    public static List<DetailCard> Cards(Finding f) =>
        f.Details.Select((d, i) => Parse(f.RuleId, d, $"#{i + 1}")).ToList();

    public static DetailCard Parse(string ruleId, string detail, string index)
    {
        var text = detail.Trim();
        var tag = "";
        var m = TrailingTag().Match(text);
        if (m.Success) { tag = m.Groups[1].Value; text = text[..m.Index]; }

        var sep = text.IndexOf(" — ", StringComparison.Ordinal);
        if (sep < 0)
            return new DetailCard { Index = index, Headline = text, Tag = tag };

        var head = text[..sep].Trim();
        var rest = text[(sep + 3)..].Trim();
        var (headLabel, restLabel) = ruleId switch
        {
            "LH-062" => ("Tehdit: ", "Dosya"),
            "LH-050" => ("", "Betik"),
            _ => ("", "Değer"),
        };
        var fields = new List<DetailField>();
        foreach (var part in rest.Split("; ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var r = DefenderResource().Match(part);
            if (r.Success) fields.Add(new DetailField(ResourceLabel(r.Groups["k"].Value), r.Groups["v"].Value));
            else fields.Add(new DetailField(restLabel, part));
        }
        return new DetailCard { Index = index, HeadlineLabel = headLabel, Headline = head, Tag = tag, Fields = fields };
    }

    private static string ResourceLabel(string kind) => kind.ToLowerInvariant() switch
    {
        "file" => "Dosya",
        "process" => "İşlem",
        "regkey" => "Kayıt defteri",
        "containerfile" => "Arşiv",
        "webfile" => "Web dosyası",
        "amsi_script" or "amsi" => "AMSI betiği",
        _ => kind,
    };
}
