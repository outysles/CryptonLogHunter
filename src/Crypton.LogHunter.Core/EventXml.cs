using System.Globalization;
using System.Xml;
using System.Xml.Linq;

namespace Crypton.LogHunter.Core;

/// <summary>EventRecord.ToXml() çıktısını güvenli biçimde (DTD yasak, harici çözümleme yok) ayrıştırır.</summary>
public static class EventXml
{
    private static readonly XmlReaderSettings Safe = new()
    {
        DtdProcessing = DtdProcessing.Prohibit,
        XmlResolver = null,
        IgnoreComments = true,
        IgnoreProcessingInstructions = true,
        MaxCharactersInDocument = 16 * 1024 * 1024,
    };

    public static LogEvent Parse(string xml, bool keepXml = true)
    {
        XDocument doc;
        using (var sr = new StringReader(xml))
        using (var xr = XmlReader.Create(sr, Safe))
            doc = XDocument.Load(xr);

        var root = doc.Root ?? throw new FormatException("Boş olay XML'i.");
        var sys = Child(root, "System");
        var data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        var ed = Child(root, "EventData");
        if (ed != null)
        {
            int i = 0;
            foreach (var d in ed.Elements())
            {
                i++;
                var name = (string?)d.Attribute("Name");
                data[string.IsNullOrEmpty(name) ? "Param" + i : name] = d.Value;
            }
        }
        var ud = Child(root, "UserData");
        if (ud != null)
        {
            foreach (var leaf in ud.Descendants().Where(x => !x.HasElements))
                data.TryAdd(leaf.Name.LocalName, leaf.Value);
        }

        var sid = (string?)Child(sys, "Security")?.Attribute("UserID");
        if (!string.IsNullOrEmpty(sid)) data["_UserSid"] = sid;

        DateTime time = default;
        var st = (string?)Child(sys, "TimeCreated")?.Attribute("SystemTime");
        if (st != null && DateTime.TryParse(st, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var t))
            time = DateTime.SpecifyKind(t, DateTimeKind.Utc);

        int.TryParse(Child(sys, "EventID")?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var id);
        long.TryParse(Child(sys, "EventRecordID")?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var rid);

        return new LogEvent
        {
            Channel = Child(sys, "Channel")?.Value ?? "",
            Provider = (string?)Child(sys, "Provider")?.Attribute("Name") ?? "",
            EventId = id,
            TimeUtc = time,
            Computer = Child(sys, "Computer")?.Value ?? "",
            RecordId = rid,
            Xml = keepXml ? xml : null,
            Data = data,
        };
    }

    private static XElement? Child(XElement? e, string local) => e?.Elements().FirstOrDefault(x => x.Name.LocalName == local);
}
