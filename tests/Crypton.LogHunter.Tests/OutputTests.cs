using Crypton.LogHunter.Core;
using static Crypton.LogHunter.Tests.T;

namespace Crypton.LogHunter.Tests;

public class OutputTests
{
    [Theory]
    [InlineData("=cmd|'/c calc'!A1", "\"'=cmd|'/c calc'!A1\"")]
    [InlineData("+1", "\"'+1\"")]
    [InlineData("-2", "\"'-2\"")]
    [InlineData("@SUM(A1)", "\"'@SUM(A1)\"")]
    [InlineData("\tx", "\"'\tx\"")]
    [InlineData("normal \"q\"", "\"normal \"\"q\"\"\"")]
    [InlineData("", "\"\"")]
    public void CsvCell_IsFormulaInjectionSafe(string input, string expected) => Assert.Equal(expected, Reports.CsvCell(input));

    [Fact]
    public void Csv_ContainsHeaderAndEscapedFinding()
    {
        var r = Run([Sec(1102, Base, ("SubjectUserName", "=HYPERLINK(\"x\")"))]);
        var csv = Reports.Csv(r.Visible(false));
        Assert.StartsWith("\"Önem\";", csv);
        Assert.Contains("\"'=HYPERLINK(\"\"x\"\")\"", csv);
    }

    [Fact]
    public void Html_IsEncoded_AndListsCoverage()
    {
        var r = Run([Sec(1102, Base, ("SubjectUserName", "<script>alert(1)</script>"))], ch: new() { [Channels.Security] = new(Channels.Security, ChannelState.Var) });
        var html = Reports.Html(r, false);
        Assert.DoesNotContain("<script>alert", html);
        Assert.Contains("&lt;script&gt;", html);
        Assert.Contains("Kapsam dışı kurallar", html);
    }

    [Fact]
    public void Markdown_ShowsFindingsAndOutOfScope()
    {
        var r = Run([Sec(1102, Base, ("SubjectUserName", "a|b"))], ch: new() { [Channels.Security] = new(Channels.Security, ChannelState.Var) });
        var md = Reports.Markdown(r, false);
        Assert.Contains("| Kritik | LH-001 |", md);
        Assert.Contains("a\\|b", md);
        Assert.Contains("kapsam dışı", md);
    }

    [Fact]
    public void Markdown_NoFindings_ExplainsCoverage()
    {
        var md = Reports.Markdown(Run([]), false);
        Assert.Contains("Anlamlı bulgu yok", md);
    }

    [Fact]
    public void Write_ChoosesFormatByExtension()
    {
        var dir = Path.Combine(Path.GetTempPath(), "lh-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var r = Run([Sec(1102, Base)]);
            Reports.Write(Path.Combine(dir, "r.html"), r, false);
            Reports.Write(Path.Combine(dir, "r.csv"), r, false);
            Reports.Write(Path.Combine(dir, "r.md"), r, false);
            Assert.StartsWith("<!DOCTYPE html>", File.ReadAllText(Path.Combine(dir, "r.html")));
            Assert.StartsWith("\"Önem\"", File.ReadAllText(Path.Combine(dir, "r.csv")));
            Assert.StartsWith("# Crypton LogHunter", File.ReadAllText(Path.Combine(dir, "r.md")));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void Settings_RoundTrip()
    {
        var dir = Path.Combine(Path.GetTempPath(), "lh-set-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new SettingsStore(dir);
            var s = store.Load();
            s.Allowlist.Accounts.Add("svc_x");
            s.BruteForceCount = 30;
            store.Save(s);
            var back = store.Load();
            Assert.Equal(30, back.BruteForceCount);
            Assert.Contains("svc_x", back.Allowlist.Accounts);
            Assert.Equal(s.Keywords.Count, back.Keywords.Count);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }
}

public class CliTests
{
    [Fact]
    public void Parse_FullScan()
    {
        var o = CliParser.Parse(["--scan", "--channels", "Security,Sysmon", "--since", "30d", "--report", "r.html", "--noise"]);
        Assert.True(o.Scan);
        Assert.Equal([Channels.Security, Channels.Sysmon], o.Channels);
        Assert.Equal(TimeSpan.FromDays(30), o.Since);
        Assert.Equal("r.html", o.ReportPath);
        Assert.True(o.Noise);
    }

    [Fact]
    public void Parse_Evtx_DefaultsToAllTime()
    {
        var o = CliParser.Parse(["--scan", "--evtx", "a.evtx", "--evtx", "b.evtx"]);
        Assert.Equal(2, o.Evtx.Count);
        Assert.Null(o.Since);
        Assert.Equal(TimeSpan.FromDays(7), CliParser.Parse(["--scan"]).Since);
    }

    [Theory]
    [InlineData("24h", 24 * 60)]
    [InlineData("90m", 90)]
    [InlineData("7d", 7 * 24 * 60)]
    public void ParseSince_Units(string s, int minutes) => Assert.Equal(TimeSpan.FromMinutes(minutes), CliParser.ParseSince(s));

    [Fact]
    public void ParseSince_All_IsNull() => Assert.Null(CliParser.ParseSince("all"));

    [Theory]
    [InlineData("--scan", "--since", "abc")]
    [InlineData("--scan", "--report")]
    [InlineData("--bogus")]
    [InlineData("--report", "x.md")]
    [InlineData("--scan", "--evtx", "a.evtx", "--computer", "srv")]
    public void Parse_Invalid_Throws(params string[] args) => Assert.Throws<UserException>(() => CliParser.Parse(args));

    [Fact]
    public void Parse_Help() => Assert.True(CliParser.Parse(["--help"]).Help);

    [Fact]
    public void FromCli_BuildsRequest()
    {
        var req = ScanRunner.FromCli(CliParser.Parse(["--scan", "--since", "24h"]));
        Assert.NotNull(req.FromUtc);
        Assert.True(req.FromUtc > DateTime.UtcNow.AddHours(-25));
        Assert.Equal(Channels.All.Length, req.ChannelList.Count);
    }
}
