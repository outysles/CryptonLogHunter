using System.Diagnostics.Eventing.Reader;
using System.Xml;
using Crypton.LogHunter.Core;
using static Crypton.LogHunter.Tests.T;

namespace Crypton.LogHunter.Tests;

public class EngineTests
{
    [Fact]
    public void Correlation_MergesWithinWindow_SplitsOutside()
    {
        var ev = new[]
        {
            Sec(1102, Base, ("SubjectUserName", "eve")),
            Sec(1102, Base.AddHours(1), ("SubjectUserName", "eve")),
            Sec(1102, Base.AddDays(3), ("SubjectUserName", "eve")),
            Sec(1102, Base.AddHours(2), ("SubjectUserName", "mallory")),
        };
        var f = Run(ev).Findings.Where(x => x.RuleId == "LH-001").ToList();
        Assert.Equal(3, f.Count);
        var merged = f.Single(x => x.Account == "eve" && x.Count == 2);
        Assert.Equal(Base, merged.FirstUtc);
        Assert.Equal(Base.AddHours(1), merged.LastUtc);
    }

    [Fact]
    public void Correlation_DoesNotMergeLowIntoHighFinding()
    {
        var ev = new[]
        {
            Ev(Channels.System, 7045, Base, provider: "Service Control Manager", data: [("ServiceName", "ok"), ("ImagePath", @"C:\Program Files\V\s.exe")]),
            Ev(Channels.System, 7045, Base.AddMinutes(5), provider: "Service Control Manager", data: [("ServiceName", "bad"), ("ImagePath", @"C:\Users\Public\x.exe")]),
        };
        var high = Assert.Single(Run(ev).Visible(false));
        Assert.Equal(1, high.Count);
        Assert.DoesNotContain(high.Details, d => d.Contains("'ok'"));
    }

    [Fact]
    public void Findings_SortedBySeverity()
    {
        var r = Run([Sec(4720, Base, ("TargetUserName", "x")), Sec(1102, Base)]);
        Assert.Equal("LH-001", r.Findings[0].RuleId);
    }

    [Fact]
    public void DefaultView_HidesLowSeverity_NoiseModeShowsRaw()
    {
        var ev = new[]
        {
            Ev(Channels.System, 7045, provider: "Service Control Manager", data: [("ServiceName", "Vendor"), ("ImagePath", @"C:\Program Files\V\s.exe")]),
            Ev(Channels.System, 7045, Base.AddMinutes(1), provider: "Service Control Manager", data: [("ServiceName", "Vendor2"), ("ImagePath", @"C:\Program Files\V\s2.exe")]),
            Sec(1102, Base),
        };
        var r = Run(ev);
        Assert.Single(r.Visible(noise: false));
        Assert.Equal(3, r.Visible(noise: true).Count);
    }

    [Fact]
    public void Allowlist_SuppressesByAccountIpPathAndWildcard()
    {
        var s = new DetectionSettings();
        s.Allowlist.Accounts.Add("svc_backup");
        s.Allowlist.Ips.Add("10.0.0.*");
        s.Allowlist.Paths.Add(@"\Vendor\agent");
        var ev = new[]
        {
            Sec(1102, Base, ("SubjectUserName", "CORP\\svc_backup")),
            Ev(Channels.System, 7045, provider: "Service Control Manager", data: [("ServiceName", "a"), ("ImagePath", @"C:\ProgramData\Vendor\agent.exe")]),
            Logon(Base, "bob", "10", "10.0.0.5"),
            Sec(1102, Base, ("SubjectUserName", "eve")),
        };
        var r = Run(ev, s);
        Assert.Equal(3, r.Suppressed);
        var m = Assert.Single(r.Matches);
        Assert.Equal("eve", m.Account);
    }

    [Fact]
    public void Allowlist_HostMatchesShortName()
    {
        var s = new DetectionSettings();
        s.Allowlist.Hosts.Add("ws01");
        Assert.Empty(Run([Sec(1102, Base)], s).Matches);
    }

    [Fact]
    public void DisabledRule_DoesNotRun()
    {
        var s = new DetectionSettings { DisabledRules = ["LH-001"] };
        Assert.Empty(Run([Sec(1102, Base)], s).Matches);
    }

    [Fact]
    public void MissingChannels_AreOutOfScope_NotSilentAndNoCrash()
    {
        var ch = new Dictionary<string, ChannelStatus>(StringComparer.OrdinalIgnoreCase)
        {
            [Channels.Security] = new(Channels.Security, ChannelState.ErisimYok),
            [Channels.System] = new(Channels.System, ChannelState.Var),
            [Channels.Sysmon] = new(Channels.Sysmon, ChannelState.Yok),
        };
        var r = Run([], ch: ch);
        var c1102 = r.Coverage.Single(c => c.Rule.Id == "LH-001");
        Assert.False(c1102.Active);
        Assert.StartsWith("kapsam dışı: ilgili günlük/denetim kapalı", c1102.Message);
        Assert.Contains("erişim reddedildi", c1102.Message);
        Assert.False(r.Coverage.Single(c => c.Rule.Id == "LH-050").Active);
        Assert.True(r.Coverage.Single(c => c.Rule.Id == "LH-002").Active);
        Assert.Empty(r.Findings);
    }

    [Fact]
    public void ProcessRules_OutOfScope_WhenCommandLineAuditingOff()
    {
        var r = Run([Sec(4688, Base, ("NewProcessName", @"C:\Windows\System32\cmd.exe"), ("CommandLine", ""))]);
        var c = r.Coverage.Single(x => x.Rule.Id == "LH-070");
        Assert.False(c.Active);
        Assert.Contains("komut satırı", c.Message);

        var ok = Run([Proc("cmd /c dir")]).Coverage.Single(x => x.Rule.Id == "LH-070");
        Assert.True(ok.Active);
    }

    [Fact]
    public void PowerShellRule_OutOfScope_WhenNo4104()
    {
        var r = Run([]);
        Assert.Contains("Script Block", r.Coverage.Single(x => x.Rule.Id == "LH-050").Message);
    }

    [Fact]
    public void RuleCatalog_IsWellFormed()
    {
        var ids = RuleCatalog.All.Select(r => r.Id).ToList();
        Assert.Equal(ids.Count, ids.Distinct().Count());
        Assert.All(RuleCatalog.All, r =>
        {
            Assert.Matches(@"^T\d{4}(\.\d{3})?$", r.Mitre);
            Assert.NotEmpty(r.Keys);
            Assert.False(string.IsNullOrWhiteSpace(r.Rationale));
            Assert.True(r.Match != null || r.Aggregate != null);
        });
        Assert.True(RuleCatalog.All.Count >= 20);
    }

    [Fact]
    public void RequiredIds_CoverSecurityAndSysmon()
    {
        var req = DetectionEngine.RequiredIds(RuleCatalog.All);
        Assert.Contains(1102, req[Channels.Security]);
        Assert.Contains(4688, req[Channels.Security]);
        Assert.Contains(1, req[Channels.Sysmon]);
        Assert.Contains(4104, req[Channels.PowerShell]);
    }
}

public class EventXmlTests
{
    private const string Sample = """
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"/>
            <EventID>4625</EventID><TimeCreated SystemTime="2026-11-01T08:00:01.1234567Z"/>
            <EventRecordID>99</EventRecordID><Channel>Security</Channel><Computer>DC01.corp.local</Computer>
            <Security UserID="S-1-5-18"/>
          </System>
          <EventData><Data Name="TargetUserName">admin</Data><Data Name="IpAddress">10.0.0.66</Data></EventData>
        </Event>
        """;

    [Fact]
    public void Parse_ReadsSystemAndEventData()
    {
        var e = EventXml.Parse(Sample);
        Assert.Equal(4625, e.EventId);
        Assert.Equal("Security", e.Channel);
        Assert.Equal("DC01.corp.local", e.Computer);
        Assert.Equal("admin", e["TargetUserName"]);
        Assert.Equal("S-1-5-18", e["_UserSid"]);
        Assert.Equal(DateTimeKind.Utc, e.TimeUtc.Kind);
        Assert.Equal(new DateTime(2026, 11, 1, 8, 0, 1, DateTimeKind.Utc), e.TimeUtc.AddTicks(-(e.TimeUtc.Ticks % TimeSpan.TicksPerSecond)));
        Assert.Equal("", e["Missing"]);
    }

    [Fact]
    public void Parse_FlattensUserData()
    {
        var xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>1102</EventID><Channel>Security</Channel></System><UserData><LogFileCleared xmlns="x"><SubjectUserName>eve</SubjectUserName></LogFileCleared></UserData></Event>""";
        Assert.Equal("eve", EventXml.Parse(xml)["SubjectUserName"]);
    }

    [Fact]
    public void Parse_RejectsDtd()
    {
        var evil = "<?xml version=\"1.0\"?><!DOCTYPE e [<!ENTITY x SYSTEM \"file:///c:/windows/win.ini\">]><Event><System><EventID>&x;</EventID></System></Event>";
        Assert.Throws<XmlException>(() => EventXml.Parse(evil));
    }

    [Fact]
    public void XPath_BuildsIdAndTimeFilter()
    {
        var x = EventSource.BuildXPath([4624, 4625], new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc), null);
        Assert.Equal("*[System[(EventID=4624 or EventID=4625) and TimeCreated[@SystemTime>='2026-01-02T03:04:05.000Z']]]", x);
        Assert.All(EventSource.Chunk(Enumerable.Range(1, 45)), c => Assert.True(c.Length <= 20));
    }
}

public class SmokeTests
{
    [Fact]
    public void LocalSystemLog_CanBeRead_OrAccessDeniedIsTolerated()
    {
        long count = 0;
        try
        {
            var q = new EventLogQuery("System", PathType.LogName, EventSource.BuildXPath([7045, 104], DateTime.UtcNow.AddDays(-30), null));
            using var reader = new EventLogReader(q);
            for (EventRecord? r; (r = reader.ReadEvent()) != null && count < 50;)
                using (r) { EventXml.Parse(r.ToXml()); count++; }
        }
        catch (UnauthorizedAccessException) { return; }
        catch (EventLogException) { return; }
        Assert.True(count >= 0);
    }

    [Fact]
    public void LocalScan_Runs_WithoutCrash()
    {
        var req = new ScanRequest { ChannelList = [Channels.System, Channels.Security, Channels.Sysmon], FromUtc = DateTime.UtcNow.AddDays(-1) };
        var r = ScanRunner.Run(req, new DetectionSettings());
        Assert.NotEmpty(r.Coverage);
        Assert.True(r.Channels.ContainsKey(Channels.Security));
    }
}
