using System.Net;
using System.Text.RegularExpressions;

namespace Crypton.LogHunter.Core;

/// <summary>Seçilmiş, yüksek sinyalli ve düşük yanlış pozitifli kural seti. Kurallar saf fonksiyonlardır.</summary>
public static class RuleCatalog
{
    private static readonly Lazy<IReadOnlyList<Rule>> _all = new(Build);
    public static IReadOnlyList<Rule> All => _all.Value;

    public static Rule Get(string id) => All.First(r => r.Id == id);

    private const string CmdLineReq = "İşlem oluşturma denetimi (Audit Process Creation) + GPO 'Include command line in process creation events' veya Sysmon (Olay 1).";
    private const string LogonReq = "Gelişmiş denetim: Logon/Logoff → Audit Logon (Başarılı + Başarısız), Audit Special Logon.";
    private const string KerberosReq = "Yalnızca etki alanı denetleyicisinde (DC): Account Logon → Kerberos Authentication Service / Service Ticket Operations.";

    private const RegexOptions Rx = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
    private static Regex R(string p) => new(p, Rx, TimeSpan.FromSeconds(1));

    private static List<Rule> Build() =>
    [
        new Rule
        {
            Id = "LH-001", Title = "Security günlüğü temizlendi", Severity = Severity.Kritik, Mitre = "T1070.001",
            Keys = [(Channels.Security, 1102)],
            Rationale = "Saldırganlar izlerini silmek için günlükleri temizler; meşru temizleme nadirdir ve mutlaka açıklanmalıdır.",
            Match = (e, _) => new Hit(Account: e["SubjectUserName"], Detail: "Security günlüğü temizlendi"),
        },
        new Rule
        {
            Id = "LH-002", Title = "Olay günlüğü temizlendi (System/diğer)", Severity = Severity.Kritik, Mitre = "T1070.001",
            Keys = [(Channels.System, 104)],
            Rationale = "Eventlog hizmetinin 104 kaydı, bir günlüğün (System, Application, PowerShell…) silindiğini gösterir.",
            Match = (e, _) => !e.Provider.Contains("Eventlog", StringComparison.OrdinalIgnoreCase) && e.Provider.Length > 0 ? null
                : new Hit(Account: e["SubjectUserName"], Detail: $"'{Or(e["Channel"], "?")}' günlüğü temizlendi"),
        },
        new Rule
        {
            Id = "LH-010", Title = "Yeni kullanıcı hesabı oluşturuldu", Severity = Severity.Orta, Mitre = "T1136",
            Keys = [(Channels.Security, 4720)], Requirement = "Account Management → Audit User Account Management.",
            Rationale = "Kalıcılık için arka kapı hesabı açmak yaygındır; hesap açılışları azdır ve gözden geçirilebilir.",
            Match = (e, _) => IsMachine(e["TargetUserName"]) ? null
                : new Hit(Account: e["TargetUserName"], Detail: $"'{e["TargetUserName"]}' hesabını oluşturan: {Or(e["SubjectUserName"], "?")}"),
        },
        new Rule
        {
            Id = "LH-011", Title = "Ayrıcalıklı gruba üye eklendi", Severity = Severity.Yuksek, Mitre = "T1098",
            Keys = [(Channels.Security, 4728), (Channels.Security, 4732), (Channels.Security, 4756)],
            Requirement = "Account Management → Audit Security Group Management.",
            Rationale = "Domain Admins / Administrators / Remote Desktop Users gibi gruplara ekleme, yetki yükseltme ve kalıcılığın en net izidir. Sıradan gruplar yok sayılır.",
            Match = (e, _) =>
            {
                var group = e["TargetUserName"]; var sid = e["TargetSid"];
                if (!IsPrivilegedGroup(group, sid)) return null;
                var member = MemberName(e);
                var sev = IsTopGroup(group, sid) ? Severity.Kritik : Severity.Yuksek;
                return new Hit(Account: member, Detail: $"'{member}' → '{group}' (ekleyen: {Or(e["SubjectUserName"], "?")})", Severity: sev);
            },
        },
        new Rule
        {
            Id = "LH-012", Title = "İnternetten ayrıcalıklı ağ oturumu", Severity = Severity.Yuksek, Mitre = "T1078",
            Keys = [(Channels.Security, 4624), (Channels.Security, 4672)], Requirement = LogonReq,
            Rationale = "4624 (tip 3) ile aynı oturumdaki 4672 (özel ayrıcalıklar) birleştirilir; yalnızca genel (internet) IP'den gelen ayrıcalıklı oturumlar raporlanır. Ham 4672 raporlanmaz.",
            CoverageCheck = LogonCoverage,
            Aggregate = (b, _) => PrivilegedLogonsFromPublic(b),
        },
        new Rule
        {
            Id = "LH-013", Title = "Hesapta hassas UAC bayrağı açıldı", Severity = Severity.Yuksek, Mitre = "T1558.004",
            Keys = [(Channels.Security, 4738)], Requirement = "Account Management → Audit User Account Management.",
            Rationale = "'Ön kimlik doğrulama gerekmez', 'parola gerekmez', 'yetki devri için güvenilir' gibi bayraklar AS-REP roasting, parolasız hesap ve delegasyon istismarını mümkün kılar.",
            Match = (e, _) =>
            {
                var flags = UacFlags(e["UserAccountControl"]);
                if (flags.Count == 0) return null;
                var sev = flags.All(f => f.Weak) ? Severity.Orta : Severity.Yuksek;
                return new Hit(Account: e["TargetUserName"], Detail: string.Join("; ", flags.Select(f => f.Name)) + $" (değiştiren: {Or(e["SubjectUserName"], "?")})", Severity: sev);
            },
        },
        new Rule
        {
            Id = "LH-020", Title = "Kaba kuvvet: tek hesaba yoğun başarısız oturum", Severity = Severity.Yuksek, Mitre = "T1110.001",
            Keys = [(Channels.Security, 4625), (Channels.Security, 4624)], Requirement = LogonReq, CoverageCheck = LogonCoverage,
            Rationale = "Tek tek başarısız oturumlar gürültüdür; yalnızca kısa sürede eşik üstü deneme raporlanır. Ardından aynı kaynaktan başarılı oturum gelirse önem Kritik olur.",
            Aggregate = (b, c) => BruteForce(b, c, Channels.Security, 4625, c.Settings.BruteForceCount, c.Settings.BruteForceMinutes, checkSuccess: true),
        },
        new Rule
        {
            Id = "LH-021", Title = "Parola püskürtme: tek kaynaktan çok hesaba deneme", Severity = Severity.Yuksek, Mitre = "T1110.003",
            Keys = [(Channels.Security, 4625)], Requirement = LogonReq, CoverageCheck = LogonCoverage,
            Rationale = "Aynı kaynaktan kısa sürede çok sayıda farklı hesaba başarısız oturum, kilitlenmeye takılmamak için yapılan parola püskürtmenin tipik izidir.",
            Aggregate = (b, c) => Spray(b, c, Channels.Security, 4625),
        },
        new Rule
        {
            Id = "LH-022", Title = "Kerberos ön kimlik doğrulama: kaba kuvvet / püskürtme", Severity = Severity.Yuksek, Mitre = "T1110",
            Keys = [(Channels.Security, 4771)], Requirement = KerberosReq, CoverageCheck = c => KerberosCoverage(c, 4771),
            Rationale = "4771 (hata 0x18, yanlış parola) için aynı eşikler uygulanır: tek hesaba yoğun deneme veya tek kaynaktan çok hesaba deneme.",
            Aggregate = (b, c) => BruteForce(b, c, Channels.Security, 4771, c.Settings.BruteForceCount, c.Settings.BruteForceMinutes, checkSuccess: false)
                .Concat(Spray(b, c, Channels.Security, 4771)),
        },
        new Rule
        {
            Id = "LH-030", Title = "Kerberoasting: RC4 servis bileti talepleri", Severity = Severity.Yuksek, Mitre = "T1558.003",
            Keys = [(Channels.Security, 4769)], Requirement = KerberosReq, CoverageCheck = c => KerberosCoverage(c, 4769),
            Rationale = "Bir hesabın 1 saat içinde çok sayıda farklı servis için RC4 (0x17) şifreli bilet istemesi Kerberoasting göstergesidir. Tekil RC4 talepleri yalnızca 'Daha Fazla Bilgi' görünümünde görünür.",
            Aggregate = Kerberoast,
        },
        new Rule
        {
            Id = "LH-031", Title = "AS-REP: ön kimlik doğrulamasız TGT", Severity = Severity.Yuksek, Mitre = "T1558.004",
            Keys = [(Channels.Security, 4768)], Requirement = KerberosReq, CoverageCheck = c => KerberosCoverage(c, 4768),
            Rationale = "Ön kimlik doğrulama tipi 0 ile verilen TGT, AS-REP roasting ile parola kırmaya açıktır.",
            Match = (e, _) => e["PreAuthType"] == "0" && IsOk(e["Status"]) && !IsMachine(e["TargetUserName"])
                ? new Hit(Account: e["TargetUserName"], SourceIp: NetUtil.Clean(e["IpAddress"]), Detail: "Ön kimlik doğrulama olmadan TGT verildi")
                : null,
        },
        new Rule
        {
            Id = "LH-040", Title = "Yeni servis kuruldu", Severity = Severity.Yuksek, Mitre = "T1543.003",
            Keys = [(Channels.System, 7045), (Channels.Security, 4697)],
            Requirement = "7045 varsayılan olarak açıktır. 4697 için: System → Audit Security System Extension.",
            Rationale = "PsExec, Cobalt Strike ve fidye yazılımları servis kurarak yayılır. Komut yorumlayıcı, LOLBin, kullanıcı yazılabilir klasör veya uzak paylaşım içeren yollar Yüksek; diğer servisler Düşük (yalnızca 'Daha Fazla Bilgi' görünümünde).",
            Match = (e, _) =>
            {
                if (e.EventId == 7045 && e.Provider.Length > 0 && !e.Provider.Contains("Service Control Manager", StringComparison.OrdinalIgnoreCase)) return null;
                var path = e.EventId == 7045 ? e["ImagePath"] : e["ServiceFileName"];
                var reason = ClassifyCommand(path);
                if (reason == Benign) return null;
                return new Hit(Account: e.EventId == 4697 ? e["SubjectUserName"] : "", Path: path,
                    Detail: $"'{e["ServiceName"]}' → {Trim(path)}" + (reason != null ? $" [{reason}]" : ""),
                    Severity: reason != null ? Severity.Yuksek : Severity.Dusuk);
            },
        },
        new Rule
        {
            Id = "LH-042", Title = "Zamanlanmış görev oluşturuldu/güncellendi", Severity = Severity.Yuksek, Mitre = "T1053.005",
            Keys = [(Channels.Security, 4698), (Channels.Security, 4702), (Channels.TaskScheduler, 106)],
            Requirement = "Object Access → Audit Other Object Access Events (4698/4702). Görev Zamanlayıcı Operational günlüğü (106).",
            Rationale = "Şüpheli komut içeren görevler Yüksek. \\Microsoft\\ altındaki sıradan sistem görevleri ve şüphesiz güncellemeler raporlanmaz.",
            Match = (e, _) => TaskHit(e),
        },
        new Rule
        {
            Id = "LH-050", Title = "Şüpheli PowerShell betiği (Script Block)", Severity = Severity.Yuksek, Mitre = "T1059.001",
            Keys = [(Channels.PowerShell, 4104)],
            Requirement = "GPO: Windows PowerShell → 'Turn on PowerShell Script Block Logging'.",
            Rationale = "Anahtar kelimeler kelime sınırıyla eşleşir. Güçlü kelime (Mimikatz, AMSI atlatma…) veya 3+ zayıf kelime Yüksek; 2 zayıf kelime Orta; tek zayıf kelime yalnızca 'Daha Fazla Bilgi' görünümünde.",
            CoverageCheck = c => c.Has(Channels.PowerShell) && c.Count(Channels.PowerShell, 4104) == 0
                ? "PowerShell günlüğünde hiç 4104 kaydı yok: Script Block Logging kapalı olabilir." : null,
            Match = (e, c) =>
            {
                var text = e["ScriptBlockText"];
                var (s, n) = c.Keywords.Find(text);
                if (s.Count + n.Count == 0) return null;
                var sev = s.Count > 0 || n.Count >= 3 ? Severity.Yuksek : n.Count == 2 ? Severity.Orta : Severity.Dusuk;
                return new Hit(Account: e["_UserSid"], Path: e["Path"], Severity: sev,
                    Detail: $"Anahtar kelimeler: {string.Join(", ", s.Concat(n))} — {Trim(text, 160)}");
            },
        },
        new Rule
        {
            Id = "LH-060", Title = "Defender koruması kapatıldı", Severity = Severity.Yuksek, Mitre = "T1562.001",
            Keys = [(Channels.Defender, 5001), (Channels.Defender, 5010), (Channels.Defender, 5012), (Channels.Defender, 5013)],
            Rationale = "Gerçek zamanlı koruma / tarama kapatma fidye yazılımı öncesi klasik adımdır. 5013: Kurcalama koruması bir değişikliği engelledi (deneme izi).",
            Match = (e, _) => new Hit(Severity: e.EventId == 5013 ? Severity.Orta : null, Detail: e.EventId switch
            {
                5001 => "Gerçek zamanlı koruma devre dışı",
                5010 => "Casus yazılım taraması devre dışı",
                5012 => "Virüs taraması devre dışı",
                _ => "Kurcalama koruması bir değişikliği engelledi: " + Trim(Or(e["Value"], e["Changed Value"])),
            }),
        },
        new Rule
        {
            Id = "LH-061", Title = "Defender'da hassas ayar / dışlama değişti", Severity = Severity.Yuksek, Mitre = "T1562.001",
            Keys = [(Channels.Defender, 5007)],
            Rationale = "5007 çok sık üretilir; yalnızca dışlama (Exclusions) ekleme ve koruma kapatan ayarlar raporlanır.",
            Match = (e, _) =>
            {
                var nv = Or(e["New Value"], e["NewValue"]);
                return DefenderSensitive.IsMatch(nv) ? new Hit(Detail: "Yeni değer: " + Trim(nv), Path: nv) : null;
            },
        },
        new Rule
        {
            Id = "LH-062", Title = "Defender zararlı yazılım tespiti", Severity = Severity.Yuksek, Mitre = "T1204",
            Keys = [(Channels.Defender, 1116), (Channels.Defender, 1117), (Channels.Defender, 1118), (Channels.Defender, 1119)],
            Rationale = "Tespit (1116) yüksek sinyaldir. Temizleme başarısızsa (1118/1119) Kritik; başarılı temizleme (1117) yalnızca 'Daha Fazla Bilgi' görünümünde.",
            Match = (e, _) => new Hit(Account: e["Detection User"], Path: e["Path"],
                Severity: e.EventId switch { 1117 => Severity.Dusuk, 1118 or 1119 => Severity.Kritik, _ => null },
                Detail: $"{Or(e["Threat Name"], "?")} — {Trim(e["Path"])}" + (e.EventId is 1118 or 1119 ? " [TEMİZLEME BAŞARISIZ]" : "")),
        },
        ProcRule("LH-070", "Fidye yazılımı hazırlığı: yedek/gölge kopya/günlük imhası", Severity.Kritik, "T1490",
            "Gölge kopya silme, kurtarma kapatma, yedek kataloğu silme ve günlük temizleme komutları fidye yazılımının şifreleme öncesi son adımlarıdır.",
            [
                ("vssadmin gölge kopya silme", R(@"vssadmin(\.exe)?\W.*\bdelete\s+shadows")),
                ("vssadmin gölge depolama küçültme", R(@"vssadmin(\.exe)?\W.*\bresize\s+shadowstorage")),
                ("wmic gölge kopya silme", R(@"\bwmic(\.exe)?\W.*\bshadowcopy\b.*\bdelete")),
                ("Win32_ShadowCopy silme", R(@"win32_shadowcopy.*(delete|remove-)|(delete|remove-ciminstance).*win32_shadowcopy")),
                ("bcdedit kurtarma kapatma", R(@"\bbcdedit(\.exe)?\W.*(recoveryenabled\s+(no|off)|bootstatuspolicy\s+ignoreallfailures)")),
                ("wbadmin yedek silme", R(@"\bwbadmin(\.exe)?\W.*\bdelete\s+(catalog|systemstatebackup|backup)")),
                ("wevtutil günlük temizleme", R(@"\bwevtutil(\.exe)?\W.*\b(cl|clear-log)\b")),
                ("PowerShell günlük temizleme", R(@"\b(Clear-EventLog|Remove-EventLog)\b|EventLogSession\]::GlobalSession\.ClearLog")),
                ("fsutil USN günlüğü silme", R(@"\bfsutil(\.exe)?\W.*\busn\s+deletejournal")),
            ]),
        ProcRule("LH-071", "Kimlik bilgisi dökümü komutu", Severity.Kritik, "T1003",
            "LSASS belleği dökme, SAM/SYSTEM kovanı kaydetme ve NTDS.dit kopyalama, alan genelinde parola ele geçirme girişimidir.",
            [
                ("LSASS dökümü (procdump)", R(@"procdump(64)?(\.exe)?\W.*\blsass")),
                ("LSASS dökümü (comsvcs MiniDump)", R(@"comsvcs(\.dll)?\W.*\bminidump")),
                ("NTDS.dit kopyalama (ntdsutil)", R(@"\bntdsutil(\.exe)?\W.*\b(ifm|create\s+full)")),
                ("Kayıt kovanı kaydetme (SAM/SYSTEM/SECURITY)", R(@"\breg(\.exe)?\W+save\s+(hklm|hkey_local_machine)\\(sam|system|security)\b")),
                ("Mimikatz", R(@"\bmimikatz\b|sekurlsa::|lsadump::")),
                ("Gölge kopya oluşturup NTDS çalma", R(@"vssadmin(\.exe)?\W.*\bcreate\s+shadow")),
            ]),
        ProcRule("LH-072", "Savunma atlatma komutu (Defender/güvenlik duvarı)", Severity.Yuksek, "T1562.001",
            "Defender'ı kapatma, dışlama ekleme, güvenlik hizmetlerini durdurma ve güvenlik duvarını kapatma komutları.",
            [
                ("Set-MpPreference ile koruma kapatma", R(@"Set-MpPreference\b.*-Disable\w+\s+(\$true|1)")),
                ("Defender dışlaması ekleme", R(@"Add-MpPreference\b.*-Exclusion(Path|Process|Extension)")),
                ("Güvenlik hizmetini durdurma/değiştirme", R(@"\bsc(\.exe)?\W+(stop|config|delete)\s+(WinDefend|Sense|wscsvc|WdNisSvc)\b")),
                ("Güvenlik duvarını kapatma", R(@"\bnetsh(\.exe)?\W.*(advfirewall\W.*\bstate\s+off|firewall\s+set\s+opmode\s+disable)")),
            ]),
        ProcRule("LH-073", "Uzaktan komut yürütme izi (WMI/PsExec/impacket)", Severity.Yuksek, "T1021.002",
            "WMI (wmiprvse) altında açılan kabuklar, PSEXESVC ve impacket'in ADMIN$ çıktı yönlendirmesi yanal hareketin güçlü göstergeleridir.",
            [
                ("impacket wmiexec/smbexec çıktı yönlendirmesi", R(@"\\\\127\.0\.0\.1\\ADMIN\$\\__\d"), Severity.Kritik),
                ("PsExec servisi", R(@"\b(PSEXESVC|paexec|remcomsvc)(\.exe)?\b"), (Severity?)null),
            ],
            parentCheck: (img, parent) =>
                parent.EndsWith("\\wmiprvse.exe", StringComparison.OrdinalIgnoreCase) && ShellImage.IsMatch(img) ? "WMI altından kabuk (wmiprvse)"
                : parent.EndsWith("\\wsmprovhost.exe", StringComparison.OrdinalIgnoreCase) && ShellImage.IsMatch(img) ? "WinRM altından kabuk (wsmprovhost)"
                : null),
        ProcRule("LH-074", "Gizli/kodlanmış PowerShell komut satırı", Severity.Orta, "T1027",
            "Base64 kodlu komut + gizli pencere / -nop birlikteliği tipik yükleyicidir. Yalnızca kodlanmış komut (bazı yönetim araçları kullanır) Düşük kalır.",
            [
                ("Kodlanmış + gizli PowerShell", R(@"(powershell|pwsh)(\.exe)?\W(?=.*\s-(w|wi|win|window|windowstyle)\s+h)(?=.*\s-(e|ec|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{20,})"), (Severity?)null),
                ("Kodlanmış + profilsiz PowerShell", R(@"(powershell|pwsh)(\.exe)?\W(?=.*\s-(nop|noprofile)\b)(?=.*\s-(e|ec|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{20,})"), (Severity?)null),
                ("Kodlanmış PowerShell", R(@"(powershell|pwsh)(\.exe)?\W.*\s-(e|ec|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{20,}"), Severity.Dusuk),
            ]),
        new Rule
        {
            Id = "LH-080", Title = "RDP oturumu: dış, yeni veya tünellenmiş kaynak", Severity = Severity.Yuksek, Mitre = "T1021.001",
            Keys = [(Channels.Security, 4624), (Channels.Security, 4672), (Channels.RdpRcm, 1149)], Requirement = LogonReq + " Alternatif: TerminalServices-RemoteConnectionManager günlüğü (1149).",
            CoverageCheck = c => c.Has(Channels.RdpRcm) ? null : LogonCoverage(c),
            Rationale = "Tip 10 oturum / 1149 kayıtları kaynak IP'ye göre değerlendirilir: internet IP'si Yüksek (ayrıcalıklıysa Kritik), loopback (tünel) veya hesabın tarama penceresinin son %20'sinde ilk kez görülen kaynak Orta. Bilinen iç kaynaklar yalnızca 'Daha Fazla Bilgi' görünümünde.",
            Aggregate = Rdp,
        },
        new Rule
        {
            Id = "LH-081", Title = "RDP oturumuna yeniden bağlanma / ayrılma", Severity = Severity.Bilgi, Mitre = "T1021.001",
            Keys = [(Channels.Security, 4778), (Channels.Security, 4779)], Requirement = "Logon/Logoff → Audit Other Logon/Logoff Events.",
            Rationale = "Yeniden bağlanma olayları normaldir; yalnızca internet IP'sinden olanlar Orta, diğerleri yalnızca 'Daha Fazla Bilgi' görünümünde.",
            Match = (e, _) =>
            {
                var ip = NetUtil.Clean(e["ClientAddress"]);
                return new Hit(Account: e["AccountName"], SourceIp: ip, Severity: NetUtil.IsPublic(ip) ? Severity.Orta : null,
                    Detail: (e.EventId == 4778 ? "Yeniden bağlandı" : "Bağlantı kesildi") + $" (istemci: {Or(e["ClientName"], "?")})");
            },
        },
        new Rule
        {
            Id = "LH-090", Title = "Yanal hareket: ayrıcalıklı hesapla çok hosta ağ oturumu", Severity = Severity.Yuksek, Mitre = "T1021",
            Keys = [(Channels.Security, 4624), (Channels.Security, 4672)], Requirement = LogonReq + " Birden çok hostun günlüğü (WEF/toplanmış .evtx) gerekir.",
            CoverageCheck = LogonCoverage,
            Rationale = "Aynı ayrıcalıklı hesabın kısa sürede çok sayıda farklı hosta tip 3 oturum açması (PsExec/WMI/SMB ile yayılma) raporlanır. Tek host günlüğünde tetiklenemez.",
            Aggregate = Lateral,
        },
        new Rule
        {
            Id = "LH-091", Title = "WinRM uzak kabuk oturumu", Severity = Severity.Dusuk, Mitre = "T1021.006",
            Keys = [(Channels.WinRM, 91)],
            Rationale = "WinRM ile kabuk açılışı yönetimde olağandır; bağlam için yalnızca 'Daha Fazla Bilgi' görünümünde listelenir, WinRM altından açılan kabuklar LH-073'te değerlendirilir.",
            Match = (e, _) => new Hit(Account: e["_UserSid"], Detail: "WSMan kabuğu: " + Trim(Or(e["resourceUri"], e["Param1"]))),
        },
    ];

    // ───────────── yardımcılar ─────────────

    internal const string Benign = "__benign__";

    private static readonly HashSet<string> ServiceAccounts = new(StringComparer.OrdinalIgnoreCase)
    { "", "-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "YEREL HİZMET", "AĞ HİZMETİ", "SİSTEM" };

    public static bool IsMachine(string account) => account.EndsWith('$') || account.Contains("$@");

    public static bool IsServiceLike(string account, string sid = "") =>
        IsMachine(account) || ServiceAccounts.Contains(account) || account.StartsWith("DWM-", StringComparison.OrdinalIgnoreCase)
        || account.StartsWith("UMFD-", StringComparison.OrdinalIgnoreCase) || sid is "S-1-5-18" or "S-1-5-19" or "S-1-5-20" or "S-1-5-7";

    private static string Or(string a, string b) => string.IsNullOrWhiteSpace(a) || a == "-" ? b : a;
    private static bool IsOk(string status) => status is "0x0" or "0" or "0x00000000";

    internal static string Trim(string s, int max = 220)
    {
        s = Regex.Replace(s ?? "", @"\s+", " ").Trim();
        return s.Length > max ? s[..max] + "…" : s;
    }

    private static readonly HashSet<string> PrivilegedGroups = new(StringComparer.OrdinalIgnoreCase)
    {
        "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Yöneticiler", "Account Operators", "Hesap Operatörleri",
        "Backup Operators", "Yedekleme Operatörleri", "Server Operators", "Print Operators", "DnsAdmins", "Group Policy Creator Owners",
        "Remote Desktop Users", "Uzak Masaüstü Kullanıcıları", "Remote Management Users", "Uzak Yönetim Kullanıcıları",
        "Hyper-V Administrators", "Key Admins", "Enterprise Key Admins", "Etki Alanı Yöneticileri", "Kuruluş Yöneticileri",
    };
    private static readonly Regex PrivilegedSid = new(@"(-(512|518|519|520|526|527)$)|(^S-1-5-32-(544|548|549|550|551|555|578|580)$)", RegexOptions.CultureInvariant);
    private static readonly Regex TopSid = new(@"-(512|518|519)$", RegexOptions.CultureInvariant);

    public static bool IsPrivilegedGroup(string name, string sid) => PrivilegedGroups.Contains(name) || PrivilegedSid.IsMatch(sid ?? "");
    private static bool IsTopGroup(string name, string sid) =>
        TopSid.IsMatch(sid ?? "") || name is "Domain Admins" or "Enterprise Admins" or "Schema Admins" or "Etki Alanı Yöneticileri" or "Kuruluş Yöneticileri";

    private static string MemberName(LogEvent e)
    {
        var dn = e["MemberName"];
        if (dn.Length > 0 && dn != "-")
        {
            var m = Regex.Match(dn, @"^CN=((?:\\,|[^,])+)", RegexOptions.IgnoreCase);
            return m.Success ? m.Groups[1].Value.Replace("\\,", ",") : dn;
        }
        return Or(e["MemberSid"], "?");
    }

    private static readonly (string Code, string Text, string Name, bool Weak)[] UacMap =
    [
        ("%%2082", "'Password Not Required' - Enabled", "Parola gerekmez (PASSWD_NOTREQD)", false),
        ("%%2089", "'Don't Expire Password' - Enabled", "Parolanın süresi dolmaz", true),
        ("%%2092", "'Trusted For Delegation' - Enabled", "Yetki devri için güvenilir (unconstrained delegation)", false),
        ("%%2094", "'Use DES Key Only' - Enabled", "Yalnızca DES anahtarı", false),
        ("%%2095", "'Don't Require Preauth' - Enabled", "Kerberos ön kimlik doğrulaması gerekmez (AS-REP roasting)", false),
        ("%%2097", "'Trusted To Authenticate For Delegation' - Enabled", "Kimlik doğrulama için yetki devri (protocol transition)", false),
    ];

    internal static List<(string Name, bool Weak)> UacFlags(string uac)
    {
        var r = new List<(string, bool)>();
        if (string.IsNullOrWhiteSpace(uac) || uac == "-") return r;
        foreach (var (code, text, name, weak) in UacMap)
            if (Regex.IsMatch(uac, Regex.Escape(code) + @"(?!\d)") || uac.Contains(text, StringComparison.OrdinalIgnoreCase)) r.Add((name, weak));
        return r;
    }

    private static readonly string[] BenignPathParts =
    [
        @"\ProgramData\Microsoft\Windows Defender\",
        @"\AppData\Local\Microsoft\OneDrive\",
        @"\ProgramData\Microsoft\Windows\Start Menu\",
    ];

    private static readonly (Regex Rx, string Reason)[] SuspiciousCommand =
    [
        (R(@"\\\\127\.0\.0\.1\\ADMIN\$|\\\\[^\\\s]+\\(admin|c|ipc)\$"), "uzak/yönetim paylaşımı"),
        (R(@"\b(PSEXESVC|paexec|remcom|csexec)\b"), "uzaktan yürütme aracı"),
        (R(@"%comspec%|\b(cmd|powershell|pwsh)(\.exe)?\b"), "komut yorumlayıcı"),
        (R(@"\b(mshta|rundll32|regsvr32|wscript|cscript|certutil|bitsadmin|msbuild|installutil)(\.exe)?\b"), "LOLBin"),
        (R(@"\s-(e|ec|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{20,}|frombase64string"), "kodlanmış komut"),
        (R(@"https?://"), "URL içeriyor"),
    ];

    private static readonly Regex WritableDir = R(@"\\(Users|PerfLogs|ProgramData|AppData|Temp|Windows\\Temp|\$Recycle\.Bin)\\");

    /// <summary>Komutun çalıştırılabilir kısmı (argümanlar hariç).</summary>
    internal static string Executable(string cmd)
    {
        cmd = cmd.Trim();
        if (cmd.StartsWith('"')) { var e = cmd.IndexOf('"', 1); return e > 0 ? cmd[1..e] : cmd[1..]; }
        var m = Regex.Match(cmd, @"^.*?\.(exe|sys|dll|bat|cmd|ps1|vbs|js|com|scr)\b", RegexOptions.IgnoreCase);
        if (m.Success) return m.Value;
        var sp = cmd.IndexOf(' ');
        return sp > 0 ? cmd[..sp] : cmd;
    }

    /// <summary>Servis/görev komutunu sınıflar: şüphe nedeni, <see cref="Benign"/> (taban çizgisi) ya da null.</summary>
    internal static string? ClassifyCommand(string cmd)
    {
        if (string.IsNullOrWhiteSpace(cmd)) return null;
        var reasons = SuspiciousCommand.Where(s => s.Rx.IsMatch(cmd)).Select(s => s.Reason).ToList();
        var exe = Executable(cmd);
        if (WritableDir.IsMatch(exe)) reasons.Add("kullanıcı yazılabilir klasör");
        if (reasons.Count == 0) return null;
        if (reasons.All(r => r == "kullanıcı yazılabilir klasör") && BenignPathParts.Any(p => cmd.Contains(p, StringComparison.OrdinalIgnoreCase)))
            return Benign;
        return string.Join(", ", reasons);
    }

    private static Hit? TaskHit(LogEvent e)
    {
        var name = e["TaskName"];
        bool msTask = name.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase);
        if (e.EventId == 106)
            return msTask ? null : new Hit(Account: e["UserContext"], Severity: Severity.Dusuk, Detail: $"'{name}' kaydedildi (komut bilgisi Security 4698'de)");

        var content = e["TaskContent"];
        var cmd = WebUtility.HtmlDecode(Regex.Match(content, @"<Command>(.*?)</Command>", RegexOptions.Singleline).Groups[1].Value).Trim();
        var args = WebUtility.HtmlDecode(Regex.Match(content, @"<Arguments>(.*?)</Arguments>", RegexOptions.Singleline).Groups[1].Value).Trim();
        var full = (cmd + " " + args).Trim();
        var reason = ClassifyCommand(full);
        if (reason == Benign) reason = null;
        if (reason == null && (msTask || e.EventId == 4702)) return null;
        return new Hit(Account: e["SubjectUserName"], Path: cmd, Severity: reason != null ? Severity.Yuksek : Severity.Dusuk,
            Detail: $"'{name}' {(e.EventId == 4698 ? "oluşturuldu" : "güncellendi")} → {Trim(Or(full, "(komut yok)"))}" + (reason != null ? $" [{reason}]" : ""));
    }

    private static readonly Regex DefenderSensitive = R(@"\\Exclusions\\(Paths|Extensions|Processes|IpAddresses)\\|Disable(RealtimeMonitoring|AntiSpyware|AntiVirus|BehaviorMonitoring|IOAVProtection|ScriptScanning|OnAccessProtection)\s*=\s*0x1|TamperProtection\s*=\s*0x0|SpyNetReporting\s*=\s*0x0");
    private static readonly Regex ShellImage = R(@"\\(cmd|powershell|pwsh|mshta|rundll32|regsvr32|wscript|cscript)\.exe$");

    private static (string Image, string Cmd, string Parent, string User) Proc(LogEvent e) =>
        e.EventId == 4688
            ? (e["NewProcessName"], e["CommandLine"], e["ParentProcessName"], e["SubjectUserName"])
            : (e["Image"], e["CommandLine"], e["ParentImage"], e["User"]);

    private static Rule ProcRule(string id, string title, Severity sev, string mitre, string rationale,
        (string Label, Regex Rx, Severity? Sev)[] patterns, Func<string, string, string?>? parentCheck = null) => new()
    {
        Id = id, Title = title, Severity = sev, Mitre = mitre, Rationale = rationale, Requirement = CmdLineReq,
        Keys = [(Channels.Security, 4688), (Channels.Sysmon, 1)],
        CoverageCheck = ProcCoverage,
        Match = (e, _) =>
        {
            if (e.Channel.Equals(Channels.Sysmon, StringComparison.OrdinalIgnoreCase) && e.EventId != 1) return null;
            var p = Proc(e);
            var text = p.Cmd.Length > 0 ? p.Cmd : p.Image;
            foreach (var (label, rx, s) in patterns)
            {
                bool hit;
                try { hit = rx.IsMatch(text); } catch (RegexMatchTimeoutException) { hit = false; }
                if (hit) return new Hit(Account: p.User, Path: p.Image, Severity: s, Detail: $"{label}: {Trim(text)}");
            }
            var pr = parentCheck?.Invoke(p.Image, p.Parent);
            return pr != null ? new Hit(Account: p.User, Path: p.Image, Detail: $"{pr}: {Trim(text)}") : null;
        },
    };

    private static Rule ProcRule(string id, string title, Severity sev, string mitre, string rationale,
        (string Label, Regex Rx)[] patterns, Func<string, string, string?>? parentCheck = null) =>
        ProcRule(id, title, sev, mitre, rationale, patterns.Select(p => (p.Label, p.Rx, (Severity?)null)).ToArray(), parentCheck);

    private static string? ProcCoverage(CoverageContext c)
    {
        if (c.Has(Channels.Sysmon) && c.Count(Channels.Sysmon, 1) > 0) return null;
        if (!c.Has(Channels.Security)) return "Security günlüğü okunamadı ve Sysmon işlem kaydı yok.";
        if (c.Count(Channels.Security, 4688) == 0) return "İşlem oluşturma (4688) kaydı yok: 'Audit Process Creation' denetimi kapalı.";
        if (c.CommandLinePopulated == 0) return "4688 kayıtlarında komut satırı yok: 'Include command line in process creation events' ilkesi kapalı.";
        return null;
    }

    private static string? LogonCoverage(CoverageContext c) =>
        c.Has(Channels.Security) && c.Count(Channels.Security, 4624) == 0 && c.Count(Channels.Security, 4625) == 0
            ? "Seçili aralıkta hiç 4624/4625 yok: oturum açma denetimi kapalı olabilir." : null;

    private static string? KerberosCoverage(CoverageContext c, int id) =>
        c.Has(Channels.Security) && c.Count(Channels.Security, id) == 0
            ? $"Hiç {id} kaydı yok: Kerberos olayları yalnızca etki alanı denetleyicisinde (DC) üretilir veya Kerberos denetimi kapalı." : null;

    // ───────────── toplu (korelasyonlu) kurallar ─────────────

    /// <summary>Kayan pencere: anahtara göre gruplar; pencere içi sayı (veya farklı değer sayısı) eşiği aşan ardışık olay dizilerini döndürür.</summary>
    internal static (List<List<LogEvent>> Runs, List<LogEvent> Others) Bursts(IEnumerable<LogEvent> events, Func<LogEvent, string> key,
        Func<LogEvent, string>? distinct, int threshold, TimeSpan window)
    {
        var runs = new List<List<LogEvent>>(); var rest = new List<LogEvent>();
        threshold = Math.Max(1, threshold);
        foreach (var g in events.GroupBy(e => key(e).ToLowerInvariant()))
        {
            if (g.Key.Length == 0) continue;
            var list = g.OrderBy(e => e.TimeUtc).ToList();
            var flagged = new bool[list.Count];
            var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            int i = 0;
            for (int j = 0; j < list.Count; j++)
            {
                if (distinct != null) { var v = distinct(list[j]); counts[v] = counts.GetValueOrDefault(v) + 1; }
                while (list[j].TimeUtc - list[i].TimeUtc > window)
                {
                    if (distinct != null) { var v = distinct(list[i]); if (--counts[v] == 0) counts.Remove(v); }
                    i++;
                }
                var metric = distinct != null ? counts.Count : j - i + 1;
                if (metric >= threshold) for (int k = i; k <= j; k++) flagged[k] = true;
            }
            List<LogEvent>? cur = null;
            for (int k = 0; k < list.Count; k++)
            {
                if (flagged[k]) { (cur ??= []).Add(list[k]); }
                else { if (cur != null) { runs.Add(cur); cur = null; } rest.Add(list[k]); }
            }
            if (cur != null) runs.Add(cur);
        }
        return (runs, rest);
    }

    private static string Source(LogEvent e)
    {
        var ip = NetUtil.Clean(e["IpAddress"]);
        if (!NetUtil.IsLocal(ip)) return ip;
        var ws = e["WorkstationName"];
        return ws is "" or "-" ? "" : ws;
    }

    private static IEnumerable<LogEvent> Failures(EventBuffer b, string channel, int id) =>
        b.Get(channel, id).Where(e => id != 4771 || e["Status"].Equals("0x18", StringComparison.OrdinalIgnoreCase))
            .Where(e => e["TargetUserName"] is not ("" or "-"));

    private static IEnumerable<(LogEvent, Hit)> BruteForce(EventBuffer b, DetectionContext c, string channel, int id, int count, int minutes, bool checkSuccess)
    {
        var (runs, _) = Bursts(Failures(b, channel, id).Where(e => !IsMachine(e["TargetUserName"])), e => e["TargetUserName"], null, count, TimeSpan.FromMinutes(minutes));
        foreach (var run in runs)
        {
            var account = run[0]["TargetUserName"];
            var sources = run.Select(Source).Where(s => s.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var span = Math.Max(1, (int)Math.Ceiling((run[^1].TimeUtc - run[0].TimeUtc).TotalMinutes));
            var detail = $"{run.Count} başarısız deneme / {span} dk; kaynak: {(sources.Count == 0 ? "?" : string.Join(", ", sources.Take(5)))}";
            var sev = Severity.Yuksek;
            if (checkSuccess)
            {
                var ok = b.Get(Channels.Security, 4624).FirstOrDefault(s =>
                    s.TimeUtc >= run[0].TimeUtc && s.TimeUtc <= run[^1].TimeUtc.AddHours(1)
                    && s["TargetUserName"].Equals(account, StringComparison.OrdinalIgnoreCase)
                    && sources.Contains(Source(s), StringComparer.OrdinalIgnoreCase));
                if (ok != null) { sev = Severity.Kritik; detail += $" — ARDINDAN BAŞARILI OTURUM ({ok.TimeUtc:yyyy-MM-dd HH:mm} UTC)"; }
            }
            var ipOut = sources.Count == 1 ? sources[0] : "";
            foreach (var e in run) yield return (e, new Hit(Account: account, SourceIp: ipOut, Detail: detail, Severity: sev));
        }
    }

    private static IEnumerable<(LogEvent, Hit)> Spray(EventBuffer b, DetectionContext c, string channel, int id)
    {
        var (runs, _) = Bursts(Failures(b, channel, id), Source, e => e["TargetUserName"], c.Settings.SprayAccounts, TimeSpan.FromMinutes(c.Settings.SprayMinutes));
        foreach (var run in runs)
        {
            var src = Source(run[0]);
            var accounts = run.Select(e => e["TargetUserName"]).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var detail = $"{accounts.Count} farklı hesaba {run.Count} deneme; örnek: {string.Join(", ", accounts.Take(6))}";
            foreach (var e in run) yield return (e, new Hit(Account: $"({accounts.Count} hesap)", SourceIp: src, Detail: detail));
        }
    }

    private static IEnumerable<(LogEvent, Hit)> Kerberoast(EventBuffer b, DetectionContext c)
    {
        var rc4 = b.Get(Channels.Security, 4769).Where(e =>
            e["TicketEncryptionType"] is "0x17" or "0x18" && IsOk(e["Status"])
            && !e["ServiceName"].EndsWith('$') && !e["ServiceName"].Equals("krbtgt", StringComparison.OrdinalIgnoreCase)
            && !IsMachine(e["TargetUserName"]));
        var (runs, rest) = Bursts(rc4, e => e["TargetUserName"], e => e["ServiceName"], c.Settings.KerberoastServices, TimeSpan.FromHours(1));
        foreach (var run in runs)
        {
            var svcs = run.Select(e => e["ServiceName"]).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var d = $"1 saatte {svcs.Count} farklı servis için RC4 bileti: {string.Join(", ", svcs.Take(6))}";
            foreach (var e in run) yield return (e, new Hit(Account: e["TargetUserName"], SourceIp: NetUtil.Clean(e["IpAddress"]), Detail: d));
        }
        foreach (var e in rest)
            yield return (e, new Hit(Account: e["TargetUserName"], SourceIp: NetUtil.Clean(e["IpAddress"]), Severity: Severity.Dusuk, Detail: $"RC4 bileti: {e["ServiceName"]}"));
    }

    private static HashSet<string> PrivilegedLogonIds(EventBuffer b) =>
        b.Get(Channels.Security, 4672).Where(e => !IsServiceLike(e["SubjectUserName"], e["SubjectUserSid"]))
            .Select(e => e.Computer.ToLowerInvariant() + "|" + e["SubjectLogonId"].ToLowerInvariant()).ToHashSet();

    private static bool IsPrivileged(HashSet<string> ids, LogEvent e) => ids.Contains(e.Computer.ToLowerInvariant() + "|" + e["TargetLogonId"].ToLowerInvariant());

    private static IEnumerable<(LogEvent, Hit)> PrivilegedLogonsFromPublic(EventBuffer b)
    {
        var priv = PrivilegedLogonIds(b);
        foreach (var e in b.Get(Channels.Security, 4624))
        {
            if (e["LogonType"] != "3" || IsServiceLike(e["TargetUserName"], e["TargetUserSid"])) continue;
            var ip = NetUtil.Clean(e["IpAddress"]);
            if (NetUtil.IsPublic(ip) && IsPrivileged(priv, e))
                yield return (e, new Hit(Account: e["TargetUserName"], SourceIp: ip, Detail: $"Ayrıcalıklı ağ oturumu (tip 3), {Or(e["AuthenticationPackageName"], "?")}"));
        }
    }

    private static IEnumerable<(LogEvent, Hit)> Lateral(EventBuffer b, DetectionContext c)
    {
        var priv = PrivilegedLogonIds(b);
        var logons = b.Get(Channels.Security, 4624).Where(e => e["LogonType"] == "3" && !IsServiceLike(e["TargetUserName"], e["TargetUserSid"]) && IsPrivileged(priv, e));
        var (runs, _) = Bursts(logons, e => e["TargetUserName"], e => e.Computer, c.Settings.LateralHosts, TimeSpan.FromMinutes(c.Settings.LateralMinutes));
        foreach (var run in runs)
        {
            var hosts = run.Select(e => e.Computer).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var srcs = run.Select(e => NetUtil.Clean(e["IpAddress"])).Where(x => x.Length > 0).Distinct().ToList();
            var d = $"{hosts.Count} farklı hosta ayrıcalıklı ağ oturumu: {string.Join(", ", hosts.Take(6))}";
            foreach (var e in run) yield return (e, new Hit(Account: e["TargetUserName"], SourceIp: srcs.Count == 1 ? srcs[0] : "", Detail: d, Host: $"({hosts.Count} host)"));
        }
    }

    private static IEnumerable<(LogEvent, Hit)> Rdp(EventBuffer b, DetectionContext c)
    {
        var priv = PrivilegedLogonIds(b);
        var items = new List<(LogEvent E, string Account, string Ip, bool Priv)>();
        foreach (var e in b.Get(Channels.Security, 4624))
            if (e["LogonType"] == "10" && !IsServiceLike(e["TargetUserName"]))
                items.Add((e, e["TargetUserName"], NetUtil.Clean(e["IpAddress"]), IsPrivileged(priv, e)));
        foreach (var e in b.Get(Channels.RdpRcm, 1149))
        {
            var user = e["Param1"]; var ip = NetUtil.Clean(e["Param3"]);
            if (user.Length > 0) items.Add((e, user, ip, false));
        }
        if (items.Count == 0) yield break;

        var start = b.MinUtc; var end = b.MaxUtc;
        var range = end - start;
        var cut = range >= TimeSpan.FromDays(3) ? end - TimeSpan.FromTicks(range.Ticks / 5) : DateTime.MaxValue;
        var first = items.GroupBy(x => (x.Account.ToLowerInvariant(), x.Ip)).ToDictionary(g => g.Key, g => g.Min(x => x.E.TimeUtc));

        foreach (var (e, account, ip, isPriv) in items)
        {
            var acct = account.ToLowerInvariant();
            Severity sev; string why;
            if (NetUtil.IsPublic(ip)) { sev = isPriv ? Severity.Kritik : Severity.Yuksek; why = "internet kaynaklı RDP"; }
            else if (ip is "127.0.0.1" or "::1") { sev = Severity.Orta; why = "loopback üzerinden RDP (tünel olabilir)"; }
            else if (first[(acct, ip)] >= cut && first.Any(kv => kv.Key.Item1 == acct && kv.Key.Item2 != ip && kv.Value < cut))
            { sev = Severity.Orta; why = "hesap için yeni RDP kaynağı"; }
            else { sev = Severity.Dusuk; why = "bilinen iç kaynak"; }
            var what = e.EventId == 1149 ? "RDP kimlik doğrulaması (1149)" : "RDP oturumu (4624 tip 10)";
            yield return (e, new Hit(Account: account, SourceIp: ip, Severity: sev, Detail: $"{what}: {why}" + (isPriv ? ", ayrıcalıklı" : "")));
        }
    }
}
