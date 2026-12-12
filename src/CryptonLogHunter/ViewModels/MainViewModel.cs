using System.Collections.ObjectModel;
using System.Security;
using System.Security.Principal;
using System.Windows;
using Crypton.LogHunter.App.Mvvm;
using Crypton.LogHunter.App.Services;
using Crypton.LogHunter.Core;
using Microsoft.Win32;

namespace Crypton.LogHunter.App.ViewModels;

public enum SourceMode { Yerel, Evtx, Uzak }

public sealed class ChannelOption : ObservableObject
{
    private bool _checked = true;
    private string _state = "";
    public required string Channel { get; init; }
    public string Name => Channels.Short(Channel);
    public bool IsChecked { get => _checked; set => Set(ref _checked, value); }
    public string State { get => _state; set => Set(ref _state, value); }

    private string _short = "…", _kind = "Off";
    public string ShortState { get => _short; private set => Set(ref _short, value); }
    /// <summary>Ok / Warn / Off — rozet rengi için.</summary>
    public string Kind { get => _kind; private set => Set(ref _kind, value); }

    public void Apply(ChannelStatus s)
    {
        State = DetectionEngine.StateText(s);
        (ShortState, Kind) = s.State switch
        {
            ChannelState.Var => ("Hazır", "Ok"),
            ChannelState.ErisimYok => ("Yönetici gerekli", "Warn"),
            ChannelState.Yok => (s.Message.Contains("devre dışı") ? "Kapalı" : "Yok", "Off"),
            _ => ("Hata", "Warn"),
        };
    }
}

public sealed class RuleRow : ObservableObject
{
    private bool _enabled = true;
    private string _status = "Henüz taranmadı";
    private bool _active = true;
    public required Rule Rule { get; init; }
    public bool Enabled { get => _enabled; set => Set(ref _enabled, value); }
    public string Status { get => _status; set => Set(ref _status, value); }
    public bool Active { get => _active; set => Set(ref _active, value); }
}

public sealed class MainViewModel : ObservableObject
{
    private readonly SettingsStore _store;
    private DetectionSettings _settings;
    private CancellationTokenSource? _cts;
    private ScanResult? _result;
    private SecureString? _password;

    public MainViewModel(SettingsStore store)
    {
        _store = store;
        _settings = store.Load();
        foreach (var c in Channels.All) ChannelOptions.Add(new ChannelOption { Channel = c });
        foreach (var r in RuleCatalog.All)
            Rules.Add(new RuleRow { Rule = r, Enabled = !_settings.DisabledRules.Contains(r.Id, StringComparer.OrdinalIgnoreCase) });
        LoadSettingsFields();

        ScanCommand = new AsyncCommand(ScanAsync, () => !IsScanning);
        CancelCommand = new RelayCommand(CancelScan, () => IsScanning);
        AddEvtxCommand = new RelayCommand(AddEvtx);
        ClearEvtxCommand = new RelayCommand(() => EvtxFiles.Clear(), () => EvtxFiles.Count > 0);
        ExportCommand = new RelayCommand(p => Export(p as string ?? "md"), _ => _result != null);
        SaveSettingsCommand = new RelayCommand(SaveSettings);
        ResetKeywordsCommand = new RelayCommand(() => { var d = new DetectionSettings(); StrongKeywordsText = Lines(d.StrongKeywords); KeywordsText = Lines(d.Keywords); });
        ProbeCommand = new AsyncCommand(ProbeAsync);
        EvtxFiles.CollectionChanged += (_, _) => Raise(nameof(HasEvtx));
        IsAdmin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        _ = ProbeAsync();
    }

    public ObservableCollection<ChannelOption> ChannelOptions { get; } = [];
    public ObservableCollection<string> EvtxFiles { get; } = [];
    public bool HasEvtx => EvtxFiles.Count > 0;
    public ObservableCollection<Finding> Findings { get; } = [];
    public ObservableCollection<RuleRow> Rules { get; } = [];
    public string[] TimeRanges { get; } = ["Son 24 saat", "Son 7 gün", "Son 30 gün", "Son 90 gün", "Tümü", "Özel aralık"];

    public AsyncCommand ScanCommand { get; }
    public RelayCommand CancelCommand { get; }
    public RelayCommand AddEvtxCommand { get; }
    public RelayCommand ClearEvtxCommand { get; }
    public RelayCommand ExportCommand { get; }
    public RelayCommand SaveSettingsCommand { get; }
    public RelayCommand ResetKeywordsCommand { get; }
    public AsyncCommand ProbeCommand { get; }

    public bool IsAdmin { get; }
    public string AdminNote => IsAdmin ? "Yönetici olarak çalışıyor." : "Security günlüğünü okumak için uygulamayı yönetici olarak çalıştırın.";

    private SourceMode _mode = SourceMode.Yerel;
    public SourceMode Mode
    {
        get => _mode;
        set
        {
            if (!Set(ref _mode, value)) return;
            Raise(nameof(IsEvtx)); Raise(nameof(IsRemote)); Raise(nameof(ShowChannels));
            if (value == SourceMode.Evtx && SelectedRange == 1) SelectedRange = 4;
        }
    }
    public bool IsEvtx => Mode == SourceMode.Evtx;
    public bool IsRemote => Mode == SourceMode.Uzak;
    public bool ShowChannels => Mode != SourceMode.Evtx;

    private string _remoteComputer = "", _remoteDomain = "", _remoteUser = "";
    public string RemoteComputer { get => _remoteComputer; set { if (Set(ref _remoteComputer, value)) RemoteState.Clear(); } }
    public string RemoteDomain { get => _remoteDomain; set => Set(ref _remoteDomain, value); }
    public string RemoteUser { get => _remoteUser; set => Set(ref _remoteUser, value); }
    public FieldState RemoteState { get; } = new();
    public FieldState EvtxState { get; } = new();
    public FieldState RangeState { get; } = new();

    /// <summary>Parola yalnızca bellekte tutulur; diske/ayarlara yazılmaz.</summary>
    public void SetPassword(SecureString pw) { _password?.Dispose(); _password = pw.Length > 0 ? pw.Copy() : null; }

    private int _range = 1;
    public int SelectedRange { get => _range; set { if (Set(ref _range, value)) { Raise(nameof(IsCustomRange)); RangeState.Clear(); } } }
    public bool IsCustomRange => SelectedRange == 5;
    private string _from = DateTime.Today.AddDays(-7).ToString("yyyy-MM-dd"), _to = DateTime.Today.ToString("yyyy-MM-dd");
    public string CustomFrom { get => _from; set { if (Set(ref _from, value)) RangeState.Clear(); } }
    public string CustomTo { get => _to; set { if (Set(ref _to, value)) RangeState.Clear(); } }

    private static DateTime? ParseDate(string s) =>
        DateTime.TryParseExact(s.Trim(), "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeLocal, out var d) ? d : null;

    private bool _scanning;
    public bool IsScanning { get => _scanning; private set => Set(ref _scanning, value); }
    private string _status = "Hazır. Kaynağı ve aralığı seçip taramayı başlatın.";
    public string Status { get => _status; set => Set(ref _status, value); }
    private string _summary = "Henüz tarama yapılmadı.";
    public string Summary { get => _summary; set => Set(ref _summary, value); }

    private bool _noise;
    public bool NoiseMode { get => _noise; set { if (Set(ref _noise, value)) RefreshFindings(); } }

    private Finding? _selected;
    public Finding? SelectedFinding { get => _selected; set => Set(ref _selected, value); }

    // ───── ayarlar alanları ─────
    private string _accounts = "", _hosts = "", _paths = "", _ips = "", _signers = "", _strong = "", _keywords = "";
    public string AllowAccounts { get => _accounts; set => Set(ref _accounts, value); }
    public string AllowHosts { get => _hosts; set => Set(ref _hosts, value); }
    public string AllowPaths { get => _paths; set => Set(ref _paths, value); }
    public string AllowIps { get => _ips; set => Set(ref _ips, value); }
    public string AllowSigners { get => _signers; set => Set(ref _signers, value); }
    public string StrongKeywordsText { get => _strong; set => Set(ref _strong, value); }
    public string KeywordsText { get => _keywords; set => Set(ref _keywords, value); }
    private string _bf = "", _bfMin = "", _spray = "", _sprayMin = "", _kerb = "", _lat = "", _latMin = "", _corr = "";
    public string BruteForceCount { get => _bf; set => Set(ref _bf, value); }
    public string BruteForceMinutes { get => _bfMin; set => Set(ref _bfMin, value); }
    public string SprayAccounts { get => _spray; set => Set(ref _spray, value); }
    public string SprayMinutes { get => _sprayMin; set => Set(ref _sprayMin, value); }
    public string KerberoastServices { get => _kerb; set => Set(ref _kerb, value); }
    public string LateralHosts { get => _lat; set => Set(ref _lat, value); }
    public string LateralMinutes { get => _latMin; set => Set(ref _latMin, value); }
    public string CorrelationMinutes { get => _corr; set => Set(ref _corr, value); }
    public FieldState ThresholdState { get; } = new();
    public string DataDir => _store.DataDir;

    private static string Lines(IEnumerable<string> l) => string.Join(Environment.NewLine, l);
    private static List<string> FromLines(string s) =>
        s.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    private void LoadSettingsFields()
    {
        var s = _settings;
        AllowAccounts = Lines(s.Allowlist.Accounts); AllowHosts = Lines(s.Allowlist.Hosts); AllowPaths = Lines(s.Allowlist.Paths);
        AllowIps = Lines(s.Allowlist.Ips); AllowSigners = Lines(s.Allowlist.Signers);
        StrongKeywordsText = Lines(s.StrongKeywords); KeywordsText = Lines(s.Keywords);
        BruteForceCount = s.BruteForceCount.ToString(); BruteForceMinutes = s.BruteForceMinutes.ToString();
        SprayAccounts = s.SprayAccounts.ToString(); SprayMinutes = s.SprayMinutes.ToString();
        KerberoastServices = s.KerberoastServices.ToString(); LateralHosts = s.LateralHosts.ToString(); LateralMinutes = s.LateralMinutes.ToString();
        CorrelationMinutes = s.CorrelationMinutes.ToString();
    }

    private bool TryBuildSettings(out DetectionSettings s)
    {
        s = _settings.Clone();
        ThresholdState.Clear();
        int P(string v, string name, int min, int max)
        {
            if (!int.TryParse(v.Trim(), out var n) || n < min || n > max) throw new UserException($"{name} {min}–{max} arasında bir tam sayı olmalı.");
            return n;
        }
        try
        {
            s.BruteForceCount = P(BruteForceCount, "Kaba kuvvet eşiği", 2, 10000);
            s.BruteForceMinutes = P(BruteForceMinutes, "Kaba kuvvet penceresi", 1, 1440);
            s.SprayAccounts = P(SprayAccounts, "Püskürtme hesap eşiği", 2, 10000);
            s.SprayMinutes = P(SprayMinutes, "Püskürtme penceresi", 1, 1440);
            s.KerberoastServices = P(KerberoastServices, "Kerberoasting servis eşiği", 2, 1000);
            s.LateralHosts = P(LateralHosts, "Yanal hareket host eşiği", 2, 1000);
            s.LateralMinutes = P(LateralMinutes, "Yanal hareket penceresi", 1, 1440);
            s.CorrelationMinutes = P(CorrelationMinutes, "Korelasyon penceresi", 1, 43200);
        }
        catch (UserException ex) { ThresholdState.Fail(ex.Message); return false; }
        s.Allowlist = new Allowlist
        {
            Accounts = FromLines(AllowAccounts), Hosts = FromLines(AllowHosts), Paths = FromLines(AllowPaths),
            Ips = FromLines(AllowIps), Signers = FromLines(AllowSigners),
        };
        s.StrongKeywords = FromLines(StrongKeywordsText);
        s.Keywords = FromLines(KeywordsText);
        s.DisabledRules = Rules.Where(r => !r.Enabled).Select(r => r.Rule.Id).ToList();
        return true;
    }

    private void SaveSettings()
    {
        if (!TryBuildSettings(out var s)) return;
        _store.Save(s);
        _settings = s;
        Status = "Ayarlar kaydedildi. Değişiklikler bir sonraki taramada uygulanır.";
    }

    private async Task ProbeAsync()
    {
        try
        {
            var st = await Task.Run(() => EventSource.ProbeLocal(Channels.All));
            foreach (var s in st)
            {
                var o = ChannelOptions.First(c => c.Channel == s.Channel);
                o.Apply(s);
                if (s.State == ChannelState.Yok) o.IsChecked = false;
            }
        }
        catch { }
    }

    private void AddEvtx()
    {
        var dlg = new OpenFileDialog { Filter = "Olay günlüğü (*.evtx)|*.evtx", Multiselect = true, Title = ".evtx dosyalarını seçin" };
        if (dlg.ShowDialog() != true) return;
        foreach (var f in dlg.FileNames) if (!EvtxFiles.Contains(f)) EvtxFiles.Add(f);
        EvtxState.Clear();
    }

    private ScanRequest? BuildRequest()
    {
        DateTime? from = null, to = null;
        switch (SelectedRange)
        {
            case 0: from = DateTime.UtcNow.AddHours(-24); break;
            case 1: from = DateTime.UtcNow.AddDays(-7); break;
            case 2: from = DateTime.UtcNow.AddDays(-30); break;
            case 3: from = DateTime.UtcNow.AddDays(-90); break;
            case 5:
                var f = ParseDate(CustomFrom); var t = ParseDate(CustomTo);
                if (f == null || t == null || f > t) { RangeState.Fail("Tarihleri YYYY-AA-GG biçiminde girin; başlangıç bitişten sonra olamaz."); return null; }
                from = f.Value.ToUniversalTime(); to = t.Value.AddDays(1).ToUniversalTime();
                break;
        }
        var channels = ChannelOptions.Where(c => c.IsChecked).Select(c => c.Channel).ToList();
        switch (Mode)
        {
            case SourceMode.Evtx:
                if (EvtxFiles.Count == 0) { EvtxState.Fail("En az bir .evtx dosyası ekleyin."); return null; }
                return new ScanRequest { EvtxFiles = [.. EvtxFiles], FromUtc = from, ToUtc = to };
            case SourceMode.Uzak:
                if (string.IsNullOrWhiteSpace(RemoteComputer)) { RemoteState.Fail("Bilgisayar adı zorunludur."); return null; }
                return new ScanRequest
                {
                    ChannelList = channels, FromUtc = from, ToUtc = to,
                    Remote = new RemoteTarget
                    {
                        Computer = RemoteComputer.Trim(), Domain = NullIfEmpty(RemoteDomain), User = NullIfEmpty(RemoteUser), Password = _password?.Copy(),
                    },
                };
            default:
                return new ScanRequest { ChannelList = channels, FromUtc = from, ToUtc = to };
        }
    }

    private static string? NullIfEmpty(string s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

    private async Task ScanAsync()
    {
        if (!TryBuildSettings(out var settings)) { Status = "Ayarlar sekmesinde hatalı eşik değeri var."; return; }
        var req = BuildRequest();
        if (req == null) return;
        IsScanning = true;
        _cts = new CancellationTokenSource();
        Status = "Taranıyor…";
        var progress = new Progress<long>(n => Status = $"Taranıyor… {n:N0} ilgili olay okundu.");
        try
        {
            var ct = _cts.Token;
            _result = await Task.Run(() => ScanRunner.Run(req, settings, progress, ct), ct);
            ApplyResult(_result);
        }
        catch (OperationCanceledException) { Status = "Tarama iptal edildi."; }
        finally
        {
            req.Remote?.Dispose();
            IsScanning = false;
            _cts?.Dispose(); _cts = null;
            CommandManagerRefresh();
        }
    }

    private static void CommandManagerRefresh() => System.Windows.Input.CommandManager.InvalidateRequerySuggested();

    private void ApplyResult(ScanResult r)
    {
        foreach (var row in Rules)
        {
            var c = r.Coverage.FirstOrDefault(x => x.Rule.Id == row.Rule.Id);
            row.Active = c?.Active ?? false;
            row.Status = c == null ? "Devre dışı" : c.Message;
        }
        foreach (var o in ChannelOptions)
            if (o.IsChecked && r.Channels.TryGetValue(o.Channel, out var s) && Mode != SourceMode.Evtx) o.Apply(s);
        RefreshFindings();
        var off = r.Coverage.Count(c => !c.Active);
        var denied = r.Channels.Values.Any(c => c.Channel == Channels.Security && c.State == ChannelState.ErisimYok);
        Status = $"Tamamlandı: {r.EventsRead:N0} ilgili olay okundu, {r.Findings.Count(f => f.Severity >= Severity.Orta)} bulgu, {r.Suppressed} eşleşme izin listesiyle bastırıldı, {off} kural kapsam dışı."
                 + (denied ? " Security günlüğüne erişim reddedildi: yönetici olarak çalıştırın." : "")
                 + (r.Warnings.Count > 0 ? " " + string.Join(" ", r.Warnings) : "");
    }

    private void RefreshFindings()
    {
        Findings.Clear();
        if (_result == null) return;
        var list = _result.Visible(NoiseMode);
        foreach (var f in list.Take(NoiseMode ? 20000 : int.MaxValue)) Findings.Add(f);
        SelectedFinding = Findings.FirstOrDefault();
        var hi = list.Count(f => f.Severity >= Severity.Yuksek);
        var off = _result.Coverage.Count(c => !c.Active);
        Summary = NoiseMode
            ? $"Gürültü modu: {list.Count:N0} ham eşleşme (Düşük/Bilgi dahil, korelasyonsuz)."
            : list.Count == 0
                ? $"Anlamlı bulgu yok. {off} kural kapsam dışı — kapalı denetim 'temiz' demek değildir; 'Kurallar ve kapsam' sekmesine bakın."
                : $"{list.Count} bulgu ({hi} Kritik/Yüksek) · {_result.SourceText} · {off} kural kapsam dışı";
    }

    public void CancelScan() { try { _cts?.Cancel(); } catch (ObjectDisposedException) { } }

    private void Export(string kind)
    {
        if (_result == null) return;
        var (filter, ext) = kind switch
        {
            "csv" => ("CSV (*.csv)|*.csv", ".csv"),
            "html" => ("HTML (*.html)|*.html", ".html"),
            _ => ("Markdown (*.md)|*.md", ".md"),
        };
        var dlg = new SaveFileDialog { Filter = filter, FileName = $"loghunter-{DateTime.Now:yyyyMMdd-HHmm}{ext}" };
        if (dlg.ShowDialog() != true) return;
        Reports.Write(dlg.FileName, _result, NoiseMode);
        Status = "Rapor yazıldı: " + dlg.FileName;
    }

    public void CopySample()
    {
        if (SelectedFinding?.SampleXml is { Length: > 0 } x) Clipboard.SetText(x);
    }
}
