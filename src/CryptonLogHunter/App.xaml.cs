using System.Runtime.InteropServices;
using System.Windows;
using Crypton.LogHunter.App.Mvvm;
using Crypton.LogHunter.App.Services;
using Crypton.LogHunter.App.ViewModels;
using Crypton.LogHunter.Core;

namespace Crypton.LogHunter.App;

public partial class App : Application
{
    private Mutex? _single;
    private MainViewModel? _vm;
    private bool _exiting;

    [DllImport("kernel32.dll")]
    private static extern bool AttachConsole(int pid);

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args.Length > 0)
        {
            Shutdown(RunCli(e.Args));
            return;
        }

        _single = new Mutex(true, @"Local\CryptonLogHunter.SingleInstance", out var first);
        if (!first)
        {
            MessageBox.Show("Crypton LogHunter zaten çalışıyor.", "Crypton LogHunter", MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown();
            return;
        }
        DispatcherUnhandledException += (_, args) =>
        {
            args.Handled = true;
            Dialogs.Info("Hata", ErrorText(args.Exception), error: true);
        };
        AsyncCommand.ErrorHandler = ex => Dialogs.Info("Hata", ErrorText(ex), error: true);

        _vm = new MainViewModel(new SettingsStore());
        var w = new MainWindow { DataContext = _vm };
        MainWindow = w;
        w.Closing += OnClosing;
        SessionEnding += (_, _) => ExitApp();
        w.Show();
    }

    public static string ErrorText(Exception ex) => ex switch
    {
        UserException => ex.Message,
        UnauthorizedAccessException => "Erişim reddedildi. Security günlüğü ve uzak bilgisayarlar için yönetici yetkisi gerekir.",
        System.Diagnostics.Eventing.Reader.EventLogException el => "Olay günlüğü okunamadı: " + el.Message,
        IOException io => "Dosya işlemi başarısız: " + io.Message,
        _ => "Beklenmeyen hata: " + ex.Message,
    };

    /// <summary>Başsız mod: tarar, isteğe bağlı rapor yazar; Kritik/Yüksek bulgu varsa 2 döner.</summary>
    private static int RunCli(string[] args)
    {
        AttachConsole(-1);
        try
        {
            var o = CliParser.Parse(args);
            if (o.Help) { Console.WriteLine(CliParser.Usage); return CliExitCodes.Ok; }
            using var cts = new CancellationTokenSource();
            Console.CancelKeyPress += (_, a) => { a.Cancel = true; cts.Cancel(); };
            var req = ScanRunner.FromCli(o);
            var r = Task.Run(() => ScanRunner.Run(req, new SettingsStore().Load(), null, cts.Token)).GetAwaiter().GetResult();
            var visible = r.Visible(o.Noise);
            Console.WriteLine();
            Console.WriteLine($"Crypton LogHunter: {r.SourceText}");
            Console.WriteLine($"  {r.EventsRead:N0} ilgili olay okundu; {r.Findings.Count(f => f.Severity >= Severity.Orta)} bulgu ({r.HighCount} Kritik/Yüksek); {r.Suppressed} eşleşme bastırıldı.");
            foreach (var f in r.Visible(false).Take(25))
                Console.WriteLine($"  [{f.SeverityText}] {f.RuleId} {f.Title} — {f.Account} @ {f.Host} ×{f.Count} ({f.LastUtc:yyyy-MM-dd HH:mm} UTC)");
            foreach (var c in r.Coverage.Where(c => !c.Active))
                Console.WriteLine($"  (kapsam dışı) {c.Rule.Id} {c.Rule.Title}");
            foreach (var ch in r.Channels.Values.Where(c => c.State == ChannelState.ErisimYok))
                Console.WriteLine($"  Uyarı: {ch.Channel} günlüğüne erişim reddedildi (yönetici olarak çalıştırın).");
            if (o.ReportPath != null)
            {
                Reports.Write(o.ReportPath, r, o.Noise);
                Console.WriteLine($"  Rapor: {Path.GetFullPath(o.ReportPath)}");
            }
            return r.HighCount > 0 ? CliExitCodes.HighFindings : CliExitCodes.Ok;
        }
        catch (UserException ex) when (args.Length > 0)
        {
            Console.Error.WriteLine(ex.Message);
            Console.Error.WriteLine(CliParser.Usage);
            return CliExitCodes.Usage;
        }
        catch (OperationCanceledException)
        {
            Console.Error.WriteLine("İptal edildi.");
            return CliExitCodes.Error;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ErrorText(ex));
            return CliExitCodes.Error;
        }
    }

    private void OnClosing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        if (_exiting) return;
        e.Cancel = true;
        Dispatcher.BeginInvoke(ExitApp);
    }

    private void ExitApp()
    {
        if (_exiting) return;
        _exiting = true;
        try { _vm?.CancelScan(); } catch { }
        try { MainWindow?.Close(); } catch { }
        Shutdown();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try { _single?.ReleaseMutex(); } catch { }
        base.OnExit(e);
        Environment.Exit(e.ApplicationExitCode);
    }
}
