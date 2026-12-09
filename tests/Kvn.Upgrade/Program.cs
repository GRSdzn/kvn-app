using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Threading;
using Kvn.Windows;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        string installation = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "KVN");
        if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted" ||
            !WindowsTunnel.IsElevated() || Directory.Exists(installation))
            throw new InvalidOperationException("Run the installation check on a clean, elevated GitHub-hosted Windows runner.");

        if (GitHubUpdates.Version != new Version(1, 0, 0, 0) ||
            args is not [var tag] || !tag.StartsWith('v') || !GitHubUpdates.TryVersion(tag[1..], out var expected))
            throw new InvalidOperationException("Expected the published v1.0.0 client and a stable target tag.");

        var application = new UpgradeApplication { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        foreach (string file in new[] { "Interface.xaml", "Shell.xaml" })
            application.Resources.MergedDictionaries.Add(new ResourceDictionary
                { Source = new Uri("/Kvn.Windows;component/" + file, UriKind.Relative) });

        string profile = Path.Combine(Path.GetTempPath(), "KVN.Upgrade." + Guid.NewGuid().ToString("N"));
        var window = new MainWindow(profile) { ShowInTaskbar = false };
        var deadline = Stopwatch.StartNew();
        int actions = 0;
        string? failure = null;
        var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(100) };
        timer.Tick += (_, _) =>
        {
            if (application.Windows.OfType<UpdateDialog>().SingleOrDefault() is not { } dialog) return;
            var action = (Button)dialog.FindName("Action");
            string stage = ((TextBlock)dialog.FindName("Stage")).Text;
            if (deadline.Elapsed > TimeSpan.FromMinutes(3) ||
                stage is "Обновление не завершилось" or "Обновление не требуется" or "Операция остановлена")
            {
                string details = ((TextBlock)dialog.FindName("Details")).Text;
                failure = $"Update stopped at step {actions}, {stage} {details}";
                timer.Stop();
                dialog.Close();
                return;
            }

            if (!action.IsEnabled) return;
            string label = expected.ToString(3);
            if ((actions == 0 && stage == $"Доступна версия {label}" && Equals(action.Content, "Скачать обновление")) ||
                (actions == 1 && stage == $"Версия {label} готова" && Equals(action.Content, "Перезапустить KVN")))
            {
                Console.WriteLine(stage);
                actions++;
                action.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            }
        };
        try
        {
            window.Show();
            ((RadioButton)window.FindName("SettingsNav")).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            timer.Start();
            ((Button)window.FindName("UpdatesButton")).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            if (failure is not null) throw new InvalidOperationException(failure);
            if (actions != 2 || window.IsVisible || UpdateInstallation.Default.ReadCurrent() is not { } current || current.Version != expected)
                throw new InvalidOperationException("The update dialog did not complete installation and close v1.0.0.");

            string executable = Path.Combine(UpdateInstallation.Default.Location(current), "Kvn.Windows.exe");
            bool running = false;
            foreach (Process process in Process.GetProcessesByName("Kvn.Windows"))
            {
                using (process)
                    running |= string.Equals(process.MainModule?.FileName, executable, StringComparison.OrdinalIgnoreCase);
            }
            if (!running) throw new InvalidOperationException("The installed executable is not running.");
            Console.WriteLine($"KVN 1.0.0 → {expected.ToString(3)} installed through the built-in dialog. The new executable is running.");
        }
        finally
        {
            timer.Stop();
            if (window.IsVisible) window.Close();
            application.Shutdown();
        }
    }

    private sealed class UpgradeApplication : App
    {
        protected override void OnStartup(StartupEventArgs e) { }
    }
}
