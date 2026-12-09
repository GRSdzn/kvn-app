using System.Security.Cryptography;
using System.Text;
using System.Windows;

namespace Kvn.Windows;

public partial class App : Application
{
    private Mutex? windowInstance;
    private EventWaitHandle? showSignal;
    private RegisteredWaitHandle? showListener;
    private ResourceDictionary? palette;
    private InterfaceTheme currentTheme;

    internal void ApplyTheme(InterfaceTheme theme)
    {
        var dictionaries = Resources.MergedDictionaries;
        palette ??= dictionaries.Single(dictionary =>
            dictionary.Source?.OriginalString.EndsWith("Themes/Rose.xaml", StringComparison.Ordinal) == true);
        if (theme != currentTheme)
        {
            var next = new ResourceDictionary
            {
                Source = new Uri($"/Kvn.Windows;component/Themes/{theme}.xaml", UriKind.Relative)
            };
            dictionaries[dictionaries.IndexOf(palette)] = next;
            palette = next;
            currentTheme = theme;
        }
#pragma warning disable WPF0001 // Use native WPF colors for caption bars, scrollbars, and menus.
        ThemeMode = theme == InterfaceTheme.Light ? ThemeMode.Light : ThemeMode.Dark;
#pragma warning restore WPF0001
    }

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        string? updateReady = e.Args is ["--update-ready", var id] && Guid.TryParseExact(id, "N", out _) ? id : null;
        if (updateReady is null && UpdateInstallation.Default.TryLaunchNewer(GitHubUpdates.Version, e.Args))
        {
            Shutdown();
            return;
        }
        if (updateReady is not null)
        {
            try
            {
                await WindowsTunnel.VerifiedCore(System.IO.Path.Combine(AppContext.BaseDirectory, "xray"), CancellationToken.None);
            }
            catch (Exception ex) when (ex is System.IO.IOException or System.IO.InvalidDataException or InvalidOperationException
                or UnauthorizedAccessException)
            {
                Shutdown(1);
                return;
            }
        }
        bool releaseLock = e.Args.Contains("--release-lock");
        if (!releaseLock)
        {
            string directory = AppContext.BaseDirectory.ToUpperInvariant();
            string suffix = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(directory)))[..16];
            // The second launch can only raise the existing window.
            showSignal = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\KVN.Show." + suffix);
            windowInstance = new Mutex(false, @"Local\KVN.Window." + suffix, out bool primary);
            if (!primary)
            {
                showSignal.Set();
                Shutdown();
                return;
            }
        }

        var window = new MainWindow(ClientStorage.DefaultRoot, useTray: !releaseLock);
        MainWindow = window;
        if (updateReady is not null)
            window.ContentRendered += SignalReady;
        if (showSignal is not null)
            showListener = ThreadPool.RegisterWaitForSingleObject(showSignal,
                (_, _) => Dispatcher.BeginInvoke(window.OpenFromTray), null, Timeout.Infinite, executeOnlyOnce: false);
        window.Show();

        void SignalReady(object? sender, EventArgs args)
        {
            window.ContentRendered -= SignalReady;
            try
            {
                using var ready = EventWaitHandle.OpenExisting(UpdateInstallation.ReadyPrefix + updateReady);
                ready.Set();
            }
            catch (WaitHandleCannotBeOpenedException) { }
        }
    }

    protected override void OnSessionEnding(SessionEndingCancelEventArgs e)
    {
        if (MainWindow is MainWindow window) window.AllowSessionExit();
        base.OnSessionEnding(e);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        showListener?.Unregister(null);
        showSignal?.Dispose();
        windowInstance?.Dispose();
        base.OnExit(e);
    }
}
