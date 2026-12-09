using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using Microsoft.Win32;

namespace Kvn.Windows;

public partial class MainWindow : Window
{
    private readonly ObservableCollection<LocalRule> localRules = [];
    private readonly ObservableCollection<ExecutableEntry> directApps = [];
    private readonly ObservableCollection<string> events = [];
    private readonly List<FeedView> feeds = [];
    private readonly HashSet<string> favorites = new(StringComparer.Ordinal);
    private readonly ClientStorage storage;
    private readonly XrayRuntime runtime = new();
    private readonly VpnHealth health = new();
    private readonly ReconnectSchedule retries = new();
    private readonly CancellationTokenSource lifetime = new();
    private readonly DispatcherTimer monitor;
    private readonly DispatcherTimer trafficTimer;
    private readonly DispatcherTimer reconnectTimer;
    private readonly TrayIcon? tray;
    private InterfaceTheme appearance;
    private Guid? selectedFeedId;
    private string? selectedNodeId;
    private Guid? activeFeedId;
    private string? activeName;
    private ClientSettings? activeSettings;
    private VlessNode? activeNode;
    private RoutingProfile? activeRouting;
    private LaunchPlan? lastWorkingPlan;
    private PreparedUpdate? stagedUpdate;
    private TrafficRoutes? overviewRoutes;
    private IPAddress? activeAddress;
    private bool reconnecting;
    private bool keepConnected;
    private bool busy;
    private bool ready;
    private bool modal;
    private bool trafficVerified;
    private bool canCancel, cancelRequested, closeWhenIdle;
    private bool exitWhenIdle, closeAllowed;
    private CancellationTokenSource? activeOperation;
    private CancellationTokenSource? healthProbe;
    private WindowState restoreState = WindowState.Normal;
    private FrameworkElement? currentPage;
    private bool loaderSpinning;
    private bool? firewallArmed;
    private string? phase;
    private string? connectionIssue;
    private int? editingRule;
    private NetworkInterface? trafficAdapter;
    private (long In, long Out, long At)? trafficSample;
    private const string StartupValue = "KVN";
    private const string StartupKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private static readonly string CoreFolder = Path.Combine(AppContext.BaseDirectory, "xray");
    private static readonly string WindowsApp = Path.Combine(AppContext.BaseDirectory, "Kvn.Windows.exe");
    private static readonly string StartupCommand =
        $"\"{Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe")}\" -NoProfile -WindowStyle Hidden -Command \"Start-Process -Verb RunAs -FilePath '{WindowsApp.Replace("'", "''")}'\"";

    public MainWindow() : this(ClientStorage.DefaultRoot, useTray: true) { }

    internal MainWindow(string settingsRoot, bool useTray = false)
    {
        storage = new(settingsRoot);
        InitializeComponent();
        LocalRulesList.ItemsSource = localRules;
        ApplicationsList.ItemsSource = directApps;
        EventLog.ItemsSource = events;
        SortPicker.SelectedIndex = 0;
        ModePicker.SelectedIndex = 0;
        try
        {
            var settings = WorkspaceSettings.Load(storage);
            feeds.AddRange(settings.Feeds.Select(record => new FeedView(record)));
            selectedFeedId = settings.SelectedFeed ?? feeds.FirstOrDefault()?.Id;
            selectedNodeId = settings.SelectedNode;
            foreach (var rule in settings.Rules) localRules.Add(rule);
            foreach (string path in settings.DirectApplications ?? []) directApps.Add(new ExecutableEntry(path));
            favorites.UnionWith(settings.Favorites);
            AutoReconnectToggle.IsChecked = settings.AutoReconnect;
            ModePicker.SelectedIndex = settings.RouteApplications ? 2 : settings.ForceFull ? 1 : 0;
            if (Enum.IsDefined(settings.Theme)) appearance = settings.Theme;
        }
        catch (Exception ex) when (ex is IOException or CryptographicException or System.Text.Json.JsonException)
        {
            ShowStatus("Не удалось открыть сохранённые настройки Windows.", true);
        }
        ThemePicker.SelectedValue = appearance.ToString();
        if (Application.Current is App app) app.ApplyTheme(appearance);
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(StartupKey);
            StartupToggle.IsChecked = IsOwnStartupCommand(key?.GetValue(StartupValue));
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
        {
            StartupToggle.IsEnabled = false;
        }
        RefreshProtectionState();
        CoreDetail.Text = "Xray 26.11.9 · Wintun · IPv4 и IPv6.";
        AppVersion.Text = $"Версия {GitHubUpdates.Version.ToString(3)} · GitHub Releases";
        monitor = new DispatcherTimer(TimeSpan.FromSeconds(15), DispatcherPriority.Background, Tick, Dispatcher);
        trafficTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        trafficTimer.Tick += (_, _) => ReadTraffic();
        reconnectTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        reconnectTimer.Tick += ReconnectTick;
        if (useTray)
        {
            tray = new TrayIcon(OpenFromTray, async () => await ToggleVpn(), async () => await ExitFromTray());
            CloseButton.ToolTip = "Скрыть в область уведомлений";
            AutomationProperties.SetName(CloseButton, "Скрыть в область уведомлений");
        }
        ready = true;
        currentPage = HomePage;
        RefreshViews();
        UpdateRules();
        UpdateState();
        Loaded += async (_, _) =>
        {
            FadeIn(ConnectionStatus, .7, 210);
            UpdatePowerMotion();
            var args = Environment.GetCommandLineArgs();
            if (args.Contains("--release-lock"))
                await RunUi(Disconnect, "Отключение…");
        };
        monitor.Start();
        IsVisibleChanged += (_, _) => UpdatePowerMotion();
        Closing += (_, args) =>
        {
            if (closeAllowed) return;
            if (tray is not null)
            {
                args.Cancel = true;
                if (!modal) Hide();
                return;
            }
            if (!busy) return;
            args.Cancel = true;
            closeWhenIdle = true;
            if (canCancel) RequestCancel();
        };
        Closed += (_, _) =>
        {
            monitor.Stop();
            trafficTimer.Stop();
            reconnectTimer.Stop();
            lifetime.Cancel();
            tray?.Dispose();
            runtime.Dispose();
        };
    }

    private FeedView? SelectedFeed => feeds.FirstOrDefault(feed => feed.Id == selectedFeedId);
    private ServerView? SelectedServer => SelectedFeed?.Servers.FirstOrDefault(server => server.Id == selectedNodeId)
        ?? SelectedFeed?.Servers.FirstOrDefault();
    private bool ForceFull => ModePicker.SelectedIndex != 0;
    private bool RouteApplications => ModePicker.SelectedIndex == 2;

    private WorkspaceSettings CaptureWorkspace(InterfaceTheme? theme = null) =>
        new WorkspaceSettings(feeds.Select(feed => feed.Record).ToArray(), selectedFeedId, selectedNodeId,
            localRules.ToArray(), ForceFull, favorites.ToArray(), directApps.Select(app => app.Path).ToArray(), RouteApplications,
            AutoReconnectToggle.IsChecked == true, theme ?? appearance);

    private void SaveWorkspace(InterfaceTheme? theme = null) =>
        storage.SaveProtected(WorkspaceSettings.FileName, CaptureWorkspace(theme));

    private void ThemeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!ready || ThemePicker.SelectedValue is not string value ||
            !Enum.TryParse<InterfaceTheme>(value, out var theme) || theme == appearance) return;
        try
        {
            SaveWorkspace(theme);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
        {
            ThemePicker.SelectedValue = appearance.ToString();
            ShowStatus("Не удалось сохранить тему оформления.", true);
            return;
        }
        appearance = theme;
        if (Application.Current is App app) app.ApplyTheme(appearance);
    }

    private void Window_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (Rail is null || HomeEmpty is null) return;
        bool compact = ActualWidth < 830;
        Tag = compact ? "Compact" : "Standard";
        Rail.Width = new GridLength(compact ? 175 : 208);
        RuntimeState.SetResourceReference(TextBlock.FontSizeProperty, compact ? "PageSize" : "StatusSize");
        ConnectionStatus.Margin = compact ? new Thickness(12, 1, 0, 0) : new Thickness(16, 1, 41, 0);
    }

    private void Window_StateChanged(object? sender, EventArgs e)
    {
        if (MaximizeIcon is null) return;
        if (WindowState != WindowState.Minimized) restoreState = WindowState;
        bool maximized = WindowState == WindowState.Maximized;
        MaximizeIcon.Data = Geometry.Parse(maximized ? "M7,4 L21,4 21,17 M4,7 L18,7 18,21 4,21 Z" : "M4,4 L20,4 20,20 4,20 Z");
        string action = maximized ? "Восстановить" : "Развернуть";
        MaximizeButton.ToolTip = action;
        AutomationProperties.SetName(MaximizeButton, action);
        UpdatePowerMotion();
    }

    private void Minimize_Click(object sender, RoutedEventArgs e) => SystemCommands.MinimizeWindow(this);
    private void Maximize_Click(object sender, RoutedEventArgs e)
    {
        if (WindowState == WindowState.Maximized) SystemCommands.RestoreWindow(this);
        else SystemCommands.MaximizeWindow(this);
    }
    private void Close_Click(object sender, RoutedEventArgs e) => SystemCommands.CloseWindow(this);

    internal void AllowSessionExit() => closeAllowed = true;

    internal void OpenFromTray()
    {
        if (closeAllowed || lifetime.IsCancellationRequested) return;
        if (!IsVisible) Show();
        if (WindowState == WindowState.Minimized) WindowState = restoreState;
        Activate();
    }

    private async Task ExitFromTray()
    {
        if (closeAllowed || modal) return;
        StopRetries();
        if (busy)
        {
            exitWhenIdle = true;
            if (canCancel) RequestCancel();
            return;
        }
        exitWhenIdle = false;
        if (runtime.Running && activeSettings is not null)
        {
            bool stopped = false;
            await RunUi(async token =>
            {
                await Disconnect(token);
                stopped = true;
            }, "Отключение…");
            if (!stopped)
            {
                OpenFromTray();
                return;
            }
        }
        if (closeAllowed) return;
        closeAllowed = true;
        Close();
    }

    private void Navigate_Click(object sender, RoutedEventArgs e) => Navigate((System.Windows.Controls.RadioButton)sender);
    private void Navigate(RadioButton page)
    {
        RadioButton[] items = [HomeNav, ServersNav, FeedsNav, RoutesNav, SettingsNav];
        FrameworkElement[] pages = [HomePage, ServersPage, FeedsPage, RoutesPage, SettingsPage];
        int index = Array.IndexOf(items, page);
        var content = pages[index];
        page.IsChecked = true;
        if (content == currentPage) return;
        StatusLine.Text = canCancel ? phase : "";
        int step = index - Array.IndexOf(pages, currentPage);
        currentPage = content;
        if (content == RoutesPage) RefreshRouteOverview();
        UpdatePowerMotion();
        UpdateCancelButtons();
        bool animate = AllowAnimation;
        foreach (var panel in pages)
        {
            bool target = panel == content;
            panel.IsHitTestVisible = target;
            panel.Visibility = Visible(target);
            panel.BeginAnimation(OpacityProperty, null);
            panel.RenderTransform = Transform.Identity;
        }
        var marker = (TranslateTransform)NavSelection.RenderTransform;
        double from = marker.Y;
        double to = index * HomeNav.Height;
        marker.BeginAnimation(TranslateTransform.YProperty, null);
        marker.Y = to;
        if (!animate) return;
        if (Math.Abs(step) == 1) marker.BeginAnimation(TranslateTransform.YProperty, Glide(from, to, 170));
        else FadeIn(NavSelection, .55, 155);
        FadeIn(content, .68, 190);
        var offset = new TranslateTransform();
        content.RenderTransform = offset;
        offset.BeginAnimation(TranslateTransform.XProperty, Glide(Math.Sign(step) * 7, 0, 190));
    }

    private void Window_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape && canCancel)
        {
            RequestCancel();
            e.Handled = true;
        }
    }

    private void RefreshViews()
    {
        UpdateServerSelection();
        var filter = (FilterPicker.SelectedItem as FeedFilter)?.Id;
        if (!feeds.Any(feed => feed.Id == filter)) filter = null;
        FilterPicker.ItemsSource = new[] { new FeedFilter(null, "Все подписки") }
            .Concat(feeds.Select(feed => new FeedFilter(feed.Id, feed.Name))).ToArray();
        FilterPicker.SelectedItem = ((IEnumerable<FeedFilter>)FilterPicker.ItemsSource).First(item => item.Id == filter);
        AllFeeds.ItemsSource = feeds.ToArray();
        FeedsEmpty.Visibility = Visible(feeds.Count == 0);
        RefreshHome();
        RefreshServers();
    }

    private void UpdateServerSelection()
    {
        var selected = SelectedServer?.Key;
        foreach (var item in feeds.SelectMany(feed => feed.Servers))
            item.Select(item.Key == selected, favorites.Contains(item.Key));
    }

    private void RefreshHome()
    {
        var rows = new List<object>();
        foreach (var feed in feeds)
        {
            rows.Add(new FeedGroup(feed));
            if (feed.Expanded) rows.AddRange(feed.Servers);
        }
        var scroll = HomeGroups.Template.FindName("PART_ScrollViewer", HomeGroups) as ScrollViewer;
        double offset = scroll?.VerticalOffset ?? 0;
        HomeGroups.ItemsSource = new ObservableCollection<object>(rows);
        if (scroll is not null) scroll.ScrollToVerticalOffset(offset);
        HomeEmpty.Visibility = Visible(feeds.Count == 0);
    }

    private void FoldFeed_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Primitives.ToggleButton { DataContext: FeedGroup group } ||
            HomeGroups.ItemsSource is not ObservableCollection<object> rows)
        {
            RefreshHome();
            return;
        }
        int index = rows.IndexOf(group) + 1;
        if (index == 0) return;
        if (group.Feed.Expanded)
        {
            foreach (var server in group.Feed.Servers) rows.Insert(index++, server);
        }
        else
        {
            while (index < rows.Count && rows[index] is ServerView) rows.RemoveAt(index);
        }
    }

    private void ServerFilters_Changed(object sender, RoutedEventArgs e) { if (ready) RefreshServers(); }
    private void RefreshServers()
    {
        var filter = (FilterPicker.SelectedItem as FeedFilter)?.Id;
        var entries = feeds.Where(feed => filter is null || feed.Id == filter).SelectMany(feed => feed.Servers);
        if (FavoritesOnly.IsChecked == true) entries = entries.Where(server => server.IsFavorite);
        if (SortPicker.SelectedIndex == 1) entries = entries.OrderBy(server => server.Latency ?? int.MaxValue).ThenBy(server => server.Checked);
        var visible = entries.ToArray();
        AllServers.ItemsSource = visible;
        ServersEmpty.Text = FavoritesOnly.IsChecked == true ? "В избранном пока нет серверов." : "В этом списке пока нет серверов.";
        ServersEmpty.Visibility = Visible(visible.Length == 0);
        MeasureButton.IsEnabled = !busy && visible.Length != 0;
    }

    private sealed record FeedFilter(Guid? Id, string Name);
    private static Visibility Visible(bool show) => show ? Visibility.Visible : Visibility.Collapsed;

    private static FeedView? SenderFeed(object sender) => sender switch
    {
        MenuItem { Parent: ContextMenu { PlacementTarget: FrameworkElement { Tag: FeedView menuFeed } } } => menuFeed,
        FrameworkElement { Tag: FeedView feed } => feed,
        _ => null
    };

    private void AddFeed_Click(object sender, RoutedEventArgs e) => ShowFeedDialog(null);
    private void EditFeed_Click(object sender, RoutedEventArgs e)
    {
        if (SenderFeed(sender) is { } feed) ShowFeedDialog(feed);
    }

    private void ShowFeedDialog(FeedView? feed)
    {
        if (busy || modal) return;
        modal = true;
        healthProbe?.Cancel();
        try
        {
            var dialog = new SubscriptionDialog(feed?.Record, (candidate, token) => SaveFeed(feed, candidate, token)) { Owner = this };
            dialog.ShowDialog();
        }
        finally { modal = false; }
    }

    private async Task SaveFeed(FeedView? target, SavedFeed candidate, CancellationToken token)
    {
        if (feeds.Any(feed => feed.Id != candidate.Id && feed.Record.Kind == candidate.Kind &&
            new Uri(feed.Record.Url) == new Uri(candidate.Url)))
            throw new InvalidDataException("Эта подписка уже добавлена в выбранном формате.");

        bool reload = target is null || target.Record.Cached is null || target.Record.Url != candidate.Url ||
            target.Record.Kind != candidate.Kind;
        if (reload)
        {
            var subscription = await Fetch(candidate, token);
            candidate = candidate with { Cached = subscription, UpdatedAt = DateTimeOffset.UtcNow, Error = null };
            if (runtime.Running && target?.Id == activeFeedId && activeSettings is { } current)
            {
                var node = PickNode(subscription, current.NodeId);
                var settings = current with { Url = candidate.Url, Feed = candidate.Kind, NodeId = node.Id };
                await Activate(candidate.Id, settings, node, subscription, token);
                if (selectedFeedId == candidate.Id) selectedNodeId = node.Id;
            }
        }

        if (target is null)
        {
            target = new FeedView(candidate);
            feeds.Add(target);
            if (selectedFeedId is null)
            {
                selectedFeedId = target.Id;
                selectedNodeId = target.Servers.FirstOrDefault()?.Id;
            }
        }
        else
        {
            target.Record = candidate;
            target.RetryAfter = default;
            target.RebuildServers();
        }
        RefreshViews();
        UpdateState();
        if (currentPage == RoutesPage) RefreshRouteOverview();
        SaveWorkspace();
        ShowStatus(reload ? $"Подписка «{target.Name}» загружена." : "Настройки подписки сохранены.");
    }

    private void FeedMenu_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { ContextMenu: { } menu } button)
        {
            menu.PlacementTarget = button;
            menu.IsOpen = true;
        }
    }

    private async void DeleteFeed_Click(object sender, RoutedEventArgs e)
    {
        if (busy || SenderFeed(sender) is not { } target) return;
        string details = target.Id == activeFeedId && runtime.Running ? " VPN будет отключён." : "";
        if (MessageBox.Show(this, $"Удалить подписку «{target.Name}»?{details}", "Удаление подписки",
                MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        await RunUi(async token =>
        {
            if (target.Id == activeFeedId && runtime.Running) await Disconnect(token);
            feeds.Remove(target);
            favorites.RemoveWhere(key => key.StartsWith($"{target.Id:N}/", StringComparison.Ordinal));
            if (selectedFeedId == target.Id)
            {
                selectedFeedId = feeds.FirstOrDefault()?.Id;
                selectedNodeId = SelectedFeed?.Servers.FirstOrDefault()?.Id;
            }
            RefreshViews();
            SaveWorkspace();
            ShowStatus("Подписка удалена.");
        });
    }

    private async void RefreshFeed_Click(object sender, RoutedEventArgs e)
    {
        if (SenderFeed(sender) is { } feed)
            await RunUi(token => RefreshFeed(feed, token));
    }

    private async Task RefreshFeed(FeedView feed, CancellationToken token)
    {
        feed.IsRefreshing = true;
        try
        {
            ShowStatus($"Обновляем подписку «{feed.Name}»…");
            var subscription = await Fetch(feed.Record, token);
            if (runtime.Running && activeFeedId == feed.Id && activeSettings is { } settings)
            {
                var node = PickNode(subscription, settings.NodeId);
                await Activate(feed.Id, settings with { NodeId = node.Id }, node, subscription, token);
                if (selectedFeedId == feed.Id) selectedNodeId = node.Id;
            }
            feed.Record = feed.Record with { Cached = subscription, UpdatedAt = DateTimeOffset.UtcNow, Error = null };
            feed.RetryAfter = default;
            feed.RebuildServers();
            RefreshViews();
            SaveWorkspace();
            ShowStatus($"Подписка «{feed.Name}» обновлена.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            feed.RetryAfter = DateTimeOffset.UtcNow.AddMinutes(10);
            feed.Record = feed.Record with { Error = ErrorText(ex) };
            feed.RebuildServers();
            throw;
        }
        finally { feed.IsRefreshing = false; }
    }

    private async Task<Subscription> Fetch(SavedFeed feed, CancellationToken token)
    {
        if (!runtime.Running && WindowsKillSwitch.IsArmed() == true)
        {
            using var recovery = await Task.Run(() => runtime.StartRecovery(WindowsApp), token);
            return await SubscriptionHttp.Fetch(recovery.Http, new Uri(feed.Url), feed.Kind, token);
        }
        using var http = runtime.UpdateClient();
        return await SubscriptionHttp.Fetch(http, new Uri(feed.Url), feed.Kind, token);
    }

    private async void SelectServer_Click(object sender, RoutedEventArgs e)
    {
        if (busy || sender is not Button { Tag: ServerView row }) return;
        bool switching = runtime.Running && (activeFeedId != row.Feed.Id || activeSettings?.NodeId != row.Id);
        await RunUi(async token =>
        {
            if (switching)
                await Activate(row.Feed.Id, SettingsFor(row.Feed.Record, row.Id), row.Node, row.Feed.Record.Cached!, token);
            selectedFeedId = row.Feed.Id;
            selectedNodeId = row.Id;
            UpdateServerSelection();
            SaveWorkspace();
        }, switching ? "Меняем сервер…" : null, allowCancel: switching);
    }

    private async void Favorite_Click(object sender, RoutedEventArgs e)
    {
        if (busy || sender is not Button { Tag: ServerView row }) return;
        await RunUi(_ =>
        {
            if (!favorites.Add(row.Key)) favorites.Remove(row.Key);
            row.Select(row.Key == SelectedServer?.Key, favorites.Contains(row.Key));
            if (FavoritesOnly.IsChecked == true) RefreshServers();
            SaveWorkspace();
            return Task.CompletedTask;
        });
    }

    private async void Measure_Click(object sender, RoutedEventArgs e) =>
        await Measure((AllServers.ItemsSource as IEnumerable<ServerView>)?.ToArray() ?? []);

    private async void MeasureFeed_Click(object sender, RoutedEventArgs e)
    {
        if (SenderFeed(sender) is { } feed) await Measure(feed.Servers.ToArray());
    }

    private async void MeasureServer_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: ServerView row }) await Measure([row]);
    }

    private Task Measure(ServerView[] servers)
    {
        if (servers.Length == 0) return Task.CompletedTask;
        return RunUi(async token =>
        {
            if (!runtime.Running && WindowsKillSwitch.IsArmed() == true)
                throw new InvalidOperationException("Интернет заблокирован. Восстановите VPN, чтобы проверить серверы.");
            ShowStatus(servers.Length == 1 ? "Проверяем задержку сервера…" : "Проверяем задержку серверов…");
            foreach (var batch in servers.Chunk(5))
            {
                await Task.WhenAll(batch.Select(async row =>
                {
                    row.IsMeasuring = true;
                    using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
                    deadline.CancelAfter(TimeSpan.FromSeconds(4));
                    var watch = Stopwatch.StartNew();
                    try
                    {
                        using var client = new TcpClient();
                        await client.ConnectAsync(row.Node.Link.IdnHost, row.Node.Link.Port, deadline.Token);
                        row.SetLatency((int)Math.Max(1, watch.ElapsedMilliseconds));
                    }
                    catch (Exception ex) when (ex is SocketException || ex is OperationCanceledException && !token.IsCancellationRequested)
                    {
                        row.SetLatency(null);
                    }
                    finally { row.IsMeasuring = false; }
                }));
            }
            if (SortPicker.SelectedIndex == 1) RefreshServers();
            if (servers is [var server])
                ShowStatus(server.Latency is { } ms ? $"Задержка: {ms} мс." : "Сервер не ответил на проверку.");
            else
                ShowStatus($"Проверено серверов: {servers.Length}.");
        });
    }

    private async void Connect_Click(object sender, RoutedEventArgs e) => await ToggleVpn();

    private async Task ToggleVpn()
    {
        if (retries.Pending && (!busy || reconnecting))
        {
            StopRetries();
            if (reconnecting) RequestCancel();
            else
            {
                ShowStatus("Автоматические попытки остановлены.");
                UpdateState();
                if (currentPage == RoutesPage) RefreshRouteOverview();
            }
            return;
        }
        if (busy || modal || closeAllowed) return;
        if (runtime.Running) await RunUi(Disconnect, "Отключение…");
        else if (SelectedFeed is null)
        {
            OpenFromTray();
            ShowFeedDialog(null);
        }
        else await RunUi(Connect, "Подключение…", allowCancel: true);
    }

    private async Task Connect(CancellationToken token)
    {
        if (SelectedFeed is not { } feed) return;
        if (!WindowsTunnel.IsElevated())
            throw new InvalidOperationException("Откройте Kvn.Windows.exe с правами администратора.");

        bool? initialLock = await Task.Run(() => WindowsKillSwitch.IsArmed(), token);
        try
        {
            if (initialLock == true)
            {
                phase = "Восстанавливаем VPN…";
                UpdateState();
                if ((runtime.Current ?? lastWorkingPlan) is { } previous && activeSettings is not null && !HasPendingSettings())
                {
                    try
                    {
                        await WindowsTunnel.VerifiedCore(CoreFolder, token);
                        await Task.Run(() => runtime.Apply(previous, token), token);
                        token.ThrowIfCancellationRequested();
                        keepConnected = true;
                        MarkVpnHealthy();
                        ShowStatus("VPN снова подключён.");
                        return;
                    }
                    catch (Exception ex) when (!token.IsCancellationRequested &&
                        ex is InvalidOperationException or InvalidDataException or HttpRequestException or SocketException or OperationCanceledException)
                    {
                        // Resolve a fresh endpoint and rebuild the plan while keeping the Windows block.
                    }
                }
            }

            using var recovery = initialLock == true ? await Task.Run(() => runtime.StartRecovery(WindowsApp), token) : null;
            var subscription = feed.Record.Cached ?? (recovery is not null
                ? await SubscriptionHttp.Fetch(recovery.Http, new Uri(feed.Record.Url), feed.Record.Kind, token)
                : await Fetch(feed.Record, token));
            var node = PickNode(subscription, selectedNodeId);
            await Activate(feed.Id, SettingsFor(feed.Record, node.Id), node, subscription, token, recovery?.Http);
            token.ThrowIfCancellationRequested();
            keepConnected = true;
            if (feed.Record.Cached is null)
            {
                feed.Record = feed.Record with { Cached = subscription, UpdatedAt = DateTimeOffset.UtcNow, Error = null };
                feed.RebuildServers();
            }
            selectedNodeId = node.Id;
            RefreshViews();
            SaveWorkspace();
            ShowStatus(initialLock == true ? "VPN снова подключён." : "VPN подключён.");
        }
        catch (OperationCanceledException) when (cancelRequested)
        {
            await Task.Run(() => runtime.AbortConnection(restoreOrdinaryInternet: initialLock == false));
            throw;
        }
    }

    private static VlessNode PickNode(Subscription feed, string? id) =>
        feed.Nodes.FirstOrDefault(node => node.Id == id) ?? feed.Nodes[0];

    private ClientSettings SettingsFor(SavedFeed feed, string? id) =>
        new(feed.Url, feed.Kind, id, localRules.ToArray(), ForceFull,
            RouteApplications ? directApps.Select(app => app.Path).ToArray() : null);

    private async Task Activate(Guid id, ClientSettings settings, VlessNode node, Subscription feed, CancellationToken token,
        HttpClient? recoveryClient = null)
    {
        XrayConfig.ValidateNode(node);
        if (runtime.Running && activeRouting is not null && activeSettings is { } active &&
            active.Url == settings.Url && active.Feed == settings.Feed && feed.Routing is null)
            throw new InvalidDataException("Сервер больше не возвращает профиль. Продолжают действовать последние рабочие правила.");
        string executable = await WindowsTunnel.VerifiedCore(CoreFolder, token);
        using var defaultClient = recoveryClient is null ? runtime.UpdateClient() : null;
        var http = recoveryClient ?? defaultClient!;
        string assets = await storage.Assets(http, feed.Routing, executable, token);
        string? previousAssets = runtime.Current?.Assets;
        try
        {
            var address = runtime.Running && activeSettings?.NodeId == node.Id && activeAddress is { } connectedAddress
                ? connectedAddress : await XrayRuntime.Resolve(http, node.Link, token);
            int controlPort = runtime.Current?.ManagementPort ?? XrayRuntime.AllocatePort();
            string password = runtime.Current?.Password ?? Convert.ToHexString(RandomNumberGenerator.GetBytes(18));
            var plan = BuildLaunchPlan(executable, assets, address, node, feed.Routing, settings, controlPort, password);
            bool verify = !trafficVerified;
            await Task.Run(() => runtime.Apply(plan, token, verifyUnchanged: verify), token);
            activeAddress = address;
            lastWorkingPlan = plan;
        }
        catch
        {
            if (assets != previousAssets) storage.DiscardAssets(assets);
            throw;
        }
        activeFeedId = id;
        activeName = CountryFlags.ServerName(node.Name, CountryFlags.Find(node.Name));
        activeSettings = settings;
        activeNode = node;
        activeRouting = feed.Routing;
        MarkVpnHealthy();
        trafficAdapter = null;
        trafficSample = null;
        storage.ConfirmAssets(assets);
        if (previousAssets is not null && previousAssets != assets) storage.DiscardAssets(previousAssets);
    }

    private static LaunchPlan BuildLaunchPlan(string executable, string assets, IPAddress address, VlessNode node,
        RoutingProfile? routing, ClientSettings settings, int controlPort, string password)
    {
        bool split = !settings.ForceFull && routing is not null;
        string config = XrayConfig.Build(node, address, routing, split, settings.Rules, null, controlPort, password,
            tun: true, directApplications: settings.DirectApplications);
        return new LaunchPlan(executable, assets, config, null, controlPort, password,
            new TunnelPolicy(address, (ushort)node.Link.Port, AllowDirect: split || settings.DirectApplications is { Length: > 0 }));
    }

    private bool HasPendingSettings() => activeSettings is { } settings &&
        (activeFeedId != selectedFeedId || settings.NodeId != SelectedServer?.Id ||
         settings.ForceFull != ForceFull || !settings.Rules.SequenceEqual(localRules) ||
         (settings.DirectApplications is not null) != RouteApplications ||
         RouteApplications && !settings.DirectApplications!.SequenceEqual(directApps.Select(app => app.Path), StringComparer.OrdinalIgnoreCase));

    private void RefreshRouteOverview()
    {
        bool applied = activeSettings is not null && (runtime.Running || retries.Pending);
        var settings = applied ? activeSettings : null;
        var profile = applied ? activeRouting : SelectedFeed?.Record.Cached?.Routing;
        bool split = !(settings?.ForceFull ?? ForceFull) && profile is not null;
        string[]? applications = settings is not null ? settings.DirectApplications :
            RouteApplications ? directApps.Select(app => app.Path).ToArray() : null;
        overviewRoutes = TrafficRoutes.Create(profile, split, settings?.Rules ?? localRules.ToArray(), applications);
        RouteOverviewScope.Text = retries.Pending ? "Последние применённые правила · VPN восстанавливается" :
            applied && HasPendingSettings() ? "Действующие правила · изменения ждут применения" :
            applied ? "Действующие правила" : "Правила для следующего подключения";
        RouteOverviewDefault.Text = overviewRoutes.Default == "direct"
            ? "Маршрут по умолчанию: напрямую" : "Маршрут по умолчанию: через VPN";
        foreach (var (action, label) in new[] { ("proxy", ViaVpnCount), ("direct", DirectCount), ("block", BlockCount) })
        {
            int count = overviewRoutes.Rules.Where(rule => rule.Action == action).Sum(rule => rule.Values.Length);
            label.Text = $"{TrafficRoutes.Label(action)} · {count}";
        }
        RefreshRouteEntries();
    }

    private void RouteCategory_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (ready) RefreshRouteEntries();
    }

    private void RefreshRouteEntries()
    {
        if (overviewRoutes is null || RouteCategories.SelectedItem is not ListBoxItem { Tag: string action }) return;
        var items = overviewRoutes.Rules.Where(rule => rule.Action == action).SelectMany(rule =>
            rule.Values.Select(value => new RouteEntry(rule.Kind == "process" ? value.Replace('/', '\\') : value,
                RouteEntry.KindLabel(rule.Kind, value), rule.Source))).ToArray();
        RouteEntries.ItemsSource = items;
        RouteEntries.Visibility = Visible(items.Length > 0);
        RouteEntriesEmpty.Visibility = Visible(items.Length == 0);
        if (RouteEntries.Template.FindName("PART_ScrollViewer", RouteEntries) is ScrollViewer scroll)
            scroll.ScrollToTop();
    }

    private async void Apply_Click(object sender, RoutedEventArgs e)
    {
        if (runtime.Running && SelectedServer is { } server)
            await RunUi(async token =>
            {
                await Activate(server.Feed.Id, SettingsFor(server.Feed.Record, server.Id), server.Node,
                    server.Feed.Record.Cached!, token);
                ShowStatus("Настройки маршрутизации применены.");
            }, "Обновляем маршруты…", allowCancel: true);
    }

    private async void Tick(object? sender, EventArgs e)
    {
        if (busy || modal) return;
        UpdateState();
        if (!runtime.Running || retries.Pending) return;
        var now = DateTimeOffset.UtcNow;
        var due = feeds.Where(feed => now >= feed.RetryAfter &&
                feed.Record.UpdatedAt is { } updated && now >= updated + feed.Interval)
            .OrderBy(feed => feed.Record.UpdatedAt + feed.Interval).FirstOrDefault();
        if (due is not null) await RunUi(token => RefreshFeed(due, token));
        else if (now >= health.NextProbe) await ProbeVpn();
    }

    private void MarkVpnHealthy()
    {
        StopRetries();
        health.Healthy(DateTimeOffset.UtcNow);
        trafficVerified = true;
        connectionIssue = null;
    }

    private async Task ProbeVpn()
    {
        if (healthProbe is not null || activeSettings is null || runtime.Current is not { SystemTunnel: true } plan) return;
        using var request = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        healthProbe = request;
        try
        {
            await Task.Run(() => runtime.CheckSystemTraffic(request.Token), request.Token);
            if (!request.IsCancellationRequested && ReferenceEquals(runtime.Current, plan))
            {
                MarkVpnHealthy();
                UpdateState();
            }
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested) { }
        catch (Exception ex) when (ex is InvalidOperationException or InvalidDataException or HttpRequestException or SocketException
            or NetworkInformationException or OperationCanceledException)
        {
            if (!request.IsCancellationRequested && ReferenceEquals(runtime.Current, plan))
            {
                ReportVpnFailure(ErrorText(ex), immediate: !runtime.Running);
                UpdateState();
            }
        }
        finally { healthProbe = null; }
    }

    private void ReportVpnFailure(string message, bool immediate)
    {
        bool notify = health.Failed(DateTimeOffset.UtcNow, immediate);
        if (!notify && !immediate) return;
        trafficVerified = false;
        connectionIssue = message;
        if (!notify) return;
        ScheduleReconnect();
        if (currentPage == RoutesPage) RefreshRouteOverview();
        ShowStatus(message, true);
        tray?.NotifyVpnFailure(retries.Pending ? "KVN автоматически восстанавливает VPN." : message);
    }

    private void ScheduleReconnect()
    {
        if (AutoReconnectToggle.IsChecked != true || !keepConnected || lastWorkingPlan is null ||
            closeAllowed || exitWhenIdle) return;
        retries.Start(DateTimeOffset.UtcNow);
        reconnectTimer.Start();
    }

    private void StopRetries()
    {
        retries.Stop();
        reconnectTimer.Stop();
    }

    private async void ReconnectTick(object? sender, EventArgs e)
    {
        if (busy || modal || lastWorkingPlan is not { } last || activeSettings is not { } settings ||
            activeNode is not { } node || !retries.TryBegin(DateTimeOffset.UtcNow)) return;
        reconnecting = true;
        try
        {
            await RunUi(async token =>
            {
                try
                {
                    await Task.Run(() => runtime.LockForReconnect(last), token);
                    await WindowsTunnel.VerifiedCore(CoreFolder, token);
                    var plan = last;
                    if (retries.Attempts > 1)
                    {
                        var address = last.Policy!.Server;
                        try
                        {
                            using var recovery = await Task.Run(() => runtime.StartRecovery(WindowsApp), token);
                            address = await XrayRuntime.Resolve(recovery.Http, node.Link, token);
                        }
                        catch (Exception ex) when (!token.IsCancellationRequested &&
                            ex is InvalidOperationException or InvalidDataException or HttpRequestException or SocketException or OperationCanceledException)
                        {
                            // Keep trying the last verified address if encrypted DNS is unavailable.
                        }
                        plan = BuildLaunchPlan(last.Executable, last.Assets, address, node, activeRouting, settings,
                            XrayRuntime.AllocatePort(), Convert.ToHexString(RandomNumberGenerator.GetBytes(18)));
                    }
                    await Task.Run(() => runtime.Apply(plan, token), token);
                    token.ThrowIfCancellationRequested();
                    lastWorkingPlan = plan;
                    activeAddress = plan.Policy!.Server;
                    trafficAdapter = null;
                    trafficSample = null;
                    MarkVpnHealthy();
                    ShowStatus("VPN автоматически восстановлен.");
                    tray?.NotifyVpnRestored();
                }
                catch (OperationCanceledException) when (cancelRequested)
                {
                    await Task.Run(() => runtime.LockForReconnect(last));
                    throw;
                }
                catch (Exception ex) when (!lifetime.IsCancellationRequested)
                {
                    connectionIssue = ErrorText(ex);
                    if (retries.Pending) retries.Retry(DateTimeOffset.UtcNow);
                    ShowStatus(connectionIssue, true);
                }
            }, "Переподключение…", allowCancel: true);
        }
        finally { reconnecting = false; }
    }

    private void RefreshProtectionState()
    {
        try { firewallArmed = WindowsKillSwitch.IsArmed(); }
        catch (InvalidOperationException) { firewallArmed = null; }
    }

    private void UpdateState()
    {
        if (!ready) return;
        bool running = runtime.Running && activeSettings is not null;
        if (!busy && !modal && activeSettings is not null && !running && (!health.Faulted || trafficTimer.IsEnabled))
        {
            RefreshProtectionState();
            ReportVpnFailure("Процесс Xray завершился. Откройте KVN, чтобы восстановить VPN.", immediate: true);
        }
        bool locked = !running && firewallArmed == true;
        bool issue = connectionIssue is not null || running && !trafficVerified;
        string title = phase ?? (retries.Pending ? "Восстанавливаем VPN" : running ? issue ? "Ошибка соединения" : "VPN подключён" :
            locked ? "Доступ заблокирован" : issue ? "Ошибка соединения" : "VPN отключён");
        if (RuntimeState.Text != title)
        {
            RuntimeState.Text = title;
            FadeIn(RuntimeState, .82, 155);
        }
        RuntimeDetail.Text = cancelRequested ? "Завершаем попытку подключения." :
            phase is not null ? SelectedServer?.Name ?? SelectedFeed?.Name ?? activeName ?? "Сетевой туннель Windows" :
            retries.Pending ? "Следующая попытка начнётся автоматически." :
            connectionIssue ?? (running ? activeName ?? "Сетевой туннель Windows" :
            locked ? "Подключитесь снова, чтобы вернуть доступ."
                : SelectedServer?.Name ?? (SelectedFeed is null ? "Добавьте подписку, чтобы подключиться." : SelectedFeed.Name));
        string state = phase is not null ? "Busy" : locked || issue ? "Error" : running ? "Connected" : "Idle";
        if (!Equals(ConnectButton.Tag, state))
        {
            ConnectButton.Tag = state;
            UpdatePowerMotion();
        }
        string action = retries.Pending ? "Остановить переподключение" :
            running ? "Отключить VPN" : SelectedFeed is null ? "Добавить подписку" : locked ? "Восстановить VPN" : "Подключить VPN";
        ConnectButton.ToolTip = action;
        AutomationProperties.SetName(ConnectButton, action);
        ConnectButton.IsEnabled = !busy;
        tray?.Update(title, action, !modal && (!busy || reconnecting && canCancel && !cancelRequested));
        RetryHome.Visibility = Visible((locked || retries.Pending) && phase is null);
        RetryHome.IsEnabled = !busy;
        RetryHome.Content = retries.Pending ? action : SelectedFeed is null ? "Добавить подписку" : "Восстановить VPN";
        UpdateCancelButtons();
        RecoverButton.Visibility = Visible(!retries.Pending && !running && firewallArmed != false);
        RecoverButton.IsEnabled = !busy;
        CheckButton.IsEnabled = running && !busy;
        UpdatesButton.IsEnabled = !busy;
        ImportProfileButton.IsEnabled = !busy;
        ExportProfileButton.IsEnabled = !busy && feeds.Count > 0;
        LockDetail.Text = firewallArmed == true
            ? "Блокировка Windows действует при остановке ядра." : firewallArmed == false
            ? "Блокировка Windows включается при подключении VPN." : "Для управления защитой Windows могут потребоваться права администратора.";
        var profile = SelectedFeed?.Record.Cached?.Routing;
        ModeDetail.Text = RouteApplications ? "Выбранные EXE идут напрямую по TCP. Остальные приложения и DNS Windows идут через VPN. Блокировки сайтов действуют."
            : ForceFull ? "Прямой выход отключён. Правила блокировки подписки сохраняются."
            : profile is null ? "Если подписка не передаёт правила, трафик идёт через VPN."
            : profile.GlobalProxy ? "Без совпадения с правилами трафик идёт через VPN." : "Без совпадения с правилами трафик идёт напрямую.";
        ProfileName.Text = profile is null ? "" : $"Профиль {profile.Name}";
        ApplyButton.Visibility = Visible(running && HasPendingSettings());
        ApplyButton.IsEnabled = !busy;
        ModePicker.IsEnabled = !busy;
        ApplicationsPanel.Visibility = Visible(RouteApplications);
        ApplicationsEmpty.Visibility = Visible(directApps.Count == 0);
        ApplicationsList.Visibility = Visible(directApps.Count > 0);
        ApplicationsList.IsEnabled = PickProcessesButton.IsEnabled = PickExecutablesButton.IsEnabled = !busy;
        RemoveApplicationButton.IsEnabled = !busy && ApplicationsList.SelectedItem is not null;
        DomainBox.IsEnabled = ActionPicker.IsEnabled = LocalRulesList.IsEnabled = AddRuleButton.IsEnabled = !busy;
        HomeGroups.IsEnabled = AllServers.IsEnabled = AllFeeds.IsEnabled = phase is null;
        MeasureButton.IsEnabled = !busy && AllServers.Items.Count > 0;
        UpdateRules();
        if (running)
        {
            if (!trafficTimer.IsEnabled) { ReadTraffic(); trafficTimer.Start(); }
        }
        else
        {
            trafficTimer.Stop();
            trafficAdapter = null;
            trafficSample = null;
            ReceiveSpeed.Text = SendSpeed.Text = "0 Б/с";
        }
    }

    private static bool AllowAnimation => SystemParameters.ClientAreaAnimation && !SystemParameters.HighContrast;
    private void UpdateCancelButtons()
    {
        bool home = currentPage == HomePage;
        CancelConnect.Visibility = Visible(canCancel && home);
        FooterCancel.Visibility = Visible(canCancel && !home);
        CancelConnect.IsEnabled = FooterCancel.IsEnabled = !cancelRequested;
        if (canCancel && !home) StatusLine.Text = phase;
    }
    private static DoubleAnimation Glide(double from, double to, int duration) =>
        new(from, to, TimeSpan.FromMilliseconds(duration)) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } };

    private static void FadeIn(UIElement element, double opacity, int duration)
    {
        if (!AllowAnimation) return;
        element.BeginAnimation(OpacityProperty, Glide(opacity, 1, duration));
    }

    private void UpdatePowerMotion()
    {
        if (!IsLoaded || ConnectButton.Template.FindName("SpinnerRotation", ConnectButton) is not RotateTransform rotation) return;
        bool spin = AllowAnimation && IsVisible && Equals(ConnectButton.Tag, "Busy") && currentPage == HomePage && WindowState != WindowState.Minimized;
        if (loaderSpinning == spin) return;
        loaderSpinning = spin;
        rotation.BeginAnimation(RotateTransform.AngleProperty, spin
            ? new DoubleAnimation(0, 360, TimeSpan.FromMilliseconds(1000)) { RepeatBehavior = RepeatBehavior.Forever }
            : null);
    }

    private void ReadTraffic()
    {
        if (busy || modal) return;
        if (!runtime.Running) { UpdateState(); return; }
        if (!IsVisible || WindowState == WindowState.Minimized)
        {
            trafficSample = null;
            return;
        }
        try
        {
            trafficAdapter ??= WindowsTunnel.TunnelInterface();
            var stats = trafficAdapter?.GetIPStatistics();
            if (stats is null) return;
            long time = Stopwatch.GetTimestamp();
            if (trafficSample is { } sample)
            {
                double elapsed = Stopwatch.GetElapsedTime(sample.At, time).TotalSeconds;
                if (elapsed > 0)
                {
                    ReceiveSpeed.Text = FormatRate((stats.BytesReceived - sample.In) / elapsed);
                    SendSpeed.Text = FormatRate((stats.BytesSent - sample.Out) / elapsed);
                }
            }
            trafficSample = (stats.BytesReceived, stats.BytesSent, time);
        }
        catch (NetworkInformationException)
        {
            trafficAdapter = null;
            trafficSample = null;
            ReceiveSpeed.Text = SendSpeed.Text = "0 Б/с";
        }
    }

    internal static string FormatRate(double bytes) => bytes switch
    {
        >= 1024 * 1024 => $"{bytes / (1024 * 1024):0.#} МБ/с",
        >= 1024 => $"{bytes / 1024:0.#} КБ/с",
        _ => $"{Math.Max(0, bytes):0} Б/с"
    };

    private void ShowStatus(string message, bool error = false)
    {
        StatusLine.SetResourceReference(TextBlock.ForegroundProperty, error ? "ErrorBrush" : "QuietBrush");
        StatusLine.Text = message;
        StatusLine.ToolTip = message;
        if (message.Length == 0) return;
        if (events.Count >= 30) events.RemoveAt(events.Count - 1);
        events.Insert(0, $"{DateTime.Now:t} · {message}");
    }

    private async Task RunUi(Func<CancellationToken, Task> action, string? transition = null, bool allowCancel = false)
    {
        if (busy || modal) return;
        healthProbe?.Cancel();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        deadline.CancelAfter(TimeSpan.FromMinutes(3));
        activeOperation = deadline;
        busy = true;
        canCancel = allowCancel;
        cancelRequested = false;
        phase = transition;
        if (transition is not null)
        {
            connectionIssue = null;
            StatusLine.Text = "";
        }
        UpdateState();
        try { await action(deadline.Token); }
        catch (OperationCanceledException) when (cancelRequested && !lifetime.IsCancellationRequested)
        {
            ShowStatus("Подключение отменено.");
        }
        catch (Exception ex) when (!lifetime.IsCancellationRequested)
        {
            string message = ErrorText(ex);
            if (transition is not null && !runtime.Running) connectionIssue = message;
            ShowStatus(message, true);
            if (connectionIssue == message && currentPage == HomePage) StatusLine.Text = "";
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        finally
        {
            phase = null;
            busy = false;
            canCancel = cancelRequested = false;
            activeOperation = null;
            if (!lifetime.IsCancellationRequested)
            {
                RefreshProtectionState();
                UpdateState();
                if (currentPage == RoutesPage) RefreshRouteOverview();
            }
            if (closeWhenIdle) Close();
            else if (exitWhenIdle) await ExitFromTray();
        }
    }

    private void CancelConnect_Click(object sender, RoutedEventArgs e) => RequestCancel();

    private void RequestCancel()
    {
        if (!canCancel || cancelRequested) return;
        if (reconnecting) StopRetries();
        cancelRequested = true;
        phase = "Отменяем подключение…";
        UpdateState();
        activeOperation?.Cancel();
    }

    internal static string ErrorText(Exception ex) => ex switch
    {
        InvalidDataException or InvalidOperationException => ex.Message,
        HttpRequestException => "Не удалось выполнить HTTPS-запрос. Проверьте сеть и доступность сервера.",
        SocketException => "Не удалось открыть сетевое соединение.",
        OperationCanceledException or TimeoutException => "Время ожидания истекло.",
        CryptographicException => "Windows не смогла сохранить защищённые настройки.",
        Win32Exception { NativeErrorCode: 1223 } => "Подключение отменено. Для VPN подтвердите запрос Windows.",
        Win32Exception => "Windows не разрешила выполнить операцию.",
        IOException => "Не удалось завершить операцию с файлами.",
        UnauthorizedAccessException or System.Security.SecurityException => "Windows не разрешила изменить настройку.",
        _ => "Операция завершилась ошибкой."
    };

    private async void Stop_Click(object sender, RoutedEventArgs e) => await RunUi(Disconnect, "Отключение…");
    private async Task Disconnect(CancellationToken token)
    {
        keepConnected = false;
        StopRetries();
        token.ThrowIfCancellationRequested();
        if (!WindowsTunnel.IsElevated())
            throw new InvalidOperationException("Откройте Kvn.Windows.exe с правами администратора.");
        await Task.Run(runtime.Disconnect, token);
        activeSettings = null;
        activeNode = null;
        activeRouting = null;
        lastWorkingPlan = null;
        activeFeedId = null;
        activeName = null;
        trafficVerified = false;
        health.Healthy(DateTimeOffset.UtcNow);
        activeAddress = null;
        connectionIssue = null;
        ShowStatus("VPN отключён. Windows использует обычное подключение.");
    }

    private async void CheckConnection_Click(object sender, RoutedEventArgs e) => await RunUi(async token =>
    {
        ShowStatus("Проверяем TLS, маршруты Windows и DNS туннеля…");
        try
        {
            await runtime.CheckSystemTraffic(token);
            MarkVpnHealthy();
            ShowStatus("TLS до VPN-сервера, маршруты Windows и DNS туннеля проверены.");
        }
        catch (Exception ex)
        {
            trafficVerified = false;
            connectionIssue = ErrorText(ex);
            throw;
        }
    });

    private async void OpenCoreFolder_Click(object sender, RoutedEventArgs e) => await RunUi(_ =>
    {
        var path = Directory.Exists(CoreFolder) ? CoreFolder : AppContext.BaseDirectory;
        using var explorer = Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
        return Task.CompletedTask;
    });

    private void Updates_Click(object sender, RoutedEventArgs e)
    {
        if (busy || modal) return;
        healthProbe?.Cancel();
        var dialog = new UpdateDialog(UpdateClient, ApplyUpdate, stagedUpdate) { Owner = this };
        modal = true;
        bool installed;
        try { installed = dialog.ShowDialog() == true; }
        finally
        {
            stagedUpdate = dialog.Prepared;
            modal = false;
        }
        if (!installed) return;
        closeAllowed = true;
        Close();
    }

    private HttpClient UpdateClient()
    {
        if (!runtime.Running && WindowsKillSwitch.IsArmed() == true)
            throw new InvalidOperationException("Для загрузки обновления восстановите VPN.");
        return runtime.UpdateClient();
    }

    private Task ApplyUpdate(PreparedUpdate update, CancellationToken token)
    {
        if (runtime.Running || retries.Pending)
            throw new InvalidOperationException("Отключите VPN или остановите переподключение перед перезапуском. Загруженный пакет сохранён.");
        return UpdateInstallation.Default.StartPrepared(update, token);
    }

    private void ExportProfile_Click(object sender, RoutedEventArgs e) => ShowProfileTransfer(exporting: true);
    private void ImportProfile_Click(object sender, RoutedEventArgs e) => ShowProfileTransfer(exporting: false);

    private void ShowProfileTransfer(bool exporting)
    {
        if (busy || modal || (exporting && feeds.Count == 0)) return;
        modal = true;
        try
        {
            FileDialog file = exporting ? new SaveFileDialog { FileName = "KVN-profile", AddExtension = true } : new OpenFileDialog();
            file.Title = exporting ? "Сохранить профиль KVN" : "Открыть профиль KVN";
            file.DefaultExt = ProfileBackup.Extension;
            file.Filter = $"Профиль KVN (*{ProfileBackup.Extension})|*{ProfileBackup.Extension}";
            if (file.ShowDialog(this) != true) return;

            var snapshot = CaptureWorkspace();
            string path = file.FileName;
            var dialog = new ProfileTransferDialog(exporting, exporting
                ? password => Task.Run(() => ProfileBackup.Write(path, PortableProfile.Capture(snapshot), password))
                : password => ImportProfile(path, password, snapshot)) { Owner = this };
            if (dialog.ShowDialog() == true && exporting) ShowStatus("Профиль экспортирован.");
        }
        finally
        {
            modal = false;
            UpdateState();
        }
    }

    private async Task ImportProfile(string path, string password, WorkspaceSettings snapshot)
    {
        var merged = await Task.Run(() =>
        {
            var result = ProfileBackup.Read(path, password).MergeInto(snapshot);
            storage.SaveProtected(WorkspaceSettings.FileName, result);
            return result;
        });

        var existing = feeds.ToDictionary(feed => feed.Id);
        foreach (var record in merged.Feeds)
        {
            if (!existing.TryGetValue(record.Id, out var feed)) feeds.Add(new FeedView(record));
            else if (!ReferenceEquals(feed.Record, record))
            {
                feed.Record = record;
                feed.RebuildServers();
            }
        }
        selectedFeedId = merged.SelectedFeed;
        selectedNodeId = merged.SelectedNode;
        favorites.UnionWith(merged.Favorites);
        RefreshViews();
        ShowStatus($"Профиль импортирован. Добавлено подписок: {merged.Feeds.Length - snapshot.Feeds.Length}.");
    }

    private async void StartupChanged(object sender, RoutedEventArgs e)
    {
        if (!ready || busy) return;
        await RunUi(_ =>
        {
            using var key = Registry.CurrentUser.CreateSubKey(StartupKey);
            if (StartupToggle.IsChecked == true) key.SetValue(StartupValue, StartupCommand);
            else if (IsOwnStartupCommand(key.GetValue(StartupValue)))
                key.DeleteValue(StartupValue, false);
            ShowStatus(StartupToggle.IsChecked == true ? "Автозапуск включён." : "Автозапуск выключен.");
            return Task.CompletedTask;
        });
    }

    private static bool IsOwnStartupCommand(object? value) => value is string command &&
        (command.Equals(StartupCommand, StringComparison.OrdinalIgnoreCase) ||
            command.Trim('"').Equals(WindowsApp, StringComparison.OrdinalIgnoreCase));

    private void AutoReconnectChanged(object sender, RoutedEventArgs e)
    {
        if (!ready) return;
        if (AutoReconnectToggle.IsChecked != true)
        {
            StopRetries();
            if (reconnecting) RequestCancel();
        }
        else if (health.Faulted) ScheduleReconnect();
        try { SaveWorkspace(); }
        catch (Exception ex) when (ex is IOException or CryptographicException or UnauthorizedAccessException)
        {
            ShowStatus(ErrorText(ex), true);
        }
        UpdateState();
        if (currentPage == RoutesPage) RefreshRouteOverview();
    }

    private static readonly string[] RuleActionsByIndex = ["proxy", "direct", "block"];

    private async void ModeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!ready) return;
        await RunUi(_ => { SaveWorkspace(); return Task.CompletedTask; });
    }

    private async void PickProcesses_Click(object sender, RoutedEventArgs e)
    {
        if (busy || modal) return;
        var picker = new ProcessPicker(directApps.Select(app => app.Path)) { Owner = this };
        bool confirmed;
        modal = true;
        try { confirmed = picker.ShowDialog() == true; }
        finally { modal = false; }
        if (confirmed) await AddApplications(picker.ChosenPaths);
    }

    private async void PickExecutables_Click(object sender, RoutedEventArgs e)
    {
        if (busy || modal) return;
        var picker = new OpenFileDialog { Filter = "Приложения Windows (*.exe)|*.exe", Multiselect = true };
        bool confirmed;
        modal = true;
        try { confirmed = picker.ShowDialog(this) == true; }
        finally { modal = false; }
        if (confirmed) await AddApplications(picker.FileNames);
    }

    private Task AddApplications(IEnumerable<string> paths) => RunUi(_ =>
    {
        var added = paths.Select(ExecutableEntry.Normalize).Distinct(StringComparer.OrdinalIgnoreCase)
            .Except(directApps.Select(app => app.Path), StringComparer.OrdinalIgnoreCase).ToArray();
        foreach (string path in added) directApps.Add(new ExecutableEntry(path));
        if (added.Length > 0)
        {
            SaveWorkspace();
            ApplicationsList.SelectedIndex = directApps.Count - 1;
            ApplicationsList.ScrollIntoView(ApplicationsList.SelectedItem);
            ShowStatus("Список приложений сохранён.");
        }
        return Task.CompletedTask;
    });

    private void ApplicationsSelection_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (ready) RemoveApplicationButton.IsEnabled = !busy && ApplicationsList.SelectedItem is not null;
    }

    private async void RemoveApplication_Click(object sender, RoutedEventArgs e)
    {
        if (ApplicationsList.SelectedItem is not ExecutableEntry app) return;
        await RunUi(_ =>
        {
            directApps.Remove(app);
            SaveWorkspace();
            ShowStatus("Приложение удалено из списка.");
            return Task.CompletedTask;
        });
    }

    private void SelectRuleForEdit()
    {
        int at = LocalRulesList.SelectedIndex;
        if (at < 0 || at >= localRules.Count) return;
        editingRule = at;
        var rule = localRules[at];
        DomainBox.Text = rule.Domain.StartsWith("full:", StringComparison.Ordinal) ? "=" + rule.Domain[5..] : rule.Domain[7..];
        ActionPicker.SelectedIndex = Array.IndexOf(RuleActionsByIndex, rule.Action);
        AddRuleButton.Content = "Сохранить";
        DomainBox.Focus();
        DomainBox.SelectAll();
    }

    private void EditRule_Click(object sender, RoutedEventArgs e) => SelectRuleForEdit();

    private async void AddRule_Click(object sender, RoutedEventArgs e)
    {
        await RunUi(_ =>
        {
            var rule = XrayConfig.DomainRule(DomainBox.Text, RuleActionsByIndex[ActionPicker.SelectedIndex]);
            int? edited = editingRule;
            CancelRuleEdit();
            if (edited is { } at && at < localRules.Count)
            {
                localRules[at] = rule;
                LocalRulesList.SelectedIndex = at;
            }
            else
            {
                localRules.Add(rule);
                LocalRulesList.SelectedIndex = localRules.Count - 1;
            }
            SaveWorkspace();
            ShowStatus(runtime.Running ? "Правило сохранено. Примените его к подключению." : "Правило сохранено.");
            return Task.CompletedTask;
        });
    }

    private void CancelRuleEdit()
    {
        editingRule = null;
        DomainBox.Clear();
        ActionPicker.SelectedIndex = 0;
        AddRuleButton.Content = "Добавить";
    }

    private void DomainBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) { e.Handled = true; AddRule_Click(sender, e); }
        else if (e.Key == Key.Escape && editingRule is not null) { e.Handled = true; CancelRuleEdit(); }
    }

    private void UpdateRules()
    {
        int selected = LocalRulesList.SelectedIndex;
        EmptyRules.Visibility = Visible(localRules.Count == 0);
        LocalRulesList.Visibility = RuleActions.Visibility = Visible(localRules.Count != 0);
        MoveUpButton.IsEnabled = !busy && selected > 0;
        MoveDownButton.IsEnabled = !busy && selected >= 0 && selected < localRules.Count - 1;
        EditRuleButton.IsEnabled = RemoveRuleButton.IsEnabled = !busy && selected >= 0;
    }

    private void RuleSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!ready) return;
        if (editingRule is { } at && at != LocalRulesList.SelectedIndex) CancelRuleEdit();
        UpdateRules();
    }

    private void MoveUp_Click(object sender, RoutedEventArgs e) => MoveRule(-1);
    private void MoveDown_Click(object sender, RoutedEventArgs e) => MoveRule(1);
    private async void MoveRule(int delta)
    {
        int from = LocalRulesList.SelectedIndex, to = from + delta;
        if (from < 0 || to < 0 || to >= localRules.Count) return;
        await RunUi(_ =>
        {
            CancelRuleEdit();
            localRules.Move(from, to);
            LocalRulesList.SelectedIndex = to;
            SaveWorkspace();
            return Task.CompletedTask;
        });
    }

    private async void RemoveRule_Click(object sender, RoutedEventArgs e)
    {
        int selected = LocalRulesList.SelectedIndex;
        if (selected < 0) return;
        await RunUi(_ =>
        {
            CancelRuleEdit();
            localRules.RemoveAt(selected);
            LocalRulesList.SelectedIndex = Math.Min(selected, localRules.Count - 1);
            SaveWorkspace();
            ShowStatus(runtime.Running ? "Правило удалено. Примените изменения." : "Правило удалено.");
            return Task.CompletedTask;
        });
    }
}
