using System.IO;
using System.Net.Http;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media.Animation;

namespace Kvn.Windows;

internal partial class UpdateDialog : Window
{
    private readonly Func<HttpClient> createClient;
    private readonly Func<PreparedUpdate, CancellationToken, Task> install;
    private ReleasePackage? package;
    private CancellationTokenSource? operation;
    private bool closeAfterCancel;
    public PreparedUpdate? Prepared { get; private set; }

    public UpdateDialog(Func<HttpClient> createClient, Func<PreparedUpdate, CancellationToken, Task> install, PreparedUpdate? prepared)
    {
        this.createClient = createClient;
        this.install = install;
        Prepared = prepared;
        InitializeComponent();
        Installed.Text = $"Установленная версия {GitHubUpdates.Version.ToString(3)}";
        Loaded += async (_, _) =>
        {
            if (Prepared is null) await Advance();
            else ShowPrepared();
        };
        Closing += (_, args) =>
        {
            if (operation is null) return;
            args.Cancel = true;
            closeAfterCancel = true;
            operation.Cancel();
        };
        PreviewKeyDown += (_, args) =>
        {
            if (args.Key != Key.Escape) return;
            CancelOrClose();
            args.Handled = true;
        };
    }

    private async void Action_Click(object sender, RoutedEventArgs e) => await Advance();
    private void Cancel_Click(object sender, RoutedEventArgs e) => CancelOrClose();

    private void CancelOrClose()
    {
        if (operation is null) Close();
        else operation.Cancel();
    }

    private async Task Advance()
    {
        if (operation is not null) return;
        using var request = new CancellationTokenSource(TimeSpan.FromMinutes(8));
        operation = request;
        Action.IsEnabled = false;
        Cancel.Content = "Отменить";
        try
        {
            if (Prepared is { } ready)
            {
                Show("Запускаем новую версию…", "Текущая копия закроется после запуска обновления.");
                await install(ready, request.Token);
                operation = null;
                DialogResult = true;
            }
            else if (package is { } available)
            {
                Show("Скачиваем пакет", $"Версия {available.Label}");
                using var http = createClient();
                var feedback = new Progress<UpdateProgress>(value =>
                {
                    if (ReferenceEquals(operation, request) && Prepared is null && !request.IsCancellationRequested)
                        ShowProgress(value);
                });
                Prepared = await UpdateInstallation.Default.Prepare(http, available, feedback, request.Token);
                ShowPrepared();
            }
            else
            {
                Show("Проверяем релизы GitHub…", null);
                using var http = createClient();
                package = await GitHubUpdates.Latest(http, request.Token);
                if (package is { } found)
                    Show($"Доступна версия {found.Label}", $"{FormatBytes(found.Size)} · GitHub Releases");
                else Show("Обновление не требуется", "Новых стабильных версий в GitHub Releases нет.");
            }
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested)
        {
            if (Prepared is not null) ShowPrepared();
            else Show("Операция остановлена", "Можно повторить проверку или загрузку.");
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or HttpRequestException or
            UnauthorizedAccessException or InvalidOperationException or JsonException or KeyNotFoundException or
            System.ComponentModel.Win32Exception)
        {
            string message = ex is JsonException or KeyNotFoundException ? "Ответ GitHub не удалось прочитать." : MainWindow.ErrorText(ex);
            Show("Обновление не завершилось", message, error: true);
        }
        finally
        {
            operation = null;
            Action.Content = Prepared is not null ? "Перезапустить KVN" : package is not null ? "Скачать обновление" : "Проверить";
            Action.IsEnabled = true;
            Cancel.Content = "Закрыть";
            if (closeAfterCancel && DialogResult != true) Close();
        }
    }

    private void ShowPrepared() =>
        Show($"Версия {Prepared!.Version.ToString(3)} готова", "Пакет проверен. Новая версия применится при перезапуске KVN.");

    private void Show(string stage, string? details, bool error = false)
    {
        Stage.Text = stage;
        Stage.SetResourceReference(TextBlock.ForegroundProperty, error ? "ErrorBrush" : "TextBrush");
        Details.Text = details ?? "";
        Details.Visibility = details is null ? Visibility.Collapsed : Visibility.Visible;
        Progress.Visibility = Visibility.Hidden;
    }

    private void ShowProgress(UpdateProgress value)
    {
        Show(value.Stage, value.Total > 0 ? $"{FormatBytes(value.Bytes)} из {FormatBytes(value.Total)} · {value.Percent:0}%" : null);
        if (value.Percent is not { } target) return;
        Progress.Visibility = Visibility.Visible;
        double from = Progress.Value;
        Progress.BeginAnimation(System.Windows.Controls.Primitives.RangeBase.ValueProperty, null);
        Progress.Value = target;
        if (SystemParameters.ClientAreaAnimation && !SystemParameters.HighContrast)
            Progress.BeginAnimation(System.Windows.Controls.Primitives.RangeBase.ValueProperty,
                new DoubleAnimation(from, target, TimeSpan.FromMilliseconds(140)) { FillBehavior = FillBehavior.Stop });
    }

    private static string FormatBytes(long bytes) => $"{bytes / (1024d * 1024):0.#} МБ";
}
