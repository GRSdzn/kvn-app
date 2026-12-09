using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;

namespace Kvn.Windows;

internal partial class SubscriptionDialog : Window
{
    private readonly SavedFeed? initial;
    private readonly Func<SavedFeed, CancellationToken, Task> save;
    private CancellationTokenSource? activeSave;
    private bool closeAfterCancel;

    public SubscriptionDialog(SavedFeed? initial, Func<SavedFeed, CancellationToken, Task> save)
    {
        this.initial = initial;
        this.save = save;
        InitializeComponent();
        if (initial is not null)
        {
            Heading.Text = "Изменить подписку";
            Save.Content = "Сохранить";
            FeedUrl.Password = initial.Url;
            Format.SelectedIndex = (int)initial.Kind;
        }
        Loaded += (_, _) => FeedUrl.Focus();
        Closing += (_, args) =>
        {
            if (activeSave is not { } attempt) return;
            args.Cancel = true;
            closeAfterCancel = true;
            Feedback.Text = "Отмена…";
            attempt.Cancel();
        };
    }

    private void Paste_Click(object sender, RoutedEventArgs e)
    {
        try { FeedUrl.Password = Clipboard.GetText().Trim(); }
        catch (ExternalException) { ShowFeedback("Буфер обмена занят. Повторите вставку.", error: true); }
    }

    private async void Save_Click(object sender, RoutedEventArgs e)
    {
        if (activeSave is not null) return;
        try
        {
            Uri url = SubscriptionHttp.ValidateUrl(FeedUrl.Password);
            var candidate = (initial ?? new SavedFeed(Guid.NewGuid(), url.IdnHost, url.AbsoluteUri, FeedKind.Happ)) with
            {
                Name = initial?.Url == url.AbsoluteUri ? initial.Name : url.IdnHost,
                Url = url.AbsoluteUri,
                Kind = (FeedKind)Format.SelectedIndex
            };
            ShowFeedback("Загружаем подписку…");
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
            activeSave = timeout;
            Save.IsEnabled = false;
            await save(candidate, timeout.Token);
            activeSave = null;
            DialogResult = true;
        }
        catch (OperationCanceledException) when (closeAfterCancel)
        {
            activeSave = null;
            DialogResult = false;
        }
        catch (Exception ex)
        {
            ShowFeedback(MainWindow.ErrorText(ex), error: true);
        }
        finally
        {
            activeSave = null;
            Save.IsEnabled = true;
        }
    }

    private void ShowFeedback(string message, bool error = false)
    {
        Feedback.SetResourceReference(TextBlock.ForegroundProperty, error ? "ErrorBrush" : "QuietBrush");
        Feedback.Text = message;
        Feedback.Visibility = Visibility.Visible;
    }
}
