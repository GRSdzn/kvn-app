using System.IO;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Controls;

namespace Kvn.Windows;

internal partial class ProfileTransferDialog : Window
{
    private readonly bool exporting;
    private readonly Func<string, Task> transfer;
    private bool working;

    public ProfileTransferDialog(bool exporting, Func<string, Task> transfer)
    {
        this.exporting = exporting;
        this.transfer = transfer;
        InitializeComponent();
        Title = Heading.Text = exporting ? "Экспорт профиля" : "Импорт профиля";
        Hint.Text = exporting
            ? "Задайте пароль, чтобы открыть зашифрованный профиль на другом ПК."
            : "Введите пароль, который задали при экспорте.";
        Confirm.Content = exporting ? "Экспортировать" : "Импортировать";
        Confirmation.Visibility = exporting ? Visibility.Visible : Visibility.Collapsed;
        Loaded += (_, _) => Password.Focus();
        Closing += (_, args) => args.Cancel = working;
        Closed += (_, _) => { Password.Clear(); RepeatedPassword.Clear(); };
    }

    private async void Confirm_Click(object sender, RoutedEventArgs e)
    {
        if (working) return;
        string password = Password.Password;
        if (string.IsNullOrWhiteSpace(password))
        {
            ShowFeedback("Введите пароль файла.", error: true);
            Password.Focus();
            return;
        }
        if (exporting && password != RepeatedPassword.Password)
        {
            ShowFeedback("Пароли не совпадают.", error: true);
            RepeatedPassword.Focus();
            return;
        }

        working = true;
        Password.IsEnabled = RepeatedPassword.IsEnabled = Confirm.IsEnabled = Cancel.IsEnabled = false;
        ShowFeedback(exporting ? "Шифруем профиль…" : "Читаем профиль…");
        try { await transfer(password); }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or CryptographicException)
        {
            ShowFeedback(MainWindow.ErrorText(ex), error: true);
            return;
        }
        finally
        {
            working = false;
            Password.IsEnabled = RepeatedPassword.IsEnabled = Confirm.IsEnabled = Cancel.IsEnabled = true;
        }
        DialogResult = true;
    }

    private void ShowFeedback(string message, bool error = false)
    {
        Feedback.SetResourceReference(TextBlock.ForegroundProperty, error ? "ErrorBrush" : "QuietBrush");
        Feedback.Text = message;
        Feedback.Visibility = Visibility.Visible;
    }
}
