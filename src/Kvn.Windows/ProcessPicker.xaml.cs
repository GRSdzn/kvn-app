using System.Windows;
using System.Windows.Controls;

namespace Kvn.Windows;

internal partial class ProcessPicker : Window
{
    private readonly HashSet<string> existing;
    private CancellationTokenSource? loading;
    public string[] ChosenPaths { get; private set; } = [];

    public ProcessPicker(IEnumerable<string> existing)
    {
        this.existing = new HashSet<string>(existing, StringComparer.OrdinalIgnoreCase);
        InitializeComponent();
        Loaded += async (_, _) => await LoadProcesses();
        Closed += (_, _) => loading?.Cancel();
    }

    private async void Reload_Click(object sender, RoutedEventArgs e) => await LoadProcesses();

    private async Task LoadProcesses()
    {
        if (loading is not null) return;
        using var request = new CancellationTokenSource();
        loading = request;
        Reload.IsEnabled = false;
        Processes.ItemsSource = null;
        Hint.Text = "Загружаем запущенные процессы…";
        try
        {
            var running = await Task.Run(() => ExecutableEntry.Running(request.Token), request.Token);
            if (request.IsCancellationRequested) return;
            var choices = running.Where(app => !existing.Contains(app.Path)).ToArray();
            Processes.ItemsSource = choices;
            Hint.Text = choices.Length == 0 ? "Нет новых процессов. Можно выбрать файл EXE." : "Выберите один или несколько процессов.";
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested) { }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            if (!request.IsCancellationRequested) Hint.Text = "Не удалось получить список процессов. Можно выбрать файл EXE.";
        }
        finally
        {
            loading = null;
            if (!request.IsCancellationRequested) Reload.IsEnabled = true;
        }
    }

    private void Selection_Changed(object sender, SelectionChangedEventArgs e)
    {
        Confirm.IsEnabled = Processes.SelectedItems.Count > 0;
        Confirm.Content = Confirm.IsEnabled ? $"Добавить ({Processes.SelectedItems.Count})" : "Добавить";
    }

    private void Confirm_Click(object sender, RoutedEventArgs e)
    {
        ChosenPaths = Processes.SelectedItems.Cast<ExecutableEntry>().Select(app => app.Path).ToArray();
        if (ChosenPaths.Length > 0) DialogResult = true;
    }
}
