using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net.Http;
using System.Runtime.InteropServices;

namespace Kvn.Windows;

internal sealed record PreparedUpdate(Version Version, Guid Slot);

internal sealed class UpdateInstallation(string root)
{
    private static readonly string[] RequiredFiles =
    [
        "Kvn.Windows.exe", "Kvn.Windows.dll", "Kvn.Windows.runtimeconfig.json", "Kvn.Windows.deps.json",
        "xray/xray.exe", "xray/wintun.dll", "xray/geosite.dat", "xray/geoip.dat"
    ];
    private const long ExpandedLimit = 300L * 1024 * 1024;
    internal const string ReadyPrefix = @"Local\KVN.UpdateReady.";
    internal static UpdateInstallation Default { get; } =
        new(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "KVN"));
    private string Versions => Path.Combine(root, "Versions");
    private string Pointer => Path.Combine(root, "current.txt");

    public async Task<PreparedUpdate> Prepare(HttpClient http, ReleasePackage release, IProgress<UpdateProgress> progress,
        CancellationToken token)
    {
        if (RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new InvalidDataException("Пакет обновления предназначен для Windows x64.");
        EnsureDirectory(root);
        EnsureDirectory(Versions);
        var update = new PreparedUpdate(release.Version, Guid.NewGuid());
        string staging = Path.Combine(Versions, ".incoming-" + update.Slot.ToString("N"));
        string files = Path.Combine(staging, "package");
        Directory.CreateDirectory(files);
        try
        {
            string archive = Path.Combine(staging, "download.zip");
            progress.Report(new UpdateProgress("Скачиваем пакет", 0));
            await GitHubUpdates.Download(http, release, archive, progress, token);
            progress.Report(new UpdateProgress("SHA-256 совпадает. Распаковываем пакет."));
            await Task.Run(() => Extract(archive, files, release.Version, token), token);
            token.ThrowIfCancellationRequested();
            Directory.Move(files, Location(update));
            return update;
        }
        finally
        {
            try { Directory.Delete(staging, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    private static void Extract(string archive, string target, Version version, CancellationToken token)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string prefix = Path.GetFullPath(target) + Path.DirectorySeparatorChar;
        using var zip = ZipFile.OpenRead(archive);
        byte[] buffer = new byte[65536];
        long expanded = 0;
        foreach (ZipArchiveEntry entry in zip.Entries)
        {
            token.ThrowIfCancellationRequested();
            string path = entry.FullName.Replace('\\', '/');
            bool isDirectory = path.EndsWith('/');
            string[] parts = path.TrimEnd('/').Split('/');
            if (parts.Any(part => part.Length == 0 || part is "." or ".." || part.EndsWith('.') || part.EndsWith(' ') ||
                part.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0))
                throw new InvalidDataException("Пакет содержит недопустимый путь.");
            string file = Path.GetFullPath(Path.Combine(prefix, Path.Combine(parts)));
            if (!file.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) || !seen.Add(file))
                throw new InvalidDataException("Пакет содержит выход за пределы папки или повторяющийся файл.");
            if (isDirectory)
            {
                Directory.CreateDirectory(file);
                continue;
            }
            if (entry.Length > ExpandedLimit - expanded) throw new InvalidDataException("Распакованный пакет слишком большой.");
            expanded += entry.Length;
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            using var output = new FileStream(file, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            using var input = entry.Open();
            long written = 0;
            while (true)
            {
                token.ThrowIfCancellationRequested();
                int count = input.Read(buffer);
                if (count == 0) break;
                written += count;
                if (written > entry.Length) throw new InvalidDataException("Пакет содержит файл неверной длины.");
                output.Write(buffer, 0, count);
            }
            if (written != entry.Length) throw new InvalidDataException("Пакет содержит неполный файл.");
        }
        CheckFiles(target, version);
    }

    private static void CheckFiles(string folder, Version version)
    {
        if (RequiredFiles.Any(name => !File.Exists(Path.Combine(folder, name)) || new FileInfo(Path.Combine(folder, name)).Length == 0))
            throw new InvalidDataException("В пакете не хватает файлов KVN или Xray.");
        var info = FileVersionInfo.GetVersionInfo(Path.Combine(folder, "Kvn.Windows.dll"));
        if (new Version(info.FileMajorPart, info.FileMinorPart, info.FileBuildPart, info.FilePrivatePart) != version)
            throw new InvalidDataException("Версия в пакете не совпадает с тегом GitHub.");
    }

    internal string Location(PreparedUpdate update) => Path.Combine(Versions, $"{update.Version.ToString(3)}-{update.Slot:N}");

    public async Task StartPrepared(PreparedUpdate update, CancellationToken token)
    {
        EnsureDirectory(root);
        EnsureDirectory(Versions);
        using var gate = new FileStream(Path.Combine(root, ".install.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        if (ReadCurrent() is { } current && current.Version >= update.Version)
            throw new InvalidDataException("Эта или более новая версия уже установлена. Откройте KVN заново.");
        string folder = Location(update);
        RejectReparsePoint(folder);
        CheckFiles(folder, update.Version);
        string id = Guid.NewGuid().ToString("N");
        using var ready = new EventWaitHandle(false, EventResetMode.ManualReset, ReadyPrefix + id);
        using var process = Launch(folder, ["--update-ready", id]);
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(18));
            while (!ready.WaitOne(0))
            {
                if (process.HasExited) throw new InvalidDataException("Новая версия завершилась при запуске. Текущая версия доступна.");
                await Task.Delay(100, deadline.Token);
            }
            token.ThrowIfCancellationRequested();
            if (process.HasExited) throw new InvalidDataException("Новая версия завершилась при запуске. Текущая версия доступна.");
            Commit(update);
        }
        catch (Exception ex)
        {
            try { if (!process.HasExited) process.Kill(); }
            catch (InvalidOperationException) { }
            if (ex is OperationCanceledException && !token.IsCancellationRequested)
                throw new InvalidDataException("Новая версия не подтвердила запуск. Текущая версия доступна.");
            throw;
        }
    }

    public bool TryLaunchNewer(Version version, string[] arguments)
    {
        try
        {
            if (ReadCurrent() is not { } current || current.Version <= version) return false;
            string folder = Location(current);
            RejectReparsePoint(folder);
            CheckFiles(folder, current.Version);
            using var process = Launch(folder, arguments);
            return true;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }

    internal PreparedUpdate? ReadCurrent()
    {
        if (!File.Exists(Pointer)) return null;
        RejectReparsePoint(root);
        RejectReparsePoint(Versions);
        RejectReparsePoint(Pointer);
        if (new FileInfo(Pointer).Length > 100) return null;
        string[] fields = File.ReadAllText(Pointer).Trim().Split(' ');
        return fields is [var version, var slot] && GitHubUpdates.TryVersion(version, out var value) &&
            Guid.TryParseExact(slot, "N", out var id) ? new PreparedUpdate(value, id) : null;
    }

    private void Commit(PreparedUpdate update)
    {
        string staging = Path.Combine(root, ".current-" + Guid.NewGuid().ToString("N"));
        try
        {
            File.WriteAllText(staging, $"{update.Version.ToString(3)} {update.Slot:N}");
            File.Move(staging, Pointer, overwrite: true);
        }
        finally { File.Delete(staging); }
    }

    private static Process Launch(string folder, string[] arguments)
    {
        var start = new ProcessStartInfo(Path.Combine(folder, "Kvn.Windows.exe")) { WorkingDirectory = folder };
        foreach (string argument in arguments) start.ArgumentList.Add(argument);
        return Process.Start(start) ?? throw new InvalidOperationException("Windows не запустила новую версию KVN.");
    }

    private static void EnsureDirectory(string folder)
    {
        Directory.CreateDirectory(folder);
        RejectReparsePoint(folder);
    }

    private static void RejectReparsePoint(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("Папка обновлений перенаправлена. Выберите обычную папку установки KVN.");
    }
}
