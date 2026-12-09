using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Kvn.Windows;

internal sealed record ExecutableEntry(string Path)
{
    public string Name => System.IO.Path.GetFileName(Path);

    public static string Normalize(string path)
    {
        if (!System.IO.Path.IsPathFullyQualified(path) ||
            !string.Equals(System.IO.Path.GetExtension(path), ".exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Выберите исполняемый файл Windows (.exe).");
        return System.IO.Path.GetFullPath(path);
    }

    public static ExecutableEntry[] Running(CancellationToken token)
    {
        var buffer = new char[32768];
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var processes = Process.GetProcesses();
        try
        {
            foreach (var process in processes)
            {
                token.ThrowIfCancellationRequested();
                using var handle = OpenProcess(0x1000, false, process.Id); // PROCESS_QUERY_LIMITED_INFORMATION
                int length = buffer.Length;
                if (handle.IsInvalid || !QueryFullProcessImageNameW(handle, 0, buffer, ref length)) continue;
                string path = new(buffer, 0, length);
                if (path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) paths.Add(path);
            }
        }
        finally
        {
            foreach (var process in processes) process.Dispose();
        }
        return paths.Select(path => new ExecutableEntry(path)).OrderBy(app => app.Name, StringComparer.CurrentCultureIgnoreCase)
            .ThenBy(app => app.Path, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    [DllImport("kernel32.dll")]
    private static extern SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, int id);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags, [Out] char[] name, ref int length);
}
