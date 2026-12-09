using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;

namespace Kvn.Windows;

internal static class WindowsTunnel
{
    private const string CoreDigest = "1CA7A2CF61BA2C5D20B21A80D405B57933939751081CB289F07BD8DDF7CC3185";
    private const string DriverDigest = "E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE";

    public static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static async Task<string> VerifiedCore(string directory, CancellationToken token)
    {
        if (!IsElevated())
            throw new InvalidOperationException("Для системного VPN Windows требуются права администратора.");
        string exe = Path.Combine(directory, "xray.exe");
        foreach (var (file, digest) in new[] { (exe, CoreDigest), (Path.Combine(directory, "wintun.dll"), DriverDigest) })
        {
            if (!File.Exists(file))
                throw new InvalidDataException("В сборке отсутствует Xray или драйвер Wintun. Запустите обновлённую сборку KVN.");
            await using var stream = File.OpenRead(file);
            if (Convert.ToHexString(await SHA256.HashDataAsync(stream, token)) != digest)
                throw new InvalidDataException("Проверка комплекта Xray и Wintun не прошла. Переустановите сборку KVN.");
        }
        return exe;
    }

    internal static NetworkInterface? TunnelInterface() =>
        NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(network =>
            network.Name.Equals(XrayConfig.TunnelName, StringComparison.OrdinalIgnoreCase) &&
            network.OperationalStatus == OperationalStatus.Up);

    public static bool IsTunnelUp() => TunnelInterface() is not null;

    public static (ulong Luid, bool Ipv6)? InspectRoutes()
    {
        var tunnel = TunnelInterface();
        if (tunnel is null) return null;
        var properties = tunnel.GetIPProperties();
        if (!properties.UnicastAddresses.Any(entry => entry.Address.ToString() == XrayConfig.TunnelAddress))
            return null;
        var v4 = properties.GetIPv4Properties();
        if (v4 is null || !UsesAdapter("9.9.9.9", v4.Index) || !UsesAdapter("208.67.222.222", v4.Index))
            return null;
        var v6 = properties.GetIPv6Properties();
        bool ipv6 = v6 is not null &&
            properties.UnicastAddresses.Any(entry => entry.Address.ToString() == XrayConfig.TunnelAddressV6);
        if (ipv6 && !UsesAdapter("2606:4700:4700::1111", v6!.Index)) return null;
        return ConvertInterfaceIndexToLuid((uint)v4.Index, out ulong luid) == 0 ? (luid, ipv6) : null;
    }

    private static bool UsesAdapter(string address, int index)
    {
        var serialized = new IPEndPoint(IPAddress.Parse(address), 0).Serialize();
        byte[] sockaddr = serialized.Buffer[..serialized.Size].ToArray();
        return GetBestInterfaceEx(sockaddr, out uint selected) == 0 && selected == index;
    }

    public static bool RequestGracefulStop(Process child)
    {
        // A WPF process normally has no console. Signal only an isolated child console.
        if (!AttachConsole((uint)child.Id)) return false;
        try
        {
            uint[] members = new uint[3];
            uint count = GetConsoleProcessList(members, (uint)members.Length);
            if (count != 2 || !members.Contains((uint)child.Id) || !members.Contains((uint)Environment.ProcessId))
                return false;
            if (!SetConsoleCtrlHandler(IntPtr.Zero, true)) return false;
            return GenerateConsoleCtrlEvent(0, 0) && child.WaitForExit(4000);
        }
        finally
        {
            FreeConsole();
            SetConsoleCtrlHandler(IntPtr.Zero, false);
        }
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint GetBestInterfaceEx(byte[] address, out uint interfaceIndex);
    [DllImport("iphlpapi.dll")]
    private static extern uint ConvertInterfaceIndexToLuid(uint interfaceIndex, out ulong luid);
    [DllImport("kernel32.dll")]
    private static extern bool AttachConsole(uint id);
    [DllImport("kernel32.dll")]
    private static extern bool FreeConsole();
    [DllImport("kernel32.dll")]
    private static extern uint GetConsoleProcessList([Out] uint[] ids, uint count);
    [DllImport("kernel32.dll")]
    private static extern bool SetConsoleCtrlHandler(IntPtr handler, bool add);
    [DllImport("kernel32.dll")]
    private static extern bool GenerateConsoleCtrlEvent(uint controlEvent, uint groupId);
}
