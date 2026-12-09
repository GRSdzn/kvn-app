using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Kvn.Windows;

internal sealed record ClientSettings(string Url, FeedKind Feed, string? NodeId, LocalRule[] Rules, bool ForceFull = false,
    string[]? DirectApplications = null);

internal sealed class ClientStorage(string root)
{
    public static string DefaultRoot => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "KvnClient");
    public ClientSettings? Read() => ReadProtected<ClientSettings>("settings.dat");

    public T? ReadProtected<T>(string file)
    {
        string path = Path.Combine(root, file);
        if (!File.Exists(path)) return default;
        var plain = ProtectedData.Unprotect(File.ReadAllBytes(path), null, DataProtectionScope.CurrentUser);
        try { return JsonSerializer.Deserialize<T>(plain); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    public void Save(ClientSettings settings) => SaveProtected("settings.dat", settings);

    public void SaveProtected<T>(string file, T settings)
    {
        Directory.CreateDirectory(root);
        var plain = JsonSerializer.SerializeToUtf8Bytes(settings);
        string path = Path.Combine(root, file);
        string staging = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllBytes(staging, ProtectedData.Protect(plain, null, DataProtectionScope.CurrentUser));
            File.Move(staging, path, true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            File.Delete(staging);
        }
    }

    public async Task<string> Assets(HttpClient http, RoutingProfile? profile, string executable, CancellationToken token)
    {
        string fallback = Path.GetDirectoryName(Path.GetFullPath(executable))!;
        if (profile is null) return fallback;
        string?[] urls = [profile.GeoSite, profile.GeoIp];
        string[] names = ["geosite.dat", "geoip.dat"];
        string id = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(urls))))[..16];
        string cache = Path.Combine(root, "geo", id);
        Directory.CreateDirectory(cache);
        string marker = Path.Combine(cache, "validated.txt");
        if (File.Exists(marker) && File.GetLastWriteTimeUtc(marker) > DateTime.UtcNow.AddDays(-7) &&
            Guid.TryParseExact(File.ReadAllText(marker), "N", out var selected))
        {
            string cached = Path.Combine(cache, selected.ToString("N"));
            if (names.All(name => File.Exists(Path.Combine(cached, name)))) return cached;
        }
        string directory = Path.Combine(cache, Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            for (int i = 0; i < names.Length; i++)
            {
                string name = names[i];
                string target = Path.Combine(directory, name);
                if (urls[i] is { Length: > 0 } url) await DownloadAsset(http, url, name, target, token);
                else if (File.Exists(Path.Combine(fallback, name))) File.Copy(Path.Combine(fallback, name), target);
            }
            return directory;
        }
        catch
        {
            DiscardAssets(directory);
            throw;
        }
    }

    public void ConfirmAssets(string directory)
    {
        if (!IsManaged(directory)) return;
        string marker = Path.Combine(Path.GetDirectoryName(directory)!, "validated.txt");
        string name = Path.GetFileName(directory);
        if (File.Exists(marker) && File.ReadAllText(marker) == name) return;
        File.WriteAllText(marker + ".tmp", name);
        File.Move(marker + ".tmp", marker, true);
    }

    public void DiscardAssets(string directory)
    {
        if (!IsManaged(directory)) return;
        string marker = Path.Combine(Path.GetDirectoryName(directory)!, "validated.txt");
        if (File.Exists(marker) && File.ReadAllText(marker) == Path.GetFileName(directory)) return;
        foreach (string name in new[] { "geosite.dat", "geoip.dat" })
            File.Delete(Path.Combine(directory, name));
        if (Directory.Exists(directory)) Directory.Delete(directory);
    }

    private bool IsManaged(string path) => Guid.TryParseExact(Path.GetFileName(path), "N", out _) &&
        Directory.GetParent(path)?.Parent?.FullName.Equals(Path.Combine(root, "geo"), StringComparison.OrdinalIgnoreCase) == true;

    private static async Task DownloadAsset(HttpClient http, string url, string name, string target, CancellationToken token)
    {
        var uri = SubscriptionHttp.ValidateUrl(url);
        bool IsSource(Uri candidate) => candidate.Query.Length == 0 &&
            (candidate.Host == "github.com" && candidate.AbsolutePath == $"/Loyalsoldier/v2ray-rules-dat/releases/latest/download/{name}" ||
             candidate.Host == "cdn.jsdelivr.net" && candidate.AbsolutePath == $"/gh/Loyalsoldier/v2ray-rules-dat@release/{name}" ||
             candidate.Host == "raw.githubusercontent.com" && candidate.AbsolutePath == $"/Loyalsoldier/v2ray-rules-dat/release/{name}");
        if (!IsSource(uri))
            throw new InvalidDataException("Профиль ссылается на источник геобаз, который не разрешён в этой версии.");

        string staging = target + ".tmp";
        try
        {
            for (int redirects = 0; redirects < 4; redirects++)
            {
                bool release = uri.Host == "github.com" &&
                    uri.AbsolutePath.StartsWith("/Loyalsoldier/v2ray-rules-dat/releases/download/", StringComparison.Ordinal) &&
                    uri.AbsolutePath.EndsWith("/" + name, StringComparison.Ordinal);
                bool asset = uri.Host == "release-assets.githubusercontent.com";
                if (uri.Scheme != "https" || !uri.IsDefaultPort || uri.UserInfo.Length != 0 ||
                    (!IsSource(uri) && !release && !asset))
                    throw new InvalidDataException("Сервер вернул неподдерживаемый адрес геобазы.");
                using var response = await http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, token);
                if ((int)response.StatusCode is >= 300 and < 400 && response.Headers.Location is { } next)
                {
                    uri = next.IsAbsoluteUri ? next : new Uri(uri, next);
                    continue;
                }
                if (!response.IsSuccessStatusCode)
                    throw new InvalidDataException($"Сервер геобаз вернул HTTP {(int)response.StatusCode}.");
                await using (var output = File.Create(staging))
                    await SubscriptionHttp.CopyLimited(response.Content, output, 64 * 1024 * 1024, token);
                File.Move(staging, target, true);
                return;
            }
            throw new InvalidDataException("Слишком много перенаправлений при загрузке геобазы.");
        }
        finally { if (File.Exists(staging)) File.Delete(staging); }
    }
}

internal sealed record LaunchPlan(string Executable, string Assets, string Config, int? Port, int ManagementPort, string Password,
    TunnelPolicy? Policy = null)
{
    public bool SystemTunnel => Policy is not null;
}

internal sealed class XrayRuntime : IDisposable
{
    private Process? process;
    private Mutex? networkLease;
    private bool ownsTunnel;
    private bool installedProtection;
    private ulong? tunnelLuid;
    public LaunchPlan? Current { get; private set; }
    public bool Running
    {
        get
        {
            try { return process is { HasExited: false }; }
            catch (InvalidOperationException) { return false; }
        }
    }

    public LockedConnectionRecovery StartRecovery(string executable)
    {
        AcquireNetwork();
        if (WindowsTunnel.IsTunnelUp())
            throw new InvalidOperationException("Другой экземпляр KVN уже использует туннель. Отключите его перед новым подключением.");
        return new LockedConnectionRecovery(executable);
    }

    public void LockForReconnect(LaunchPlan plan)
    {
        if (plan.Policy is not { } policy)
            throw new InvalidOperationException("Для переподключения нужен системный туннель.");
        AcquireNetwork();
        if (!ownsTunnel && WindowsTunnel.IsTunnelUp())
            throw new InvalidOperationException("Туннель уже используется другим экземпляром KVN.");
        WindowsKillSwitch.Arm(plan.Executable, policy, null);
        installedProtection = true;
        Stop();
    }

    public void AbortConnection(bool restoreOrdinaryInternet)
    {
        if (restoreOrdinaryInternet && installedProtection) Disconnect();
        else if (Running) Stop();
    }

    public static int AllocatePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    public HttpClient UpdateClient()
    {
        if (Current is { } plan)
        {
            if (!Running) throw new InvalidOperationException("Прокси остановился. Обновление не переключено на прямой запрос.");
            return ProxiedClient(plan);
        }
        return SubscriptionHttp.Create(null);
    }

    private static HttpClient ProxiedClient(LaunchPlan plan) => SubscriptionHttp.Create(
        new WebProxy($"http://127.0.0.1:{plan.ManagementPort}") { Credentials = new NetworkCredential("kvn", plan.Password) });

    public static async Task<IPAddress> Resolve(HttpClient http, Uri endpoint, CancellationToken token)
    {
        if (IPAddress.TryParse(endpoint.IdnHost, out var address)) return address;
        foreach (string type in new[] { "A", "AAAA" })
        {
            using var request = new HttpRequestMessage(HttpMethod.Get,
                "https://1.1.1.1/dns-query?type=" + type + "&name=" + Uri.EscapeDataString(endpoint.IdnHost));
            request.Headers.Accept.ParseAdd("application/dns-json");
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
            if (!response.IsSuccessStatusCode) continue;
            using var body = new MemoryStream();
            await SubscriptionHttp.CopyLimited(response.Content, body, 65536, token);
            using var json = JsonDocument.Parse(body.ToArray());
            if (!json.RootElement.TryGetProperty("Answer", out var answers)) continue;
            foreach (var answer in answers.EnumerateArray())
                if (answer.TryGetProperty("data", out var data) && IPAddress.TryParse(data.GetString(), out address))
                    return address;
        }
        throw new InvalidDataException("Не удалось получить адрес узла через зашифрованный DNS.");
    }

    public async Task Apply(LaunchPlan candidate, CancellationToken token, bool verifyUnchanged = false)
    {
        if (Running && Current is { } active && active.Executable == candidate.Executable &&
            active.Assets == candidate.Assets && active.Config == candidate.Config && active.Policy == candidate.Policy)
        {
            if (verifyUnchanged && active.SystemTunnel) await CheckSystemTraffic(token);
            return;
        }
        await Validate(candidate, token);
        token.ThrowIfCancellationRequested();

        var previous = Running ? Current : null;
        if (candidate.Policy is { } policy)
        {
            AcquireNetwork();
            if (!ownsTunnel && WindowsTunnel.IsTunnelUp())
                throw new InvalidOperationException("Другой экземпляр KVN уже использует туннель. Отключите его перед новым подключением.");
            WindowsKillSwitch.Arm(candidate.Executable, policy, null);
            installedProtection = true;
        }
        Stop();
        try { await Run(candidate, token); }
        catch
        {
            if (previous is not null)
            {
                try
                {
                    using var rollback = new CancellationTokenSource(TimeSpan.FromSeconds(25));
                    if (previous.Policy is { } previousPolicy)
                        WindowsKillSwitch.Arm(previous.Executable, previousPolicy, null);
                    await Run(previous, rollback.Token, verifyConnection: false);
                }
                catch { Stop(); }
            }
            throw;
        }
    }

    internal static async Task Validate(LaunchPlan candidate, CancellationToken token)
    {
        using var validation = Start(candidate, test: true);
        try
        {
            await Feed(validation, candidate.Config, token);
            await validation.WaitForExitAsync(token).WaitAsync(TimeSpan.FromSeconds(15), token);
            if (validation.ExitCode != 0)
                throw new InvalidDataException("Xray отклонил конфигурацию. Проверьте версию ядра и наличие групп в геобазах.");
        }
        finally { Kill(validation); }

    }

    private async Task Run(LaunchPlan plan, CancellationToken token, bool verifyConnection = true)
    {
        // Check before starting so readiness never matches an old listener on the configured port.
        if (plan.Port is { } portNumber)
        {
            using var port = new TcpListener(IPAddress.Loopback, portNumber);
            port.Start();
        }
        using (var port = new TcpListener(IPAddress.Loopback, plan.ManagementPort)) port.Start();
        var child = Start(plan, test: false);
        process = child;
        ownsTunnel = plan.SystemTunnel;
        try
        {
            await Feed(child, plan.Config, token);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(25));
            if (plan.Port is { } port) await WaitForListener(child, port, deadline.Token);
            await WaitForListener(child, plan.ManagementPort, deadline.Token);
            if (plan.Policy is { } policy)
            {
                (ulong Luid, bool Ipv6)? routes;
                while ((routes = WindowsTunnel.InspectRoutes()) is null)
                {
                    if (child.HasExited) throw TunnelStartError();
                    if (deadline.IsCancellationRequested && !token.IsCancellationRequested) throw TunnelStartError();
                    await Task.Delay(150, token);
                }
                WindowsKillSwitch.Arm(plan.Executable, policy with { AllowDirect = false }, routes.Value.Luid);
                tunnelLuid = routes.Value.Luid;
                if (verifyConnection) await VerifySystemTraffic(plan, routes.Value.Ipv6, token);
            }
            token.ThrowIfCancellationRequested();
            if (child.HasExited) throw new InvalidOperationException("Процесс Xray завершился.");
            if (plan.Policy is { AllowDirect: true } directPolicy)
                WindowsKillSwitch.Arm(plan.Executable, directPolicy, tunnelLuid);
            Current = plan;
        }
        catch { Stop(); throw; }
    }

    public async Task CheckSystemTraffic(CancellationToken token)
    {
        if (!Running || Current is not { SystemTunnel: true } plan ||
            WindowsTunnel.InspectRoutes() is not { } routes || routes.Luid != tunnelLuid || WindowsKillSwitch.IsArmed(requireAll: true) != true)
            throw new InvalidOperationException("Системный маршрут Windows через KVN недоступен.");
        await VerifySystemTraffic(plan, routes.Ipv6, token);
    }

    private static async Task VerifySystemTraffic(LaunchPlan plan, bool ipv6, CancellationToken token)
    {
        using var viaCore = ProxiedClient(plan);
        try { _ = await ReadPublicEgress(viaCore, token); }
        catch (Exception ex) when (IsProbeError(ex, token))
        {
            throw new InvalidOperationException("Xray запущен, но проверочный HTTPS-запрос через выбранный сервер не прошёл.");
        }

        var dnsChecks = ipv6
            ? new[] { CheckTunnelDns(XrayConfig.TunnelDnsAddress, token), CheckTunnelDns(XrayConfig.TunnelDnsAddressV6, token) }
            : new[] { CheckTunnelDns(XrayConfig.TunnelDnsAddress, token) };
        try { await Task.WhenAll(dnsChecks); }
        catch (Exception ex) when (IsProbeError(ex, token) || ex is SocketException)
        {
            throw new InvalidOperationException("Сервер отвечает по HTTPS, но проверка DNS в сетевом туннеле Windows не прошла.");
        }
    }

    private static bool IsProbeError(Exception ex, CancellationToken userToken) =>
        !userToken.IsCancellationRequested && (ex is HttpRequestException or InvalidDataException or OperationCanceledException);

    private static async Task CheckTunnelDns(string server, CancellationToken token)
    {
        var address = IPAddress.Parse(server);
        using var udp = new UdpClient(address.AddressFamily);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(6));
        udp.Connect(address, 53);
        byte[] query = Convert.FromHexString("000001000001000000000000076578616D706C6503636F6D0000010001");
        RandomNumberGenerator.Fill(query.AsSpan(0, 2));
        await udp.SendAsync(query, deadline.Token);
        byte[] answer = (await udp.ReceiveAsync(deadline.Token)).Buffer;
        if (answer.Length < 12 || answer[0] != query[0] || answer[1] != query[1] ||
            (answer[2] & 0x80) == 0 || (answer[3] & 0x0F) != 0 || (answer[6] == 0 && answer[7] == 0))
            throw new InvalidDataException("Проверочный DNS-запрос не вернул адрес.");
    }

    internal static async Task<IPAddress> ReadPublicEgress(HttpClient http, CancellationToken token)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(9));
        using var response = await http.GetAsync("https://1.1.1.1/cdn-cgi/trace",
            HttpCompletionOption.ResponseHeadersRead, timeout.Token);
        if (!response.IsSuccessStatusCode)
            throw new InvalidDataException("Проверочный HTTPS-ресурс недоступен.");
        using var body = new MemoryStream();
        await SubscriptionHttp.CopyLimited(response.Content, body, 8192, timeout.Token);
        foreach (var line in Encoding.UTF8.GetString(body.ToArray()).Split('\n'))
            if (line.StartsWith("ip=", StringComparison.Ordinal) && IPAddress.TryParse(line[3..].Trim(), out var ip))
                return ip;
        throw new InvalidDataException("Проверочный HTTPS-ресурс не вернул ожидаемый ответ.");
    }

    private static async Task WaitForListener(Process child, int port, CancellationToken token)
    {
        while (!child.HasExited)
        {
            using var client = new TcpClient();
            try { await client.ConnectAsync(IPAddress.Loopback, port, token); return; }
            catch (SocketException) { await Task.Delay(80, token); }
        }
        throw TunnelStartError();
    }

    private static InvalidOperationException TunnelStartError() =>
        new("Xray не смог поднять туннель. Проверьте, не подключён ли другой VPN, и повторите запуск.");

    private static Process Start(LaunchPlan plan, bool test)
    {
        var executable = Path.GetFullPath(plan.Executable);
        if (!File.Exists(executable) || !Path.GetFileName(executable).Equals("xray.exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Выберите установленный xray.exe.");
        var args = new ProcessStartInfo(executable)
        {
            UseShellExecute = false, CreateNoWindow = test || !plan.SystemTunnel,
            WindowStyle = ProcessWindowStyle.Hidden, RedirectStandardInput = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false), WorkingDirectory = Path.GetDirectoryName(executable)!
        };
        args.ArgumentList.Add("run");
        if (test) args.ArgumentList.Add("-test");
        args.ArgumentList.Add("-config");
        args.ArgumentList.Add("stdin:");
        args.Environment["XRAY_LOCATION_ASSET"] = plan.Assets;
        var child = Process.Start(args) ?? throw new InvalidOperationException("Не удалось запустить Xray.");
        // Never print native logs. They can contain credentials and request destinations.
        child.BeginOutputReadLine();
        child.BeginErrorReadLine();
        return child;
    }

    private static async Task Feed(Process child, string config, CancellationToken token)
    {
        await child.StandardInput.WriteAsync(config.AsMemory(), token);
        child.StandardInput.Close();
    }

    private static void Kill(Process child)
    {
        if (child.HasExited) return;
        try { child.Kill(entireProcessTree: true); }
        catch (InvalidOperationException) when (child.HasExited) { }
        if (!child.WaitForExit(3000))
            throw new InvalidOperationException("Xray ещё завершает работу. Повторите отключение VPN.");
    }

    public void Stop()
    {
        if (process is { } child)
        {
            if (!child.HasExited && (!ownsTunnel || !WindowsTunnel.RequestGracefulStop(child))) Kill(child);
            child.Dispose();
        }
        process = null;
        ownsTunnel = false;
        tunnelLuid = null;
        Current = null;
    }

    public void Disconnect()
    {
        AcquireNetwork();
        if (!ownsTunnel && WindowsTunnel.IsTunnelUp())
            throw new InvalidOperationException("Отключите VPN в экземпляре KVN, который запустил туннель.");
        if (Current?.Policy is { } policy)
            WindowsKillSwitch.Arm(Current.Executable, policy, null);
        Stop();
        WindowsKillSwitch.Release();
        installedProtection = false;
        networkLease?.Dispose();
        networkLease = null;
    }

    private void AcquireNetwork()
    {
        if (networkLease is not null) return;
        var lease = new Mutex(false, @"Global\KVN-SystemTunnel", out bool created);
        if (!created)
        {
            lease.Dispose();
            throw new InvalidOperationException("Управление туннелем уже открыто в другом экземпляре KVN.");
        }
        networkLease = lease;
    }

    public void Dispose()
    {
        try { Stop(); }
        finally { networkLease?.Dispose(); }
    }
}

internal sealed class LockedConnectionRecovery : IDisposable
{
    private readonly WindowsKillSwitch.RecoveryAccess access;
    private readonly HttpClient dns;
    public HttpClient Http { get; }

    public LockedConnectionRecovery(string executable)
    {
        access = new(executable);
        dns = SubscriptionHttp.Create(null, Connect);
        Http = SubscriptionHttp.Create(null, async (context, token) =>
        {
            var endpoint = context.DnsEndPoint;
            var address = await XrayRuntime.Resolve(dns, new UriBuilder("https", endpoint.Host, endpoint.Port).Uri, token);
            return await Connect(new IPEndPoint(address, endpoint.Port), token);
        });
    }

    private ValueTask<Stream> Connect(SocketsHttpConnectionContext context, CancellationToken token) =>
        Connect(new IPEndPoint(IPAddress.Parse(context.DnsEndPoint.Host), context.DnsEndPoint.Port), token);

    private async ValueTask<Stream> Connect(IPEndPoint endpoint, CancellationToken token)
    {
        access.Allow(endpoint, token);
        var socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(endpoint, token).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch { socket.Dispose(); throw; }
    }

    public void Dispose()
    {
        Http.Dispose();
        dns.Dispose();
        access.Dispose();
    }
}
