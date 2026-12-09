using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Kvn.Windows;

const string node = "vless://11111111-2222-4333-8444-555555555555@example.org:443?security=tls&type=xhttp&mode=stream-up&x_padding_bytes=100-1000&ech=example#Example";
string profile = Base64("""
    {"Name":"Demo","GlobalProxy":"false","FakeDNS":true,"ProxySites":["domain:example.org"],
     "BlockSites":["domain:blocked.example.org"],"RouteOrder":"block-proxy-direct"}
    """);
var happ = Subscription.Parse(Base64(node), $"happ://routing/onadd/{profile}", "true", "12", FeedKind.Happ);
var incy = Subscription.Parse(Base64(node + "\nincy://routing/onadd/" + profile), null, null, null, FeedKind.Incy);
Check(happ.Nodes.Length == 1 && happ.Routing?.GlobalProxy == false && happ.RefreshAfter.TotalHours == 12, "Happ header");
Check(incy.Routing?.ProxySites.Single() == "domain:example.org", "Incy body");
ProfileBackupChecks.Run(happ, incy);
string described = $"#Profile-Title: Из тела\n#announce: Объявление\n#profile-update-interval: 8\n{node}";
var branded = Subscription.Parse(Base64(described), null, null, "6", FeedKind.Incy,
    key => key == "profile-title" ? $"base64:{Base64("Мой VPN\nУзлы в Европе")}" : null);
Check(branded.Title == "Мой VPN" && branded.Description == "Узлы в Европе" &&
    branded.RefreshAfter == TimeSpan.FromHours(6) && branded.IgnoredEntries == 0, "HTTP metadata takes priority over inline metadata");
var fallback = Subscription.Parse(described, null, null, "bad", FeedKind.Happ,
    key => key == "profile-title" ? "base64:invalid!" : null);
Check(fallback.Title == "Из тела" && fallback.Description == "Объявление" &&
    fallback.RefreshAfter == TimeSpan.FromHours(8), "Body metadata survives invalid optional headers");
var descriptionHeader = Subscription.Parse(node, null, null, null, FeedKind.Incy, key => key switch
{
    "subscription-name" => "Optional title",
    "profile-description" => $"base64:{Base64("Описание")}",
    _ => null
});
Check(descriptionHeader.Title == "Optional title" && descriptionHeader.Description == "Описание" &&
    descriptionHeader.RefreshAfter == TimeSpan.FromHours(12), "Description header, alias and interval default");
Check(Subscription.Parse(node, "off", null, null, FeedKind.Happ).Routing is null, "Explicit disable decoded");
var exception = XrayConfig.DomainRule("=example.net", "direct");
string Compile(Subscription feed, bool split) =>
    XrayConfig.Build(feed.Nodes[0], IPAddress.Loopback, feed.Routing, split, [exception], 10808, 10809, "checks-only");
using var strict = JsonDocument.Parse(Compile(happ, false));
using var split = JsonDocument.Parse(Compile(happ, true));
Check(!strict.RootElement.GetProperty("outbounds").EnumerateArray().Any(x => x.GetProperty("tag").GetString() == "direct"),
    "Strict config lacks direct egress");
var rules = split.RootElement.GetProperty("routing").GetProperty("rules");
Check(rules[0].GetProperty("outboundTag").GetString() == "proxy" &&
      rules[1].GetProperty("outboundTag").GetString() == "block" &&
      rules[2].GetProperty("domain")[0].GetString() == "full:example.net" &&
      split.RootElement.GetProperty("outbounds")[0].GetProperty("tag").GetString() == "direct" &&
      rules.EnumerateArray().All(rule => !rule.TryGetProperty("network", out _)), "Split default leaves IPIfNonMatch usable");
string CompileTun(Subscription feed, VlessNode server, IPAddress address, bool useServerRules, int managementPort, string password) =>
    XrayConfig.Build(server, address, feed.Routing, useServerRules && feed.Routing is not null,
        [], null, managementPort, password, tun: true);
using var tun = JsonDocument.Parse(CompileTun(happ, happ.Nodes[0], IPAddress.Loopback, true, 10809, "checks-only"));
var tunEntry = tun.RootElement.GetProperty("inbounds").EnumerateArray()
    .Single(entry => entry.GetProperty("protocol").GetString() == "tun");
Check(tunEntry.GetProperty("settings").GetProperty("autoSystemRoutingTable").GetArrayLength() == 2 &&
    tunEntry.GetProperty("sniffing").GetProperty("routeOnly").GetBoolean(), "System tunnel covers both address families");
var tunRules = tun.RootElement.GetProperty("routing").GetProperty("rules");
Check(tunRules[1].GetProperty("port").GetInt32() == 53 &&
    tunRules[1].GetProperty("outboundTag").GetString() == "system-dns" &&
    tunRules[1].GetProperty("ip").GetArrayLength() == 2 &&
    tunRules[2].GetProperty("port").GetInt32() == 53 &&
    tunRules[2].GetProperty("outboundTag").GetString() == "block" &&
    tunRules[3].GetProperty("network").GetString() == "udp" &&
    tunRules[3].GetProperty("outboundTag").GetString() == "block" &&
    !tunRules.EnumerateArray().Any(rule => rule.TryGetProperty("ip", out var ips) &&
        ips.EnumerateArray().Any(ip => ip.GetString() == "1.1.1.1/32")),
    "Internal DNS only, other UDP blocked, no public probe rule");
Check(tun.RootElement.GetProperty("inbounds").GetArrayLength() == 2, "No user-facing HTTP listener in VPN mode");
Check(tunEntry.GetProperty("sniffing").GetProperty("destOverride")[0].GetString() == "fakedns" &&
    tun.RootElement.GetProperty("dns").GetProperty("servers")[0].GetProperty("skipFallback").GetBoolean(), "FakeDNS is limited to matching domains in split mode");
var stream = strict.RootElement.GetProperty("outbounds")[0].GetProperty("streamSettings");
Check(stream.GetProperty("tlsSettings").GetProperty("echConfigList").GetString() == "example" &&
    stream.GetProperty("xhttpSettings").GetProperty("xPaddingBytes").GetString() == "100-1000", "Transport fields preserved");
var realityNode = VlessNode.Parse("vless://11111111-2222-4333-8444-555555555555@example.org:8443?" +
    "type=tcp&security=reality&sni=example.org&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=0123&support-x25519mlkem768=true");
using var reality = JsonDocument.Parse(XrayConfig.Build(realityNode, IPAddress.Loopback, null, false, [], 10808, 10809, "checks-only"));
var realitySettings = reality.RootElement.GetProperty("outbounds")[0].GetProperty("streamSettings").GetProperty("realitySettings");
Check(realitySettings.GetProperty("shortId").GetString() == "0123" &&
    realitySettings.GetProperty("password").GetString() == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "REALITY fields preserved");
try
{
    var unsupported = Subscription.Parse(node.Replace("type=xhttp", "type=xhttp&allowInsecure=true"),
        null, null, null, FeedKind.Happ);
    _ = Compile(unsupported, false);
    throw new Exception("Insecure option accepted");
}
catch (InvalidDataException) { }

CheckWfpLayout();
await UpdateChecks.Metadata();
if (Array.IndexOf(args, "--updates-zip") is int updateIndex && updateIndex >= 0)
    await UpdateChecks.Package(args[updateIndex + 1]);
CheckVpnHealth();
CheckReconnectSchedule();
CheckTrafficOverview(incy.Routing!);
if (args.Length != 0)
{
    string executable = Path.GetFullPath(args[0]);
    if (args.Contains("--wfp-read"))
    {
        Console.WriteLine($"KVN persistent filters: {WindowsKillSwitch.IsArmed()?.ToString() ?? "access denied"}");
        return;
    }
    if (args.Contains("--wfp-validate"))
    {
        var before = WindowsKillSwitch.IsArmed();
        using var recovery = new WindowsKillSwitch.RecoveryAccess(Environment.ProcessPath!);
        foreach (var address in new[] { IPAddress.Parse("192.0.2.9"), IPAddress.Parse("2001:db8::9") })
        {
            WindowsKillSwitch.Arm(executable, new TunnelPolicy(address, 443, false), null, verifyOnly: true);
            WindowsKillSwitch.Arm(executable, new TunnelPolicy(address, 443, false), 1, verifyOnly: true);
            WindowsKillSwitch.Arm(executable, new TunnelPolicy(address, 443, true), 1, verifyOnly: true);
            recovery.Allow(new IPEndPoint(address, 443), CancellationToken.None, verifyOnly: true);
        }
        Check(WindowsKillSwitch.IsArmed() == before, "WFP validation left no temporary filter active");
        Console.WriteLine("BFE accepted both address families. Filter transactions were aborted without applying them.");
        return;
    }
    string assets = Path.GetDirectoryName(executable)!;
    using var runtime = new XrayRuntime();
    int port = XrayRuntime.AllocatePort();
    int management = XrayRuntime.AllocatePort();
    while (management == port) management = XrayRuntime.AllocatePort();
    string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(18));
    var fixture = Subscription.Parse(node.Replace("&ech=example", ""), $"happ://routing/onadd/{profile}", null, null, FeedKind.Happ);
    var plan = new LaunchPlan(executable, assets, XrayConfig.Build(fixture.Nodes[0], IPAddress.Loopback,
        fixture.Routing, false, [], port, management, password), port, management, password);
    await XrayRuntime.Validate(plan with
    {
        Config = CompileTun(fixture, fixture.Nodes[0], IPAddress.Loopback, true, management, password)
    }, CancellationToken.None);
    string processPath = ExecutableEntry.Running(CancellationToken.None)
        .Single(app => string.Equals(app.Path, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase)).Path;
    await XrayRuntime.Validate(plan with
    {
        Config = XrayConfig.Build(fixture.Nodes[0], IPAddress.Loopback, fixture.Routing, false, [], null,
            management, password, tun: true, directApplications: [processPath])
    }, CancellationToken.None);
    // Let local UDP packets exercise the same Xray DNS routes without changing Windows networking.
    async Task CheckDns(string destination, bool ipv6, bool allowed)
    {
        int dnsPort = XrayRuntime.AllocatePort();
        var bind = ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
        var isolatedDns = JsonNode.Parse(CompileTun(fixture, fixture.Nodes[0], IPAddress.Loopback, true, management, password))!;
        isolatedDns["inbounds"]![1] = JsonSerializer.SerializeToNode(new
        {
            tag = "system-tun", listen = bind.ToString(), port = dnsPort, protocol = "tunnel",
            settings = new { allowedNetwork = "udp", rewriteAddress = destination, rewritePort = 53 }
        });
        await runtime.Apply(plan with { Port = null, Config = isolatedDns.ToJsonString() }, CancellationToken.None);
        using var udp = new UdpClient(bind.AddressFamily);
        using var dnsDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(allowed ? 5 : 1));
        udp.Connect(bind, dnsPort);
        byte[] query = Convert.FromHexString("000101000001000000000000076578616D706C65036F72670000010001");
        await udp.SendAsync(query, dnsDeadline.Token);
        try
        {
            byte[] response = (await udp.ReceiveAsync(dnsDeadline.Token)).Buffer;
            Check(allowed, "External DNS address must not receive a reply");
            Check(response.Length >= 28 && response[^4] == 198 && response[^3] is 18 or 19,
                "Internal DNS returned a FakeDNS address");
        }
        catch (OperationCanceledException) when (!allowed && dnsDeadline.IsCancellationRequested) { }
        runtime.Stop();
    }
    await CheckDns(XrayConfig.TunnelDnsAddress, ipv6: false, allowed: true);
    await CheckDns(XrayConfig.TunnelDnsAddressV6, ipv6: true, allowed: true);
    await CheckDns("192.0.2.9", ipv6: false, allowed: false);
    await CheckDns("2001:db8::9", ipv6: true, allowed: false);
    Console.WriteLine("Xray DNS: internal IPv4 and IPv6 resolvers answered; both external destinations were blocked.");
    await CheckRouting(runtime, plan, fixture);
    await CheckRouting(runtime, plan, fixture, processPath, processMatches: true);
    await CheckRouting(runtime, plan, fixture, @"C:\Program Files\KVN Tests\unlisted.exe", processMatches: false);
    Console.WriteLine("Xray application routing: same Windows process matched its exact EXE, unlisted process used proxy, blocked sites stayed blocked.");
    await runtime.Apply(plan, CancellationToken.None);
    Check(runtime.Running, "Xray listeners started");
    try
    {
        await runtime.Apply(plan with { Config = "invalid JSON" }, CancellationToken.None);
        throw new Exception("Broken update was applied");
    }
    catch (InvalidDataException)
    {
        Check(runtime.Running && runtime.Current == plan, "Failed update preserved running configuration");
    }
    runtime.Stop();
    if (args.Contains("--live"))
    {
        var url = SubscriptionHttp.ValidateUrl(Console.ReadLine() ?? "");
        using var http = SubscriptionHttp.Create(null);
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var storage = new ClientStorage(Path.GetFullPath(".local/live-check-data"));
        foreach (var kind in new[] { FeedKind.Happ, FeedKind.Incy })
        {
            var feed = await SubscriptionHttp.Fetch(http, url, kind, deadline.Token);
            Check(feed.Routing is not null, $"{kind} routing present");
            string liveAssets = await storage.Assets(http, feed.Routing, executable, deadline.Token);
            int passed = 0;
            foreach (var current in feed.Nodes)
            {
                var ip = await XrayRuntime.Resolve(http, current.Link, deadline.Token);
                await XrayRuntime.Validate(plan with
                {
                    Assets = liveAssets,
                    Config = CompileTun(feed, current, ip, true, management, password)
                }, deadline.Token);
                string conf = XrayConfig.Build(current, ip, feed.Routing, true, [], port, management, password);
                await runtime.Apply(plan with { Assets = liveAssets, Config = conf }, deadline.Token);
                using var tunnel = runtime.UpdateClient();
                try
                {
                    using var response = await tunnel.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
                    if (response.IsSuccessStatusCode)
                    {
                        _ = await XrayRuntime.ReadPublicEgress(tunnel, deadline.Token);
                        passed++;
                    }
                }
                catch (HttpRequestException) { }
                runtime.Stop();
            }
            storage.ConfirmAssets(liveAssets);
            Console.WriteLine($"{kind}: {feed.Nodes.Length} TUN configs accepted by Xray, {passed} nodes reached subscription and an independent HTTPS host");
            Check(passed == feed.Nodes.Length, $"{kind} HTTPS reachability");
        }
    }
}

Console.WriteLine("All checks passed.");
static string Base64(string text) => Convert.ToBase64String(Encoding.UTF8.GetBytes(text));
static void Check(bool success, string name)
{
    if (!success) throw new Exception($"Check failed: {name}");
}

static void CheckWfpLayout()
{
    // x64 offsets from the Windows SDK definitions used by fwpuclnt.dll.
    Type Native(string name) => typeof(WindowsKillSwitch).GetNestedType(name, BindingFlags.NonPublic)!;
    var filter = Native("Filter");
    var session = Native("Session");
    Check(Marshal.SizeOf(Native("Value")) == 16 && Marshal.SizeOf(Native("Condition")) == 40 &&
        Marshal.SizeOf(Native("Sublayer")) == 72 && Marshal.SizeOf(filter) == 200 &&
        Marshal.OffsetOf(filter, "Action").ToInt32() == 128 && Marshal.OffsetOf(filter, "Context").ToInt32() == 152,
        "Windows WFP x64 native ABI");
    Check(Marshal.SizeOf(session) == 72 && Marshal.OffsetOf(session, "Flags").ToInt32() == 32 &&
        Marshal.OffsetOf(session, "Sid").ToInt32() == 48, "Windows WFP session x64 native ABI");
}

static void CheckVpnHealth()
{
    var status = new VpnHealth();
    var now = DateTimeOffset.UnixEpoch;
    status.Healthy(now);
    Check(status.NextProbe == now.AddSeconds(45), "healthy tunnel checked at the normal cadence");
    Check(!status.Failed(now, immediate: false) && status.NextProbe == now.AddSeconds(15), "first failed probe is retried");
    Check(status.Failed(now, immediate: false) && status.Faulted, "a confirmed outage is reported");
    Check(!status.Failed(now, immediate: true), "core failure during the same outage does not duplicate the notification");
    status.Healthy(now);
    Check(!status.Faulted && status.Failed(now, immediate: true), "an unexpected core exit is reported immediately after recovery");
}

static void CheckReconnectSchedule()
{
    var retry = new ReconnectSchedule();
    var now = DateTimeOffset.UnixEpoch;
    Check(!retry.TryBegin(now), "no retry is queued before an outage");
    retry.Start(now);
    int[] delays = [5, 10, 20, 40, 60, 60];
    for (int i = 0; i < delays.Length; i++)
    {
        Check(retry.TryBegin(now) && retry.Attempts == i + 1 && !retry.TryBegin(now), "only one attempt starts at a time");
        retry.Retry(now);
        retry.Start(now);
        Check(!retry.TryBegin(now.AddSeconds(delays[i] - 1)), "an extra fault cannot skip the backoff");
        now = now.AddSeconds(delays[i]);
    }
    retry.Stop();
    Check(!retry.Pending && retry.Attempts == 0 && !retry.TryBegin(now), "cancellation clears pending retries");
}

static void CheckTrafficOverview(RoutingProfile profile)
{
    var sample = profile with { DirectSites = ["domain:local.example"], BlockIp = ["192.0.2.9/32"] };
    var split = TrafficRoutes.Create(sample, true, [new LocalRule("full:override.example", "direct")], null);
    Check(split.Default == "direct" &&
        split.Rules.Take(2).All(rule => rule.Action == "block") &&
        split.Rules.Any(rule => rule.Action == "direct" && rule.Source == "Моё правило") &&
        split.Rules.Any(rule => rule.Action == "proxy" && rule.Source == "Подписка"), "overview uses profile defaults and rule order");
    var apps = TrafficRoutes.Create(sample, false, [new LocalRule("full:override.example", "direct")],
        [@"C:\Apps\browser.exe"]);
    Check(apps.Default == "proxy" &&
        apps.Rules.Single(rule => rule.Action == "direct").Values.SequenceEqual(new[] { "C:/Apps/browser.exe" }) &&
        apps.Rules.Any(rule => rule.Kind == "ip" && rule.Action == "block"), "app mode shows process exceptions and preserves blocked IPs");
}

static async Task CheckRouting(XrayRuntime runtime, LaunchPlan plan, Subscription feed, string? directExecutable = null,
    bool processMatches = false)
{
    using var proxyTarget = new TcpListener(IPAddress.Loopback, 0);
    using var directTarget = new TcpListener(IPAddress.Loopback, 0);
    proxyTarget.Start();
    directTarget.Start();

    var profile = feed.Routing! with
    {
        BlockIp = ["1.1.1.1/32", "192.0.2.9/32", "2001:db8::9/128"],
        Order = ["direct", "proxy", "block"]
    };
    var config = JsonNode.Parse(XrayConfig.Build(feed.Nodes[0], IPAddress.Loopback, profile, directExecutable is null,
        [XrayConfig.DomainRule("=override.example.org", "direct"),
         XrayConfig.DomainRule("=blocked.example.org", "direct"),
         XrayConfig.DomainRule("=locally-blocked.example.org", "proxy"),
         XrayConfig.DomainRule("=locally-blocked.example.org", "block")],
        null, plan.ManagementPort, plan.Password, tun: true,
        directApplications: directExecutable is null ? null : [directExecutable]))!;
    config["dns"]!["hosts"] = new JsonObject
    {
        ["example.org"] = "192.0.2.8",
        ["override.example.org"] = "192.0.2.8",
        ["unmatched.example.net"] = "192.0.2.8",
        ["blocked-ip.example.org"] = "192.0.2.9"
    };
    // Keep the system-tun routing rules. Replace only the ingress and the network endpoints.
    config["inbounds"]![1] = JsonSerializer.SerializeToNode(new
    {
        tag = "system-tun", listen = "127.0.0.1", port = plan.Port, protocol = "http"
    });
    foreach (var outbound in config["outbounds"]!.AsArray())
    {
        var target = outbound!["tag"]!.GetValue<string>() switch
        {
            "proxy" => proxyTarget,
            "direct" => directTarget,
            _ => null
        };
        if (target is null) continue;
        outbound["protocol"] = "freedom";
        outbound["settings"] = JsonSerializer.SerializeToNode(new { redirect = target.LocalEndpoint.ToString() });
        outbound.AsObject().Remove("streamSettings");
    }

    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
    var token = deadline.Token;
    await runtime.Apply(plan with { Config = config.ToJsonString() }, token);
    using var client = SubscriptionHttp.Create(new WebProxy($"http://127.0.0.1:{plan.Port}"));

    async Task Expect(string host, TcpListener target)
    {
        var request = client.GetAsync($"http://{host}/", token);
        using var connection = await target.AcceptTcpClientAsync(token);
        using var stream = connection.GetStream();
        using var headers = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
        while (await headers.ReadLineAsync(token) is { Length: > 0 }) { }
        await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"u8.ToArray(), token);
        using var response = await request;
        Check(response.IsSuccessStatusCode, $"Xray routed {host} to the expected endpoint");
    }

    if (directExecutable is null)
    {
        await Expect("example.org", proxyTarget);
        await Expect("override.example.org", directTarget);
        await Expect("unmatched.example.net", directTarget);
    }
    else
    {
        var expected = processMatches ? directTarget : proxyTarget;
        await Expect("example.org", expected);
        await Expect("override.example.org", expected);
        await Expect("unmatched.example.net", expected);
    }
    foreach (string requestTarget in new[]
    {
        "http://blocked.example.org/", "http://locally-blocked.example.org/", "http://blocked-ip.example.org/",
        "http://1.1.1.1:443/", "http://[2001:db8::9]/"
    })
    {
        try
        {
            using var blocked = await client.GetAsync(requestTarget, token);
            Check(!blocked.IsSuccessStatusCode, $"Xray rejected {requestTarget}");
        }
        catch (HttpRequestException) when (!token.IsCancellationRequested) { }
        Check(!directTarget.Pending() && !proxyTarget.Pending(), $"Blocked request to {requestTarget} reached neither endpoint");
    }
    runtime.Stop();
    if (directExecutable is null)
        Console.WriteLine("Xray routing: allow routes, block priority, IPv4/IPv6 rules and the former probe address verified with loopback traffic.");
}
