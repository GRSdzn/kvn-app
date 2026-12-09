using System.IO;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Kvn.Windows;

internal sealed record LocalRule(string Domain, string Action)
{
    public override string ToString() => $"{Domain}  →  {Action switch
    {
        "proxy" => "через VPN", "direct" => "напрямую", _ => "блокировать"
    }}";
}

internal static class XrayConfig
{
    public const string TunnelName = "KVN Tunnel";
    public const string TunnelAddress = "198.18.92.1";
    public const string TunnelDnsAddress = "198.18.92.2";
    public const string TunnelAddressV6 = "fd92:4b56:4e00::1";
    public const string TunnelDnsAddressV6 = "fd92:4b56:4e00::2";
    private static readonly HashSet<string> SupportedFields = new(StringComparer.OrdinalIgnoreCase)
    {
        "type", "security", "encryption", "flow", "sni", "fp", "alpn", "ech",
        "pbk", "sid", "spx", "pqv", "support-x25519mlkem768",
        "host", "path", "mode", "extra", "x_padding_bytes", "headerType"
    };

    public static string Build(VlessNode node, IPAddress address, RoutingProfile? profile, bool split,
        IReadOnlyList<LocalRule> localRules, int? port, int managementPort, string password, bool tun = false,
        IReadOnlyList<string>? directApplications = null)
    {
        if (split && profile is null)
            throw new InvalidDataException("Для режима «Правила сервера» нужен действующий профиль маршрутизации.");
        if (directApplications is not null && (!tun || split))
            throw new InvalidDataException("Маршрутизация по приложениям требует отдельного режима системного туннеля.");
        var traffic = TrafficRoutes.Create(profile, split, localRules, directApplications);
        var outbounds = new List<object> { Proxy(node, address), new { tag = "block", protocol = "blackhole" } };
        if (split || traffic.Rules.Any(rule => rule.Kind == "process"))
            outbounds.Insert(traffic.Default == "direct" ? 0 : outbounds.Count,
                new { tag = "direct", protocol = "freedom", settings = new { targetStrategy = "ForceIP" } });

        bool scopedFakeDns = split || directApplications is not null;
        string[] fakeDomains = scopedFakeDns && profile is not null
            ? localRules.Where(rule => rule.Action == "block" || split && rule.Action == "proxy").Select(rule => rule.Domain)
                .Concat(split ? profile.ProxySites : []).Concat(profile.BlockSites).Distinct().ToArray()
            : [];
        bool fakeDns = tun && profile?.FakeDns == true && (!scopedFakeDns || fakeDomains.Length != 0);
        var dnsServers = new List<object>();
        if (fakeDns)
        {
            if (scopedFakeDns) dnsServers.Add(new { address = "fakedns", domains = fakeDomains, skipFallback = true });
            else dnsServers.Add("fakedns");
        }
        dnsServers.Add(profile?.RemoteDoh ?? "https://1.1.1.1/dns-query");

        var rules = new List<object>
        {
            new { inboundTag = new[] { "updates", "kvn-doh" }, outboundTag = "proxy" }
        };
        var inbounds = new List<object>
        {
            new { tag = "updates", listen = "127.0.0.1", port = managementPort, protocol = "http",
                settings = new { accounts = new[] { new { user = "kvn", pass = password } } } }
        };
        if (tun)
        {
            inbounds.Add(new
            {
                tag = "system-tun", protocol = "tun",
                settings = new
                {
                    name = TunnelName, desc = "KVN", mtu = 1400,
                    gateway = new[] { TunnelAddress + "/30", TunnelAddressV6 + "/64" },
                    dns = new[] { TunnelDnsAddress, TunnelDnsAddressV6 },
                    autoSystemRoutingTable = new[] { "0.0.0.0/0", "::/0" },
                    autoOutboundsInterface = "auto"
                },
                sniffing = new
                {
                    enabled = true,
                    destOverride = fakeDns ? new[] { "fakedns", "http", "tls", "quic" } : new[] { "http", "tls", "quic" },
                    routeOnly = true
                }
            });
            rules.Add(new { inboundTag = new[] { "system-tun" },
                ip = new[] { TunnelDnsAddress + "/32", TunnelDnsAddressV6 + "/128" }, port = 53, outboundTag = "system-dns" });
            rules.Add(new { inboundTag = new[] { "system-tun" }, port = 53, outboundTag = "block" });
            // Xray 26.11.9 can reuse the first outbound for later UDP destinations (XTLS/Xray-core#7533).
            // Keep every TUN UDP session on DNS or blackhole until the core routes each destination.
            rules.Add(new { inboundTag = new[] { "system-tun" }, network = "udp", outboundTag = "block" });
            outbounds.Add(new { tag = "system-dns", protocol = "dns" });
        }
        else if (port.HasValue)
            inbounds.Add(new { tag = "local-http", listen = "127.0.0.1", port = port.Value, protocol = "http" });
        foreach (var rule in traffic.Rules)
        {
            var compiled = new Dictionary<string, object>
            {
                [rule.Kind] = rule.Values,
                ["outboundTag"] = rule.Action
            };
            if (rule.Kind == "process")
            {
                compiled["inboundTag"] = new[] { "system-tun" };
                compiled["network"] = "tcp";
            }
            rules.Add(compiled);
        }
        // Xray's first outbound is the default. A catch-all rule prevents the router's
        // IPIfNonMatch second pass from applying IP rules to names.

        return JsonSerializer.Serialize(new
        {
            log = new { loglevel = "none", access = "none", error = "none" },
            dns = new { tag = "kvn-doh", servers = dnsServers },
            inbounds,
            outbounds,
            routing = new { domainStrategy = profile?.BlockIp.Length > 0 ? "IPOnDemand" : profile?.DomainStrategy ?? "AsIs", rules }
        });
    }

    public static void ValidateNode(VlessNode node)
    {
        if (node.Fields.Keys.Any(key => !SupportedFields.Contains(key)))
            throw new InvalidDataException("У узла есть параметры VLESS, которые эта версия не поддерживает.");
        if (node.Security is not ("tls" or "reality") ||
            node.Transport is not ("tcp" or "raw" or "xhttp"))
            throw new InvalidDataException("Поддерживаются только VLESS TCP/XHTTP с TLS или REALITY.");
        if (node.Get("headerType", "none") is not ("" or "none"))
            throw new InvalidDataException("Этот тип заголовка TCP не поддерживается.");
        string[] tlsOnly = ["ech", "alpn"];
        string[] realityOnly = ["pbk", "sid", "spx", "pqv", "support-x25519mlkem768"];
        string[] xhttpOnly = ["host", "path", "mode", "extra", "x_padding_bytes"];
        if ((node.Security == "reality" && tlsOnly.Any(node.Fields.ContainsKey)) ||
            (node.Security == "tls" && realityOnly.Any(node.Fields.ContainsKey)) ||
            (node.Transport != "xhttp" && xhttpOnly.Any(node.Fields.ContainsKey)) ||
            (node.Get("support-x25519mlkem768") is not ("" or "true" or "1")))
            throw new InvalidDataException("Параметры узла несовместимы с выбранным транспортом или ядром.");
    }

    private static object Proxy(VlessNode node, IPAddress address)
    {
        ValidateNode(node);
        string sni = node.Get("sni", node.Link.IdnHost);
        string fp = node.Get("fp", "chrome");
        var stream = new JsonObject { ["network"] = node.Transport, ["security"] = node.Security };
        if (node.Security == "tls")
        {
            var tls = new JsonObject { ["serverName"] = sni, ["fingerprint"] = fp, ["minVersion"] = "1.2" };
            if (node.Get("alpn") is { Length: > 0 } alpn)
                tls["alpn"] = JsonSerializer.SerializeToNode(alpn.Split(','));
            if (node.Get("ech") is { Length: > 0 } ech) tls["echConfigList"] = ech;
            stream["tlsSettings"] = tls;
        }
        else
        {
            if (node.Get("pbk").Length == 0) throw new InvalidDataException("У узла REALITY отсутствует ключ сервера.");
            var reality = new JsonObject
            {
                ["serverName"] = sni, ["fingerprint"] = fp, ["password"] = node.Get("pbk"),
                ["shortId"] = node.Get("sid"), ["spiderX"] = node.Get("spx")
            };
            // Current Xray REALITY uses hybrid X25519/ML-KEM in its handshake.
            if (node.Get("pqv") is { Length: > 0 } verify) reality["mldsa65Verify"] = verify;
            stream["realitySettings"] = reality;
        }

        if (node.Transport == "xhttp")
        {
            var xhttp = new JsonObject
            {
                ["host"] = node.Get("host", sni), ["path"] = node.Get("path", "/"), ["mode"] = node.Get("mode", "auto")
            };
            if (node.Get("extra") is { Length: > 0 } extra)
            {
                JsonObject? options;
                try { options = JsonNode.Parse(extra) as JsonObject; }
                catch (JsonException) { throw new InvalidDataException("Не удалось прочитать параметры XHTTP extra."); }
                if (options is null || options.Any(pair => pair.Key is not ("mode" or "xPaddingBytes") ||
                    pair.Value is not JsonValue v || !v.TryGetValue<string>(out _)))
                    throw new InvalidDataException("Этот профиль использует неподдерживаемые параметры XHTTP extra.");
                // Xray applies extra over the outer XHTTP object, so flatten the supported share-link fields.
                foreach (var pair in options) xhttp[pair.Key] = pair.Value?.DeepClone();
            }
            if (node.Get("x_padding_bytes") is { Length: > 0 } padding) xhttp["xPaddingBytes"] ??= padding;
            if (xhttp["mode"]?.GetValue<string>() is not ("auto" or "packet-up" or "stream-up" or "stream-one"))
                throw new InvalidDataException("Неизвестный режим XHTTP.");
            stream["xhttpSettings"] = xhttp;
        }

        return new
        {
            protocol = "vless", tag = "proxy",
            settings = new { address = address.ToString(), port = node.Link.Port, id = node.Link.UserInfo,
                encryption = node.Get("encryption", "none"), flow = node.Get("flow") },
            streamSettings = stream
        };
    }

    public static LocalRule DomainRule(string domain, string action)
    {
        domain = domain.Trim().ToLowerInvariant();
        bool exact = domain.StartsWith('=');
        if (exact) domain = domain[1..];
        if (Uri.CheckHostName(domain) != UriHostNameType.Dns || !domain.Contains('.') ||
            domain.Any(c => char.IsWhiteSpace(c)) || action is not ("proxy" or "direct" or "block"))
            throw new InvalidDataException("Введите домен, например example.org. Для точного совпадения начните с «=».");
        try { domain = new System.Globalization.IdnMapping().GetAscii(domain.TrimEnd('.')); }
        catch (ArgumentException) { throw new InvalidDataException("Некорректное доменное имя."); }
        if (!Regex.IsMatch(domain, @"^[a-z0-9.-]+$"))
            throw new InvalidDataException("Некорректное доменное имя.");
        return new LocalRule((exact ? "full:" : "domain:") + domain, action);
    }
}
