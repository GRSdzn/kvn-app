using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Kvn.Windows;

internal enum FeedKind { Happ, Incy }

internal sealed record VlessNode(string Name, Uri Link, Dictionary<string, string> Fields)
{
    public string Id => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
        JsonSerializer.Serialize(new { Link.IdnHost, Link.Port, Link.UserInfo, Fields = Fields.OrderBy(pair => pair.Key) }))));
    public string Get(string key, string fallback = "") => Fields.GetValueOrDefault(key, fallback);
    public string Transport => Get("type", "tcp").ToLowerInvariant();
    public string Security => Get("security").ToLowerInvariant();
    public override string ToString() => $"{Name}  ·  {Transport.ToUpperInvariant()} + {Security.ToUpperInvariant()}";

    public static VlessNode Parse(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var link) || link.Scheme != "vless" ||
            link.HostNameType == UriHostNameType.Unknown || !Guid.TryParse(link.UserInfo, out _) ||
            link.Port is < 1 or > 65535)
            throw new InvalidDataException("Некорректная ссылка VLESS.");
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in link.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var pair = part.Split('=', 2);
            if (!fields.TryAdd(Uri.UnescapeDataString(pair[0]), pair.Length == 2 ? Uri.UnescapeDataString(pair[1]) : ""))
                throw new InvalidDataException("Подписка содержит повторяющийся параметр VLESS.");
        }
        var name = Uri.UnescapeDataString(link.Fragment.TrimStart('#'));
        if (string.IsNullOrWhiteSpace(name)) name = link.IdnHost;
        return new VlessNode(new string(name.Where(c => !char.IsControl(c)).Take(120).ToArray()), link, fields);
    }
}

internal sealed record RoutingProfile(string Name, bool GlobalProxy, string DomainStrategy, string[] Order,
    string[] DirectSites, string[] DirectIp, string[] ProxySites, string[] ProxyIp, string[] BlockSites, string[] BlockIp,
    string? GeoSite, string? GeoIp, bool FakeDns, string? RemoteDoh)
{
    public static RoutingProfile Parse(string value)
    {
        var json = JsonNode.Parse(Subscription.DecodeBase64(value), new JsonNodeOptions { PropertyNameCaseInsensitive = true })
            as JsonObject ?? throw new InvalidDataException("Профиль маршрутизации должен быть объектом JSON.");

        string? Read(string key) => json[key] switch
        {
            null => null,
            JsonValue scalar => scalar.ToString(),
            _ => throw new InvalidDataException("Некорректное поле профиля маршрутизации.")
        };
        bool Flag(string key, bool fallback) => Read(key) is not { } raw ? fallback :
            bool.TryParse(raw, out bool result) ? result : throw new InvalidDataException("Некорректный флаг маршрутизации.");
        string[] List(string key) => json[key] switch
        {
            null => [],
            JsonArray array when array.Count <= 20000 => array.Select(item =>
                item is JsonValue entry && entry.TryGetValue<string>(out string? rule) &&
                rule.Length <= 1024 && !string.IsNullOrWhiteSpace(rule) &&
                !rule.StartsWith("ext:", StringComparison.OrdinalIgnoreCase) &&
                !rule.StartsWith("ext-domain:", StringComparison.OrdinalIgnoreCase)
                    ? rule : throw new InvalidDataException("Некорректное или неподдерживаемое правило.")).ToArray(),
            _ => throw new InvalidDataException("Некорректный список правил.")
        };

        string strategy = Read("DomainStrategy") ?? "IPIfNonMatch";
        if (strategy is not ("AsIs" or "IPIfNonMatch" or "IPOnDemand"))
            throw new InvalidDataException("Неизвестная стратегия сопоставления доменов.");
        string[] order = (Read("RouteOrder") ?? "block-proxy-direct").Split('-');
        if (!order.Order().SequenceEqual(new[] { "block", "direct", "proxy" }))
            throw new InvalidDataException("Неизвестный порядок правил.");
        string? doh = null;
        if (string.Equals(Read("RemoteDNSType"), "DoH", StringComparison.OrdinalIgnoreCase) &&
            Uri.TryCreate(Read("RemoteDNSDomain"), UriKind.Absolute, out var resolver) &&
            resolver.Scheme == "https" && resolver.UserInfo.Length == 0 && resolver.Fragment.Length == 0)
            doh = resolver.AbsoluteUri;
        return new RoutingProfile(Read("Name") ?? "Правила подписки", Flag("GlobalProxy", true), strategy, order,
            List("DirectSites"), List("DirectIp"), List("ProxySites"), List("ProxyIp"), List("BlockSites"),
            List("BlockIp"), Read("GeositeUrl"), Read("GeoipUrl"), Flag("FakeDns", false), doh);
    }
}

internal sealed record Subscription(VlessNode[] Nodes, RoutingProfile? Routing, TimeSpan RefreshAfter, int IgnoredEntries,
    string? Title = null, string? Description = null)
{
    private static readonly UTF8Encoding Utf8 = new(false, true);

    public static Subscription Parse(string body, string? routing, string? routingEnabled, string? interval, FeedKind kind,
        Func<string, string?>? header = null)
    {
        body = body.Trim().TrimStart('\uFEFF');
        if (!body.Contains("://", StringComparison.Ordinal))
            body = DecodeBase64(body).Trim().TrimStart('\uFEFF');
        var lines = body.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        int ignored = 0;
        var nodes = new List<VlessNode>();
        var metadata = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string? bodyRouting = null;
        foreach (string line in lines)
        {
            if (line.StartsWith("vless://", StringComparison.OrdinalIgnoreCase))
                nodes.Add(VlessNode.Parse(line));
            else if (line.StartsWith(kind == FeedKind.Incy ? "incy://routing/" : "happ://routing/", StringComparison.OrdinalIgnoreCase))
                bodyRouting ??= line;
            else if (line.StartsWith('#'))
            {
                int separator = line.IndexOf(':');
                if (separator > 1)
                    metadata.TryAdd(line[1..separator].Trim(), line[(separator + 1)..].Trim());
            }
            else
                ignored++;
        }
        if (nodes.Count is 0 or > 2000)
            throw new InvalidDataException("Ответ не содержит допустимый список узлов VLESS.");

        RoutingProfile? profile = null;
        string? raw = routing ?? bodyRouting;
        if (routingEnabled?.Trim().ToLowerInvariant() is not ("false" or "0") && !string.IsNullOrWhiteSpace(raw) &&
            !raw.Equals("off", StringComparison.OrdinalIgnoreCase) &&
            !raw.EndsWith("://routing/off", StringComparison.OrdinalIgnoreCase))
        {
            const string onAdd = "://routing/onadd/";
            const string add = "://routing/add/";
            int offset = raw.IndexOf(onAdd, StringComparison.OrdinalIgnoreCase);
            if (offset >= 0) raw = raw[(offset + onAdd.Length)..];
            else if ((offset = raw.IndexOf(add, StringComparison.OrdinalIgnoreCase)) >= 0)
                raw = raw[(offset + add.Length)..];
            if (raw.Contains("://", StringComparison.Ordinal))
                throw new InvalidDataException("Встроенный профиль маршрутизации должен содержать Base64 JSON.");
            profile = RoutingProfile.Parse(raw);
        }

        string? Text(string key) => DecodeMetadata(header?.Invoke(key)) ?? DecodeMetadata(metadata.GetValueOrDefault(key));
        var title = (Text("profile-title") ?? Text("subscription-name"))?.Split('\n', 2);
        string? description = Text("profile-description") ?? (title?.Length == 2 ? title[1] : null) ?? Text("announce");
        double hours = ReadRefreshHours(interval) ?? ReadRefreshHours(metadata.GetValueOrDefault("profile-update-interval")) ?? 12;
        return new Subscription(nodes.DistinctBy(node => node.Id).ToArray(), profile, TimeSpan.FromHours(hours), ignored,
            LimitMetadata(title?.FirstOrDefault(), 120), LimitMetadata(description, 600));
    }

    private static double? ReadRefreshHours(string? value) =>
        double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out double hours) &&
        double.IsFinite(hours) && hours > 0 ? Math.Clamp(hours, 0.25, 168) : null;

    private static string? DecodeMetadata(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        value = value.Trim();
        if (value.StartsWith("base64:", StringComparison.OrdinalIgnoreCase))
        {
            try { value = DecodeBase64(value[7..]); }
            catch (Exception ex) when (ex is FormatException or DecoderFallbackException) { return null; }
        }
        value = value.Replace("\r\n", "\n").Replace('\r', '\n');
        value = new string(value.Where(c => c == '\n' || !char.IsControl(c)).ToArray()).Trim();
        return value.Length > 0 ? value : null;
    }

    private static string? LimitMetadata(string? value, int length) =>
        value is null ? null : string.Concat(value.Trim().EnumerateRunes().Take(length));

    internal static string DecodeBase64(string text)
    {
        string compact = string.Concat(text.Where(c => !char.IsWhiteSpace(c))).Replace('-', '+').Replace('_', '/');
        return Utf8.GetString(Convert.FromBase64String(compact.PadRight(compact.Length + ((4 - compact.Length % 4) % 4), '=')));
    }
}

internal static class SubscriptionHttp
{
    public static HttpClient Create(WebProxy? proxy,
        Func<SocketsHttpConnectionContext, CancellationToken, ValueTask<Stream>>? connect = null) => new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        MaxResponseHeadersLength = 32,
        UseProxy = proxy is not null,
        Proxy = proxy,
        ConnectCallback = connect
    }) { Timeout = TimeSpan.FromSeconds(45) };

    public static Uri ValidateUrl(string value)
    {
        if (!Uri.TryCreate(value.Trim(), UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
            uri.UserInfo.Length != 0 || uri.Fragment.Length != 0)
            throw new InvalidDataException("Укажите HTTPS-ссылку на подписку без фрагмента и встроенного пароля.");
        return uri;
    }

    public static async Task<Subscription> Fetch(HttpClient client, Uri uri, FeedKind kind, CancellationToken token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        request.Headers.UserAgent.ParseAdd(kind == FeedKind.Incy ? "Incy/1.0 KVN/0.2" : "Happ/4.8.17 KVN/0.2");
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
        if (!response.IsSuccessStatusCode)
            throw new InvalidDataException($"Сервер подписки вернул HTTP {(int)response.StatusCode}.");
        string? Header(string key) => response.Headers.TryGetValues(key, out var values) ? values.FirstOrDefault() : null;
        using var body = new MemoryStream();
        await CopyLimited(response.Content, body, 2 * 1024 * 1024, token);
        try
        {
            return Subscription.Parse(new UTF8Encoding(false, true).GetString(body.ToArray()), Header("routing"),
                Header("routing-enable"), Header("profile-update-interval"), kind, Header);
        }
        catch (Exception ex) when (ex is FormatException or JsonException or DecoderFallbackException or ArgumentException)
        {
            throw new InvalidDataException("Ответ подписки или профиль маршрутизации имеет неверный формат.");
        }
    }

    public static async Task CopyLimited(HttpContent source, Stream destination, int limit, CancellationToken token)
    {
        if (source.Headers.ContentLength > limit) throw new InvalidDataException("Размер ответа превышает ограничение.");
        await using var stream = await source.ReadAsStreamAsync(token);
        byte[] buffer = new byte[65536];
        int remaining = limit;
        while (true)
        {
            int length = await stream.ReadAsync(buffer, token);
            if (length == 0) break;
            if ((remaining -= length) < 0) throw new InvalidDataException("Размер ответа превышает ограничение.");
            await destination.WriteAsync(buffer.AsMemory(0, length), token);
        }
        if (remaining == limit) throw new InvalidDataException("Получен пустой ответ.");
    }
}
