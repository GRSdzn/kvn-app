using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;

namespace Kvn.Windows;

internal sealed record ReleasePackage(Version Version, Uri Download, long Size, string Digest)
{
    public string Label => Version.ToString(3);
}

internal readonly record struct UpdateProgress(string Stage, double? Percent = null, long Bytes = 0, long Total = 0);

internal static class GitHubUpdates
{
    public const string AssetName = "KVN-win-x64.zip";
    private const string Repository = "GRSdzn/kvn-app";
    private const int MaxPackageSize = 200 * 1024 * 1024;
    internal static Version Version { get; } = typeof(GitHubUpdates).Assembly.GetName().Version!;

    public static async Task<ReleasePackage?> Latest(HttpClient http, CancellationToken token, Version? installed = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, $"https://api.github.com/repos/{Repository}/releases/latest");
        request.Headers.UserAgent.ParseAdd("KVN/" + Version.ToString(3));
        request.Headers.Accept.ParseAdd("application/vnd.github+json");
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        if (!response.IsSuccessStatusCode)
            throw new InvalidDataException($"GitHub вернул ошибку HTTP {(int)response.StatusCode}.");
        using var body = new MemoryStream();
        await SubscriptionHttp.CopyLimited(response.Content, body, 512 * 1024, token);
        body.Position = 0;
        using var document = await JsonDocument.ParseAsync(body, cancellationToken: token);
        var root = document.RootElement;
        if (root.GetProperty("draft").GetBoolean() || root.GetProperty("prerelease").GetBoolean()) return null;
        string? tag = root.GetProperty("tag_name").GetString();
        if (tag is null || !tag.StartsWith('v') || !TryVersion(tag[1..], out var version) || version <= (installed ?? Version))
            return null;
        var url = new Uri($"https://github.com/{Repository}/releases/download/{tag}/{AssetName}");
        foreach (var asset in root.GetProperty("assets").EnumerateArray())
        {
            if (asset.GetProperty("name").GetString() != AssetName) continue;
            long size = asset.GetProperty("size").GetInt64();
            string? digest = asset.TryGetProperty("digest", out var value) ? value.GetString() : null;
            if (asset.GetProperty("state").GetString() != "uploaded" || size is <= 0 or > MaxPackageSize ||
                digest is null || !digest.StartsWith("sha256:", StringComparison.Ordinal) || !IsDigest(digest[7..]) ||
                asset.GetProperty("browser_download_url").GetString() != url.AbsoluteUri)
                throw new InvalidDataException("Пакет обновления GitHub ещё не готов или не содержит SHA-256.");
            return new ReleasePackage(version, url, size, digest[7..].ToUpperInvariant());
        }
        throw new InvalidDataException("В релизе нет пакета для Windows x64.");
    }

    public static async Task Download(HttpClient http, ReleasePackage release, string destination,
        IProgress<UpdateProgress> progress, CancellationToken token)
    {
        using var response = await OpenAsset(http, release.Download, token);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength is long length && length != release.Size)
            throw new InvalidDataException("Размер пакета отличается от опубликованного на GitHub.");
        await using var remote = await response.Content.ReadAsStreamAsync(token);
        await using var file = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, useAsync: true);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[65536];
        long received = 0;
        int previous = -1;
        while (true)
        {
            int count = await remote.ReadAsync(buffer, token);
            if (count == 0) break;
            received += count;
            if (received > release.Size) throw new InvalidDataException("Пакет больше заявленного размера.");
            hash.AppendData(buffer.AsSpan(0, count));
            await file.WriteAsync(buffer.AsMemory(0, count), token);
            int percent = (int)(received * 100 / release.Size);
            if (percent == previous) continue;
            previous = percent;
            progress.Report(new UpdateProgress("Скачиваем пакет", percent, received, release.Size));
        }
        if (received != release.Size || !Convert.ToHexString(hash.GetHashAndReset()).Equals(release.Digest, StringComparison.Ordinal))
            throw new InvalidDataException("Пакет неполный или его SHA-256 не совпадает. Можно повторить загрузку.");
    }

    private static async Task<HttpResponseMessage> OpenAsset(HttpClient http, Uri original, CancellationToken token)
    {
        var uri = original;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            if (uri.Scheme != Uri.UriSchemeHttps || !uri.IsDefaultPort || uri.UserInfo.Length != 0 ||
                (uri != original && uri.IdnHost is not ("release-assets.githubusercontent.com" or "objects.githubusercontent.com")))
                throw new InvalidDataException("GitHub перенаправил пакет на неподдерживаемый адрес.");
            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            request.Headers.UserAgent.ParseAdd("KVN/" + Version.ToString(3));
            var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
            if ((int)response.StatusCode is not (301 or 302 or 303 or 307 or 308)) return response;
            using (response)
                uri = response.Headers.Location is { } location
                    ? new Uri(uri, location) : throw new InvalidDataException("GitHub вернул пустой адрес загрузки.");
        }
        throw new InvalidDataException("GitHub вернул слишком много перенаправлений.");
    }

    internal static bool TryVersion(string text, out Version version)
    {
        version = new Version(0, 0, 0, 0);
        if (!System.Version.TryParse(text, out var value) || value.Build < 0 || value.Revision >= 0 || text != value.ToString(3))
            return false;
        version = new Version(value.Major, value.Minor, value.Build, 0);
        return true;
    }

    internal static bool IsDigest(string value) => value.Length == 64 && value.All(Uri.IsHexDigit);
}
