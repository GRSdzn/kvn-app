using System.IO;
using System.Security.Cryptography;
using System.Text.Json;

namespace Kvn.Windows;

internal sealed record PortableProfile(SavedFeed[] Feeds, Guid? SelectedFeed, string? SelectedNode, string[] Favorites)
{
    public static PortableProfile Capture(WorkspaceSettings workspace) =>
        new(workspace.Feeds.Select(feed => feed with { Error = null }).ToArray(),
            workspace.SelectedFeed, workspace.SelectedNode, workspace.Favorites);

    public WorkspaceSettings MergeInto(WorkspaceSettings current)
    {
        var merged = current.Feeds.ToList();
        var indices = merged.Select((feed, index) => (feed, index))
            .ToDictionary(item => (item.feed.Kind, new Uri(item.feed.Url)), item => item.index);
        var usedIds = merged.Select(feed => feed.Id).ToHashSet();
        var remap = new Dictionary<Guid, Guid>();
        foreach (var incoming in Feeds)
        {
            var key = (incoming.Kind, new Uri(incoming.Url));
            if (indices.TryGetValue(key, out int index))
            {
                var existing = merged[index];
                remap.Add(incoming.Id, existing.Id);
                if (incoming.Cached is not null && (existing.Cached is null ||
                    incoming.UpdatedAt is { } updated && (existing.UpdatedAt is null || updated > existing.UpdatedAt)))
                    merged[index] = existing with { Cached = incoming.Cached, UpdatedAt = incoming.UpdatedAt, Error = null };
                continue;
            }

            var id = incoming.Id;
            while (!usedIds.Add(id)) id = Guid.NewGuid();
            remap.Add(incoming.Id, id);
            indices.Add(key, merged.Count);
            merged.Add(incoming with { Id = id });
        }

        var favorites = current.Favorites.ToHashSet(StringComparer.Ordinal);
        foreach (string key in Favorites)
        {
            int slash = key.IndexOf('/');
            if (slash == 32 && Guid.TryParseExact(key.AsSpan(0, slash), "N", out var id) &&
                remap.TryGetValue(id, out var mapped))
                favorites.Add(mapped.ToString("N") + key[slash..]);
        }

        Guid? selectedFeed = current.SelectedFeed;
        string? selectedNode = current.SelectedNode;
        if (selectedFeed is null)
        {
            var preferred = SelectedFeed is { } source && remap.TryGetValue(source, out var target)
                ? merged.First(feed => feed.Id == target)
                : merged.FirstOrDefault();
            selectedFeed = preferred?.Id;
            selectedNode = preferred?.Cached?.Nodes.FirstOrDefault(node => node.Id == SelectedNode)?.Id
                ?? preferred?.Cached?.Nodes.FirstOrDefault()?.Id;
        }

        return current with
        {
            Feeds = merged.ToArray(), SelectedFeed = selectedFeed, SelectedNode = selectedNode, Favorites = favorites.ToArray()
        };
    }

    internal PortableProfile Validate()
    {
        if (Feeds is null || Favorites is null || Favorites.Any(key => key is null))
            throw new InvalidDataException("В файле профиля отсутствуют данные.");
        var ids = new HashSet<Guid>();
        var urls = new HashSet<(FeedKind, Uri)>();
        var feeds = new SavedFeed[Feeds.Length];
        for (int i = 0; i < Feeds.Length; i++)
        {
            if (Feeds[i] is not { Name.Length: > 0, Url.Length: > 0 } feed ||
                feed.Id == Guid.Empty || !ids.Add(feed.Id) || !Enum.IsDefined(feed.Kind))
                throw new InvalidDataException("В файле профиля есть некорректная подписка.");
            var url = SubscriptionHttp.ValidateUrl(feed.Url);
            if (!urls.Add((feed.Kind, url)))
                throw new InvalidDataException("В файле профиля повторяется подписка.");

            Subscription? cached = feed.Cached;
            if (cached is not null)
            {
                if (cached.Nodes is not { Length: > 0 and <= 2000 } ||
                    cached.RefreshAfter.TotalHours is < 0.25 or > 168 ||
                    cached.Nodes.Any(node => node?.Link is not { IsAbsoluteUri: true }))
                    throw new InvalidDataException("В файле профиля есть некорректный список серверов.");
                if (cached.Routing is { } routing) ValidateRules(routing);
                var nodes = cached.Nodes.Select(node => VlessNode.Parse(node.Link.AbsoluteUri))
                    .DistinctBy(node => node.Id).ToArray();
                cached = cached with { Nodes = nodes };
            }
            DateTimeOffset now = DateTimeOffset.UtcNow;
            feeds[i] = feed with
            {
                Url = url.AbsoluteUri, Cached = cached, Error = null,
                UpdatedAt = feed.UpdatedAt > now ? now : feed.UpdatedAt
            };
        }
        return this with { Feeds = feeds };
    }

    private static void ValidateRules(RoutingProfile routing)
    {
        if (routing.DomainStrategy is not ("AsIs" or "IPIfNonMatch" or "IPOnDemand") ||
            routing.Order is null || !routing.Order.Order().SequenceEqual(new[] { "block", "direct", "proxy" }) ||
            (routing.RemoteDoh is { } doh && (!Uri.TryCreate(doh, UriKind.Absolute, out var resolver) ||
                resolver.Scheme != "https" || resolver.UserInfo.Length != 0 || resolver.Fragment.Length != 0)))
            throw new InvalidDataException("В файле профиля есть некорректные настройки маршрутизации.");
        foreach (var rules in new[] { routing.DirectSites, routing.DirectIp, routing.ProxySites,
                     routing.ProxyIp, routing.BlockSites, routing.BlockIp })
        {
            if (rules is null || rules.Length > 20000 || rules.Any(rule => string.IsNullOrWhiteSpace(rule) ||
                    rule.Length > 1024 || rule.StartsWith("ext:", StringComparison.OrdinalIgnoreCase) ||
                    rule.StartsWith("ext-domain:", StringComparison.OrdinalIgnoreCase)))
                throw new InvalidDataException("В файле профиля есть неподдерживаемые правила маршрутизации.");
        }
    }
}

internal static class ProfileBackup
{
    public const string Extension = ".kvnprofile";
    private const int SaltSize = 16, NonceSize = 12, TagSize = 16, Iterations = 600_000;
    private const int MaxPayload = 64 * 1024 * 1024;
    private static ReadOnlySpan<byte> Signature => "KVNPROFILE1"u8;
    private static int HeaderSize => Signature.Length + SaltSize + NonceSize;

    public static void Write(string path, PortableProfile profile, string password)
    {
        if (string.IsNullOrWhiteSpace(password)) throw new InvalidDataException("Введите пароль файла.");
        var payload = JsonSerializer.SerializeToUtf8Bytes(profile);
        Span<byte> key = stackalloc byte[32];
        try
        {
            if (payload.Length > MaxPayload) throw new InvalidDataException("Профиль слишком большой для экспорта.");
            byte[] file = new byte[HeaderSize + payload.Length + TagSize];
            var header = file.AsSpan(0, HeaderSize);
            Signature.CopyTo(header);
            RandomNumberGenerator.Fill(header[Signature.Length..]);
            var salt = header.Slice(Signature.Length, SaltSize);
            var nonce = header[^NonceSize..];
            Rfc2898DeriveBytes.Pbkdf2(password.AsSpan(), salt, key, Iterations, HashAlgorithmName.SHA256);
            using (var cipher = new AesGcm(key, TagSize))
                cipher.Encrypt(nonce, payload, file.AsSpan(HeaderSize, payload.Length), file.AsSpan(^TagSize), header);

            string destination = Path.GetFullPath(path);
            string staging = Path.Combine(Path.GetDirectoryName(destination)!, $".kvn-{Guid.NewGuid():N}.tmp");
            try
            {
                using (var stream = new FileStream(staging, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    stream.Write(file);
                    stream.Flush(flushToDisk: true);
                }
                File.Move(staging, destination, overwrite: true);
            }
            finally { File.Delete(staging); }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    public static PortableProfile Read(string path, string password)
    {
        using var stream = File.OpenRead(path);
        if (stream.Length <= HeaderSize + TagSize || stream.Length > HeaderSize + TagSize + MaxPayload)
            throw new InvalidDataException("Файл профиля повреждён или слишком большой.");
        byte[] file = new byte[(int)stream.Length];
        stream.ReadExactly(file);
        var header = file.AsSpan(0, HeaderSize);
        if (!header.StartsWith(Signature))
            throw new InvalidDataException("Файл не является профилем KVN поддерживаемой версии.");

        byte[] payload = new byte[file.Length - HeaderSize - TagSize];
        Span<byte> key = stackalloc byte[32];
        try
        {
            Rfc2898DeriveBytes.Pbkdf2(password.AsSpan(), header.Slice(Signature.Length, SaltSize), key, Iterations, HashAlgorithmName.SHA256);
            using (var cipher = new AesGcm(key, TagSize))
                cipher.Decrypt(header[^NonceSize..], file.AsSpan(HeaderSize, payload.Length), file.AsSpan(^TagSize), payload, header);
            return (JsonSerializer.Deserialize<PortableProfile>(payload) ??
                throw new InvalidDataException("Файл профиля пуст.")).Validate();
        }
        catch (AuthenticationTagMismatchException)
        {
            throw new InvalidDataException("Пароль не подходит или файл профиля повреждён.");
        }
        catch (JsonException)
        {
            throw new InvalidDataException("Файл содержит некорректные данные профиля.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(payload);
        }
    }
}
