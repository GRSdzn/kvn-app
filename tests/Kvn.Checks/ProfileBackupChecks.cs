using System.Security.Cryptography;
using System.Text;
using Kvn.Windows;

internal static class ProfileBackupChecks
{
    public static void Run(Subscription happ, Subscription incy)
    {
        string path = Path.Combine(Path.GetTempPath(), $"kvn-profile-check-{Guid.NewGuid():N}{ProfileBackup.Extension}");
        const string password = "тестовый пароль для профиля";
        const string url = "https://subscriptions.example.org/backup-test-secret";
        var savedAt = new DateTimeOffset(2025, 1, 1, 12, 0, 0, TimeSpan.Zero);
        var first = new SavedFeed(Guid.NewGuid(), "Европа", url, FeedKind.Happ, happ, savedAt, "Temporary error");
        var second = new SavedFeed(Guid.NewGuid(), "Резерв", url, FeedKind.Incy, incy);
        string node = second.Cached!.Nodes[0].Id;
        var source = new WorkspaceSettings([first, second], second.Id, node, [], false, [Key(second, node)]);
        var empty = new WorkspaceSettings([], null, null, [], false, []);

        try
        {
            var profile = PortableProfile.Capture(source);
            ProfileBackup.Write(path, profile, password);
            byte[] original = File.ReadAllBytes(path);
            Check(!Encoding.UTF8.GetString(original).Contains(url, StringComparison.Ordinal) &&
                !Encoding.UTF8.GetString(original).Contains(password, StringComparison.Ordinal), "profile contains no plaintext credentials");
            ProfileBackup.Write(path, profile, password);
            Check(!CryptographicOperations.FixedTimeEquals(original, File.ReadAllBytes(path)), "re-exports use fresh encryption randomness");

            var decoded = ProfileBackup.Read(path, password);
            var imported = decoded.MergeInto(empty);
            Check(imported.Feeds.Length == 2 && imported.Feeds[0].Url == url &&
                imported.Feeds[0].Cached?.Routing?.ProxySites.Single() == "domain:example.org" &&
                imported.Feeds[0].Error is null, "round trip preserves both subscriptions, nodes, and routing without transient errors");
            Check(imported.SelectedFeed == second.Id && imported.SelectedNode == node &&
                imported.Favorites.SequenceEqual(source.Favorites), "selection and favorites transfer to a new device");

            var existing = first with { Id = second.Id, Url = url, Cached = null, Error = null };
            var existingRules = new[] { XrayConfig.DomainRule("=work.example.org", "direct") };
            var target = empty with
            {
                Feeds = [existing], SelectedFeed = existing.Id, Rules = existingRules, Theme = InterfaceTheme.Dark,
                DirectApplications = [@"C:\Apps\Browser.exe"]
            };
            var merged = decoded.MergeInto(target);
            var importedSecond = merged.Feeds.Single(feed => feed.Kind == FeedKind.Incy);
            Check(merged.Feeds.Length == 2 && merged.Feeds[0].Id == existing.Id && merged.Feeds[0].Cached is not null &&
                importedSecond.Id != existing.Id && merged.Favorites.Contains(Key(importedSecond, node)),
                "duplicate subscriptions fill missing caches and favorites follow remapped identifiers");
            Check(merged.SelectedFeed == existing.Id && merged.Rules == existingRules && merged.Theme == InterfaceTheme.Dark &&
                merged.DirectApplications == target.DirectApplications, "import preserves local preferences and the current selection");
            var again = decoded.MergeInto(merged);
            Check(again.Feeds.SequenceEqual(merged.Feeds) && again.Favorites.SequenceEqual(merged.Favorites),
                "repeated imports are idempotent");
            var oldCache = target with { Feeds = [existing with { Cached = incy, UpdatedAt = savedAt.AddHours(-1) }] };
            var newCache = target with { Feeds = [existing with { Cached = incy, UpdatedAt = savedAt.AddHours(1) }] };
            Check(decoded.MergeInto(oldCache).Feeds[0].UpdatedAt == savedAt &&
                ReferenceEquals(decoded.MergeInto(newCache).Feeds[0].Cached, incy),
                "duplicate subscriptions keep the fresher cache");

            ExpectInvalid(() => ProfileBackup.Read(path, "wrong passphrase"));
            original[^1] ^= 1;
            File.WriteAllBytes(path, original);
            ExpectInvalid(() => ProfileBackup.Read(path, password));
            File.WriteAllBytes(path, original[..20]);
            ExpectInvalid(() => ProfileBackup.Read(path, password));
            ProfileBackup.Write(path, profile with { Feeds = [first with { Url = "http://example.org/" }] }, password);
            ExpectInvalid(() => ProfileBackup.Read(path, password));
            Console.WriteLine("Profile backup: encrypted portability, merged subscriptions, wrong password and tampering verified.");
        }
        finally { File.Delete(path); }
    }

    private static string Key(SavedFeed feed, string node) => $"{feed.Id:N}/{node}";

    private static void ExpectInvalid(Action test)
    {
        try { test(); }
        catch (InvalidDataException) { return; }
        throw new InvalidOperationException("The invalid profile was accepted.");
    }

    private static void Check(bool success, string description)
    {
        if (!success) throw new InvalidOperationException(description);
    }
}
