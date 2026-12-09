using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kvn.Windows;

internal static class UpdateChecks
{
    private static Version Old => new(0, 9, 9, 0);
    private static readonly string Tag = "v" + GitHubUpdates.Version.ToString(3);
    private static readonly Uri Asset = new($"https://github.com/GRSdzn/kvn-app/releases/download/{Tag}/{GitHubUpdates.AssetName}");

    public static async Task Metadata()
    {
        using var valid = Client(_ => Release(Asset.AbsoluteUri, 20, new string('A', 64)));
        Check(await GitHubUpdates.Latest(valid, CancellationToken.None, Old) is { } release &&
            release.Version == GitHubUpdates.Version && release.Download == Asset, "requested release is newer");
        Check(await GitHubUpdates.Latest(valid, CancellationToken.None) is null, "current release is not downloaded twice");
        using var unsafeLocation = Client(_ => Release("https://example.invalid/package.zip", 20, new string('A', 64)));
        await Reject(() => GitHubUpdates.Latest(unsafeLocation, CancellationToken.None, Old), "untrusted download URL rejected");
        using var noRelease = Client(_ => new HttpResponseMessage(HttpStatusCode.NotFound));
        Check(await GitHubUpdates.Latest(noRelease, CancellationToken.None, Old) is null, "empty repository handled");
        Check(!GitHubUpdates.TryVersion("1.0.0-rc.1", out _), "prerelease tag skipped");
    }

    public static async Task Package(string path)
    {
        string directory = Directory.CreateTempSubdirectory("kvn-update-").FullName;
        try
        {
            long size = new FileInfo(path).Length;
            using var stream = File.OpenRead(path);
            string digest = Convert.ToHexString(await SHA256.HashDataAsync(stream));
            using var releaseFeed = Client(uri => uri.Host == "api.github.com"
                ? Release(Asset.AbsoluteUri, size, digest)
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(File.OpenRead(path)) });
            var package = await GitHubUpdates.Latest(releaseFeed, CancellationToken.None, Old)
                ?? throw new InvalidOperationException("The update fixture was not discovered.");
            var installer = new UpdateInstallation(directory);
            var progress = new ProgressLog();
            var candidate = await installer.Prepare(releaseFeed, package, progress, CancellationToken.None);
            Check(progress.Peak == 100 && File.Exists(Path.Combine(installer.Location(candidate), "Kvn.Windows.exe")) &&
                installer.ReadCurrent() is null, "release is verified and staged without switching the launcher");
            await Reject(() => installer.Prepare(releaseFeed, package with { Digest = new string('0', 64) },
                progress, CancellationToken.None), "bad digest cannot be installed");
            using var zipped = new MemoryStream();
            using (var zip = new ZipArchive(zipped, ZipArchiveMode.Create, leaveOpen: true))
            using (var entry = zip.CreateEntry("../escaped.exe").Open())
                entry.WriteByte(42);
            byte[] malicious = zipped.ToArray();
            using var traversal = Client(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(malicious) });
            await Reject(() => installer.Prepare(traversal, package with
            {
                Size = malicious.Length,
                Digest = Convert.ToHexString(SHA256.HashData(malicious))
            }, progress, CancellationToken.None), "ZIP path outside staging rejected");
            Check(installer.ReadCurrent() is null && Directory.EnumerateDirectories(Path.Combine(directory, "Versions")).Count() == 1,
                "broken updates are removed and leave the launcher untouched");
            Console.WriteLine("Update package: version, progress, GitHub digest, staging and unsafe archives verified.");
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    private static HttpResponseMessage Release(string url, long size, string digest) => new(HttpStatusCode.OK)
    {
        Content = new StringContent(JsonSerializer.Serialize(new
        {
            tag_name = Tag,
            draft = false,
            prerelease = false,
            assets = new[] { new { name = GitHubUpdates.AssetName, state = "uploaded", size, digest = "sha256:" + digest,
                browser_download_url = url } }
        }), Encoding.UTF8, "application/json")
    };

    private static HttpClient Client(Func<Uri, HttpResponseMessage> respond) => new(new TestHandler(respond));

    private static async Task Reject(Func<Task> action, string message)
    {
        try { await action(); }
        catch (InvalidDataException) { return; }
        throw new InvalidOperationException(message);
    }

    private static void Check(bool success, string message)
    {
        if (!success) throw new InvalidOperationException(message);
    }

    private sealed class TestHandler(Func<Uri, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
            Task.FromResult(respond(request.RequestUri!));
    }

    private sealed class ProgressLog : IProgress<UpdateProgress>
    {
        public double Peak { get; private set; }
        public void Report(UpdateProgress value) => Peak = Math.Max(Peak, value.Percent ?? 0);
    }
}
