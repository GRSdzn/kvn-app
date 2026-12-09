using System.ComponentModel;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace Kvn.Windows;

internal sealed record SavedFeed(Guid Id, string Name, string Url, FeedKind Kind,
    Subscription? Cached = null, DateTimeOffset? UpdatedAt = null, string? Error = null);

internal enum InterfaceTheme { Rose, Dark, Light }

internal sealed record WorkspaceSettings(SavedFeed[] Feeds, Guid? SelectedFeed, string? SelectedNode,
    LocalRule[] Rules, bool ForceFull, string[] Favorites, string[]? DirectApplications = null, bool RouteApplications = false,
    bool AutoReconnect = true, InterfaceTheme Theme = InterfaceTheme.Rose)
{
    public const string FileName = "workspace.dat";
    public static WorkspaceSettings Load(ClientStorage store)
    {
        if (store.ReadProtected<WorkspaceSettings>(FileName) is { } saved) return saved;
        if (store.Read() is not { Url.Length: > 0 } legacy) return new([], null, null, [], false, []);
        var feed = new SavedFeed(Guid.NewGuid(), "Моя подписка", legacy.Url, legacy.Feed);
        return new([feed], feed.Id, legacy.NodeId, legacy.Rules, legacy.ForceFull, []);
    }
}

internal abstract class Notifies : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    protected void Notify([CallerMemberName] string? property = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(property));
}

internal sealed class FeedView : Notifies
{
    private bool expanded = true;
    private bool isRefreshing;
    public SavedFeed Record { get; set; }
    public List<ServerView> Servers { get; private set; } = [];
    public DateTimeOffset RetryAfter { get; set; }
    public Guid Id => Record.Id;
    public string Name => Record.Cached?.Title ?? Record.Name;
    public string? Description => Record.Cached?.Description;
    public string Format => Record.Kind.ToString();
    public string Summary => Record.Cached is null ? "Ожидает загрузки" : CountLabel(Servers.Count);
    public string Schedule => $"Обновление раз в {Interval.TotalHours:0.##} ч";
    public string UpdatedText => Record.UpdatedAt is { } time ? $"Обновлена {time.LocalDateTime:g}" : "Ещё не обновлялась";
    public string? Error => Record.Error;
    public TimeSpan Interval => Record.Cached?.RefreshAfter ?? TimeSpan.FromHours(12);
    public bool CanMeasure => Servers.Count > 0;
    public bool IsRefreshing
    {
        get => isRefreshing;
        set { if (isRefreshing == value) return; isRefreshing = value; Notify(); }
    }
    public bool Expanded
    {
        get => expanded;
        set { if (expanded == value) return; expanded = value; Notify(); }
    }

    public FeedView(SavedFeed record)
    {
        Record = record;
        RebuildServers();
    }

    public void RebuildServers()
    {
        var previous = Servers.ToDictionary(server => server.Id, StringComparer.Ordinal);
        Servers = (Record.Cached?.Nodes ?? []).Select(node =>
            previous.TryGetValue(node.Id, out var existing) && existing.Node.Name == node.Name
                ? existing : new ServerView(this, node)).ToList();
        Notify(string.Empty);
    }

    private static string CountLabel(int count)
    {
        string noun = (count % 100 is >= 11 and <= 14) ? "серверов" :
            (count % 10) switch { 1 => "сервер", >= 2 and <= 4 => "сервера", _ => "серверов" };
        return $"{count} {noun}";
    }
}

internal sealed record FeedGroup(FeedView Feed);

public sealed class HomeRowTemplateSelector : DataTemplateSelector
{
    public DataTemplate? Group { get; set; }
    public DataTemplate? Server { get; set; }

    public override DataTemplate? SelectTemplate(object item, DependencyObject container) =>
        item is FeedGroup ? Group : Server;
}

internal sealed class ServerView : Notifies
{
    public enum DelayBand { Unknown, Fast, Moderate, Slow }

    public FeedView Feed { get; }
    public VlessNode Node { get; }
    public string Id { get; }
    public string Key { get; }
    public string Name { get; }
    public string Transport { get; }
    public string Country { get; }
    public ImageSource? Flag => CountryFlags.Image(Country);
    public bool IsSelected { get; private set; }
    public bool IsFavorite { get; private set; }
    public int? Latency { get; private set; }
    public bool Checked { get; private set; }
    private bool measuring;
    public bool IsMeasuring
    {
        get => measuring;
        set
        {
            if (measuring == value) return;
            measuring = value;
            Notify();
            Notify(nameof(Ping));
        }
    }
    public string Ping => IsMeasuring ? "…" : Latency is { } ms ? $"{ms} мс" : Checked ? "Нет ответа" : "—";
    public DelayBand LatencyBand => Latency switch
    {
        < 150 => DelayBand.Fast, < 330 => DelayBand.Moderate, not null => DelayBand.Slow, _ => DelayBand.Unknown
    };

    public ServerView(FeedView feed, VlessNode node)
    {
        Feed = feed;
        Node = node;
        Id = node.Id;
        Key = $"{feed.Id:N}/{Id}";
        Country = CountryFlags.Find(node.Name);
        Name = CountryFlags.ServerName(node.Name, Country);
        Transport = $"{(node.Transport is "raw" or "tcp" ? "TCP" : node.Transport.ToUpperInvariant())} + {node.Security.ToUpperInvariant()}";
    }

    public void Select(bool selected, bool favorite)
    {
        if (IsSelected != selected) { IsSelected = selected; Notify(nameof(IsSelected)); }
        if (IsFavorite != favorite) { IsFavorite = favorite; Notify(nameof(IsFavorite)); }
    }

    public void SetLatency(int? milliseconds)
    {
        Checked = true;
        Latency = milliseconds;
        Notify(nameof(Ping));
        Notify(nameof(LatencyBand));
    }
}

internal static class CountryFlags
{
    private sealed record Country(string Code, string Hint, string[] Colors, bool Vertical = false);
    private static readonly Country[] Countries =
    [
        new("DE", "франкфурт|берлин|germany|frankfurt|berlin", ["#202029", "#E34B58", "#FFCE54"]),
        new("NL", "амстердам|нидерланды|amsterdam|netherlands", ["#DF4B60", "#FFF4F6", "#4677BC"]),
        new("FR", "париж|paris|france", ["#4569B7", "#FFF3F5", "#EA5261"], true),
        new("RU", "москва|россия|moscow|russia", ["#FFF4FA", "#4D79D5", "#E85A68"]),
        new("PL", "варшава|польша|warsaw|poland", ["#FFF3F6", "#DE4C68"]),
        new("AT", "вена|vienna|austria", ["#E35266", "#FFF3F6", "#E35266"]),
        new("EE", "таллин|tallinn|estonia", ["#5798EC", "#17131D", "#FFF0F7"]),
        new("LT", "вильнюс|vilnius|lithuania", ["#FAD04E", "#49A577", "#E45661"]),
        new("UA", "киев|украина|kyiv|ukraine", ["#528AE8", "#FFDB63"]),
        new("IT", "милан|рим|milan|italy|rome", ["#55A677", "#FFF5FA", "#DD5260"], true)
    ];
    private static readonly Dictionary<string, ImageSource> Images = Countries.ToDictionary(country => country.Code, Draw);

    public static string Find(string title)
    {
        if (title.EnumerateRunes().Take(2).ToArray() is [var first, var second] &&
            first.Value is >= 0x1F1E6 and <= 0x1F1FF && second.Value is >= 0x1F1E6 and <= 0x1F1FF)
            return string.Concat((char)('A' + first.Value - 0x1F1E6), (char)('A' + second.Value - 0x1F1E6));

        string word = new(title.TrimStart().TakeWhile(char.IsAsciiLetter).ToArray());
        if (word.Length == 2 && word == word.ToUpperInvariant() && Exists(word)) return word;
        string lower = title.ToLowerInvariant();
        return Countries.FirstOrDefault(country => country.Hint.Split('|').Any(lower.Contains))?.Code ?? "";
    }

    private static bool Exists(string code)
    {
        try { return new RegionInfo(code).TwoLetterISORegionName == code; }
        catch (ArgumentException) { return false; }
    }
    public static ImageSource? Image(string code) => Images.GetValueOrDefault(code);

    public static string ServerName(string title, string code)
    {
        if (code.Length == 0) return title;
        string name = title;
        if (name.EnumerateRunes().Take(2).ToArray() is [var first, var second] &&
            first.Value is >= 0x1F1E6 and <= 0x1F1FF && second.Value is >= 0x1F1E6 and <= 0x1F1FF)
            name = name[(first.Utf16SequenceLength + second.Utf16SequenceLength)..].TrimStart(' ', '·', '-', '|');
        if (name.StartsWith(code + " ", StringComparison.Ordinal))
            name = name[code.Length..].TrimStart(' ', '·', '-', '|');
        return name.Length == 0 ? title : name;
    }

    private static ImageSource Draw(Country country)
    {
        var group = new DrawingGroup { ClipGeometry = new RectangleGeometry(new Rect(0, 0, 24, 16), 3, 3) };
        using (var context = group.Open())
        {
            double step = (country.Vertical ? 24d : 16d) / country.Colors.Length;
            for (int i = 0; i < country.Colors.Length; i++)
                context.DrawRectangle(new SolidColorBrush((Color)ColorConverter.ConvertFromString(country.Colors[i])), null,
                    country.Vertical ? new Rect(i * step, 0, step, 16) : new Rect(0, i * step, 24, step));
        }
        var image = new DrawingImage(group);
        image.Freeze();
        return image;
    }
}
