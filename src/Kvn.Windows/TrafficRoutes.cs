namespace Kvn.Windows;

internal sealed record TrafficRule(string Kind, string[] Values, string Action, string Source);
internal sealed record TrafficRoutes(string Default, TrafficRule[] Rules)
{
    public static TrafficRoutes Create(RoutingProfile? profile, bool split, IReadOnlyList<LocalRule> localRules,
        IReadOnlyList<string>? directApplications)
    {
        var rules = new List<TrafficRule>();

        void Add(string kind, string[] values, string action, string source)
        {
            if (values.Length > 0) rules.Add(new TrafficRule(kind, values, action, source));
        }

        foreach (var rule in localRules.Where(rule => rule.Action == "block"))
            Add("domain", [rule.Domain], "block", "Моё правило");
        if (profile is not null)
        {
            Add("domain", profile.BlockSites, "block", "Подписка");
            Add("ip", profile.BlockIp, "block", "Подписка");
        }
        var programs = directApplications?
            .Select(path => ExecutableEntry.Normalize(path).Replace('\\', '/'))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray() ?? [];
        Add("process", programs, "direct", "Приложения");

        foreach (var rule in localRules)
            if (rule.Action != "block" && (split || rule.Action != "direct"))
                Add("domain", [rule.Domain], rule.Action, "Моё правило");

        if (profile is not null)
        {
            foreach (string action in profile.Order)
            {
                if (action == "block" || !split && action == "direct") continue;
                bool direct = action == "direct";
                Add("domain", direct ? profile.DirectSites : profile.ProxySites, action, "Подписка");
                Add("ip", direct ? profile.DirectIp : profile.ProxyIp, action, "Подписка");
            }
        }
        return new TrafficRoutes(split && profile?.GlobalProxy == false ? "direct" : "proxy", rules.ToArray());
    }

    public static string Label(string action) => action switch
    {
        "direct" => "Напрямую", "block" => "Блокировка", _ => "Через VPN"
    };
}

internal sealed record RouteEntry(string Value, string Kind, string Source)
{
    public string DisplayName => Kind == "EXE" ? System.IO.Path.GetFileName(Value) : Value;

    public static string KindLabel(string kind, string value) => (kind, value) switch
    {
        ("process", _) => "EXE",
        ("ip", var ip) when ip.StartsWith("geoip:", StringComparison.OrdinalIgnoreCase) => "Набор IP",
        ("ip", _) => "IP",
        (_, var domain) when domain.StartsWith("geosite:", StringComparison.OrdinalIgnoreCase) => "Набор сайтов",
        _ => "Домен"
    };
}
