namespace Kvn.Windows;

internal sealed class VpnHealth
{
    private int missed;
    public bool Faulted { get; private set; }
    public DateTimeOffset NextProbe { get; private set; }

    public void Healthy(DateTimeOffset now)
    {
        missed = 0;
        Faulted = false;
        NextProbe = now.AddSeconds(45);
    }

    public bool Failed(DateTimeOffset now, bool immediate)
    {
        bool report = !Faulted && (immediate || ++missed >= 2);
        Faulted |= report;
        NextProbe = now.AddSeconds(Faulted ? 45 : 15);
        return report;
    }
}
