namespace Kvn.Windows;

internal sealed class ReconnectSchedule
{
    public DateTimeOffset? NextAttempt { get; private set; }
    public int Attempts { get; private set; }
    public bool Pending => NextAttempt.HasValue;

    public void Start(DateTimeOffset now) => NextAttempt ??= now;

    public bool TryBegin(DateTimeOffset now)
    {
        if (NextAttempt is not { } next || now < next) return false;
        Attempts++;
        NextAttempt = DateTimeOffset.MaxValue;
        return true;
    }

    public void Retry(DateTimeOffset now)
    {
        int seconds = Math.Min(60, 5 << Math.Clamp(Attempts - 1, 0, 4));
        NextAttempt = now.AddSeconds(seconds);
    }

    public void Stop()
    {
        Attempts = 0;
        NextAttempt = null;
    }
}
