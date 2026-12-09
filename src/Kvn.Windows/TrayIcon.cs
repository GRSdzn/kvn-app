using System.Windows;
using Drawing = System.Drawing;
using Forms = System.Windows.Forms;

namespace Kvn.Windows;

internal sealed class TrayIcon : IDisposable
{
    private readonly Drawing.Icon icon;
    private readonly Forms.ContextMenuStrip menu;
    private readonly Forms.NotifyIcon indicator;
    private readonly Forms.ToolStripMenuItem vpnAction;

    public TrayIcon(Action open, Action vpn, Action exit)
    {
        var resource = Application.GetResourceStream(new Uri("pack://application:,,,/Kvn.Windows;component/Assets/Kvn.ico"))
            ?? throw new InvalidOperationException("Не удалось загрузить значок KVN.");
        using var stream = resource.Stream;
        using var loaded = new Drawing.Icon(stream);
        icon = (Drawing.Icon)loaded.Clone();
        menu = new Forms.ContextMenuStrip();
        menu.Items.Add(new Forms.ToolStripMenuItem("Открыть KVN", null, (_, _) => open()));
        vpnAction = new Forms.ToolStripMenuItem("Подключить VPN", null, (_, _) => vpn());
        menu.Items.Add(vpnAction);
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add(new Forms.ToolStripMenuItem("Выход", null, (_, _) => exit()));
        indicator = new Forms.NotifyIcon { Icon = icon, Text = "KVN", ContextMenuStrip = menu, Visible = true };
        indicator.MouseClick += (_, e) => { if (e.Button == Forms.MouseButtons.Left) open(); };
        indicator.BalloonTipClicked += (_, _) => open();
    }

    public void Update(string status, string action, bool canConnect)
    {
        string title = $"KVN · {status}";
        if (indicator.Text != title) indicator.Text = title;
        if (vpnAction.Text != action) vpnAction.Text = action;
        vpnAction.Enabled = canConnect;
    }

    public void NotifyVpnFailure(string message) =>
        indicator.ShowBalloonTip(7000, "KVN · VPN недоступен", message, Forms.ToolTipIcon.Warning);

    public void NotifyVpnRestored() =>
        indicator.ShowBalloonTip(5000, "KVN · VPN восстановлен", "Защищённое соединение снова работает.", Forms.ToolTipIcon.Info);

    public void Dispose()
    {
        indicator.Visible = false;
        indicator.Dispose();
        menu.Dispose();
        icon.Dispose();
    }
}
