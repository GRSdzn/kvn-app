using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Kvn.Windows;

internal sealed record TunnelPolicy(IPAddress Server, ushort Port, bool AllowDirect);

internal static class WindowsKillSwitch
{
    private const uint Persistent = 1;
    private const uint Block = 0x1001, Permit = 0x1002;
    private const uint AlreadyExists = 0x80320009, FilterNotFound = 0x80320003, SublayerNotFound = 0x80320007;
    private const uint AccessDenied = 5;
    private const int U8 = 1, U16 = 2, U32 = 3, U64 = 4, Array16 = 11, ByteBlob = 12;
    private const int Equal = 0, FlagsAllSet = 6;
    private const int BlockSlot = 16, MappedTunnelSlot = 17;
    private static readonly Guid SublayerKey = new("ac11690b-2258-4fbc-9c52-89a6c58d2011");
    private static readonly Guid LocalInterface = new("4cd62a49-59c3-4969-b7f3-bda5d32890a4");
    private static readonly Guid NextHop = new("93ae8f5b-7f6f-4719-98c8-14e97429ef04");
    private static readonly Guid Arrival = new("618a9b6d-386b-4136-ad6e-b51587cfb1cd");
    private static readonly Guid App = new("d78e1e87-8644-4ea5-9437-d809ecefc971"); // FWPM_CONDITION_ALE_APP_ID
    private static readonly Guid LocalAddress = new("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957");
    private static readonly Guid RemoteAddress = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    private static readonly Guid LocalPort = new("0c1ba1af-5765-453f-af22-a8f791ac775b");
    private static readonly Guid RemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    private static readonly Guid Protocol = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    private static readonly Guid Flags = new("632ce23b-5167-435c-86d7-e903684aa80c");
    private static readonly Layer[] Layers =
    [
        new(new("c38d57d1-05a7-4c33-904f-7fbceee60e82"), false, true),
        new(new("e1cd9fe7-f4b5-4273-96c0-592e487b8650"), false, false),
        new(new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4"), true, true),
        new(new("a3b42c97-9f04-4672-b87e-cee9c483257f"), true, false)
    ];

    // Unknown is possible when a non-administrator opens the recovery UI.
    public static bool? IsArmed(bool requireAll = false)
    {
        uint result = FwpmEngineOpen0(null, 10, 0, 0, out nint engine);
        if (result == AccessDenied) return null;
        Check(result, "чтение фильтров");
        try
        {
            int present = 0;
            for (int i = 0; i < Layers.Length; i++)
            {
                var key = FilterKey(i, BlockSlot);
                result = FwpmFilterGetByKey0(engine, in key, out nint filter);
                if (result == FilterNotFound) continue;
                if (result == AccessDenied) return null;
                Check(result, "чтение фильтра");
                FwpmFreeMemory0(ref filter);
                present++;
            }
            return requireAll ? present == Layers.Length : present > 0;
        }
        finally { FwpmEngineClose0(engine); }
    }

    public static void Arm(string executable, TunnelPolicy policy, ulong? tunnel, bool verifyOnly = false)
    {
        Check(FwpmGetAppIdFromFileName0(executable, out nint appId), "определение пути Xray");
        try { Replace((engine, name) => AddRules(engine, name, appId, policy, tunnel), verifyOnly); }
        finally { FwpmFreeMemory0(ref appId); }
    }

    public static void Release() => Replace(null);

    internal sealed class RecoveryAccess : IDisposable
    {
        private readonly HashSet<IPEndPoint> allowed = [];
        private readonly object gate = new();
        private nint engine, appId, ip6Storage, name;

        public RecoveryAccess(string executable)
        {
            try
            {
                var session = new Session { Flags = 1 }; // FWPM_SESSION_FLAG_DYNAMIC
                Check(FwpmEngineOpen0(null, 10, 0, in session, out engine), "открытие сеанса восстановления");
                Check(FwpmGetAppIdFromFileName0(executable, out appId), "определение пути KVN");
                ip6Storage = Marshal.AllocHGlobal(16);
                name = Marshal.StringToHGlobalUni("KVN HTTPS recovery");
            }
            catch { Dispose(); throw; }
        }

        public void Allow(IPEndPoint endpoint, CancellationToken token, bool verifyOnly = false)
        {
            lock (gate)
            {
                token.ThrowIfCancellationRequested();
                ObjectDisposedException.ThrowIf(engine == 0, this);
                if (allowed.Contains(endpoint)) return;
                Check(FwpmTransactionBegin0(engine, 0), "открытие транзакции восстановления");
                try
                {
                    if (verifyOnly)
                    {
                        var sublayer = new Sublayer { Key = SublayerKey, Name = name, Weight = ushort.MaxValue };
                        uint result = FwpmSubLayerAdd0(engine, in sublayer, 0);
                        if (result != AlreadyExists) Check(result, "проверка набора правил восстановления");
                    }
                    for (int i = 0; i < Layers.Length; i++)
                    {
                        if (!Layers[i].Ipv6 && endpoint.AddressFamily != AddressFamily.InterNetwork) continue;
                        var address = Layers[i].Ipv6 ? endpoint.Address.MapToIPv6() : endpoint.Address;
                        AddFilter(engine, name, i, 11, 14, Permit,
                            [Match(App, ByteBlob, appId), Address(RemoteAddress, address, ip6Storage),
                                Match(Protocol, U8, 6), Match(RemotePort, U16, endpoint.Port)],
                            key: Guid.NewGuid(), persistent: false);
                    }
                    token.ThrowIfCancellationRequested();
                    if (verifyOnly) Check(FwpmTransactionAbort0(engine), "проверка правил восстановления");
                    else
                    {
                        Check(FwpmTransactionCommit0(engine), "сохранение правил восстановления");
                        allowed.Add(endpoint);
                    }
                }
                catch { FwpmTransactionAbort0(engine); throw; }
            }
        }

        public void Dispose()
        {
            lock (gate)
            {
                if (engine != 0) { FwpmEngineClose0(engine); engine = 0; }
                if (appId != 0) FwpmFreeMemory0(ref appId);
                Marshal.FreeHGlobal(ip6Storage);
                Marshal.FreeHGlobal(name);
                ip6Storage = name = 0;
            }
        }
    }

    private static void Replace(Action<nint, nint>? add, bool verifyOnly = false)
    {
        Check(FwpmEngineOpen0(null, 10, 0, 0, out nint engine), "открытие Windows Filtering Platform");
        nint name = 0;
        try
        {
            name = Marshal.StringToHGlobalUni("KVN Kill Switch");
            Check(FwpmTransactionBegin0(engine, 0), "открытие транзакции");
            try
            {
                if (add is not null)
                {
                    var sublayer = new Sublayer { Key = SublayerKey, Name = name, Flags = Persistent, Weight = ushort.MaxValue };
                    uint status = FwpmSubLayerAdd0(engine, in sublayer, 0);
                    if (status != AlreadyExists) Check(status, "создание набора фильтров");
                }
                for (int i = 0; i < Layers.Length; i++)
                for (int slot = 0; slot <= MappedTunnelSlot; slot++)
                {
                    var key = FilterKey(i, slot);
                    uint status = FwpmFilterDeleteByKey0(engine, in key);
                    if (status != FilterNotFound) Check(status, "замена фильтра");
                }
                if (add is null)
                {
                    uint status = FwpmSubLayerDeleteByKey0(engine, in SublayerKey);
                    if (status != SublayerNotFound) Check(status, "удаление набора фильтров");
                }
                else add(engine, name);
                if (verifyOnly) Check(FwpmTransactionAbort0(engine), "проверка фильтров");
                else Check(FwpmTransactionCommit0(engine), "сохранение фильтров");
            }
            catch
            {
                FwpmTransactionAbort0(engine);
                throw;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(name);
            FwpmEngineClose0(engine);
        }
    }

    private static void AddRules(nint engine, nint name, nint appId, TunnelPolicy policy, ulong? tunnel)
    {
        // The WFP RPC copies the condition values synchronously. Keep native backing storage until each call returns.
        nint tunnelStorage = Marshal.AllocHGlobal(sizeof(ulong));
        nint ip6Storage = Marshal.AllocHGlobal(16);
        try
        {
            if (tunnel.HasValue) Marshal.WriteInt64(tunnelStorage, unchecked((long)tunnel.Value));
            for (int index = 0; index < Layers.Length; index++)
            {
                Layer layer = Layers[index];
                void Add(int slot, byte weight, uint action, params Condition[] conditions) =>
                    AddFilter(engine, name, index, slot, weight, action, conditions);
                var application = Match(App, ByteBlob, appId);
                Add(0, 10, Permit, Match(Flags, U32, 1, FlagsAllSet)); // Loopback.
                var dhcp = new[] { Match(Protocol, U8, 17), Match(LocalPort, U16, layer.Ipv6 ? 546 : 68),
                    Match(RemotePort, U16, layer.Ipv6 ? 547 : 67) };
                Add(1, 10, Permit, layer.Outbound
                    ? [.. dhcp, Address(RemoteAddress, IPAddress.Parse(layer.Ipv6 ? "ff02::1:2" : "255.255.255.255"), ip6Storage)]
                    : dhcp);
                if (layer.Ipv6)
                {
                    int slot = 2;
                    foreach (int type in new[] { 130, 131, 132, 133, 134, 135, 136, 143 })
                        Add(slot++, 10, Permit, Match(Protocol, U8, 58), Match(LocalPort, U16, type), Match(RemotePort, U16, 0));
                }
                if (tunnel.HasValue)
                {
                    void AllowTunnel(int slot, IPAddress address) =>
                        Add(slot, 10, Permit, Match(LocalInterface, U64, tunnelStorage),
                            Match(layer.Outbound ? NextHop : Arrival, U64, tunnelStorage),
                            Address(LocalAddress, address, ip6Storage));
                    var ipv4 = IPAddress.Parse(XrayConfig.TunnelAddress);
                    AllowTunnel(10, layer.Ipv6 ? IPAddress.Parse(XrayConfig.TunnelAddressV6) : ipv4);
                    if (layer.Ipv6) AllowTunnel(MappedTunnelSlot, ipv4.MapToIPv6());
                }
                // Dual-stack sockets can be classified in the IPv6 ALE layer for IPv4 destinations.
                if (layer.Ipv6 || policy.Server.AddressFamily == AddressFamily.InterNetwork)
                {
                    Condition server = Address(RemoteAddress, layer.Ipv6 ? policy.Server.MapToIPv6() : policy.Server, ip6Storage);
                    Add(11, 14, Permit, application, server, Match(Protocol, U8, 6), Match(RemotePort, U16, policy.Port));
                    Add(12, 14, Permit, application, server, Match(Protocol, U8, 17), Match(RemotePort, U16, policy.Port));
                }
                if (tunnel.HasValue && policy.AllowDirect)
                {
                    if (layer.Outbound)
                    {
                        // Only the tunnel's own encrypted resolver handles ordinary DNS.
                        Add(13, 13, Block, application, Match(RemotePort, U16, 53));
                        Add(14, 13, Block, application, Match(RemotePort, U16, 853));
                    }
                    Add(15, 12, Permit, application);
                }
                Add(BlockSlot, 1, Block);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(ip6Storage);
            Marshal.FreeHGlobal(tunnelStorage);
        }
    }

    private static Condition Address(Guid field, IPAddress ip, nint ip6Storage)
    {
        byte[] bytes = ip.GetAddressBytes();
        if (bytes.Length == 4) return Match(field, U32, (nint)BinaryPrimitives.ReadUInt32BigEndian(bytes));
        Marshal.Copy(bytes, 0, ip6Storage, bytes.Length);
        return Match(field, Array16, ip6Storage);
    }

    private static Condition Match(Guid field, int type, nint data, int match = Equal) =>
        new() { Field = field, Match = match, Value = new() { Type = type, Data = data } };

    private static Guid FilterKey(int layer, int slot) =>
        new(0x2fb50ed4, 0x12d9, 0x4ea0, 0x88, 0x74, 0x8c, 0x4b, 0xb8, 0x1d, (byte)layer, (byte)slot);

    private static void AddFilter(nint engine, nint name, int layer, int slot, byte weight, uint action, Condition[] conditions,
        Guid? key = null, bool persistent = true)
    {
        int size = Marshal.SizeOf<Condition>();
        nint buffer = conditions.Length == 0 ? 0 : Marshal.AllocHGlobal(size * conditions.Length);
        try
        {
            for (int i = 0; i < conditions.Length; i++)
                Marshal.StructureToPtr(conditions[i], buffer + i * size, false);
            var filter = new Filter
            {
                Key = key ?? FilterKey(layer, slot), Name = name, Flags = persistent ? Persistent : 0,
                LayerKey = Layers[layer].Key, SublayerKey = SublayerKey, Weight = new() { Type = U8, Data = weight },
                ConditionCount = (uint)conditions.Length, Conditions = buffer, Action = action
            };
            uint result = FwpmFilterAdd0(engine, in filter, 0, out _);
            if (result != 0)
            {
                string rule = slot switch
                {
                    0 => "loopback", 1 => "DHCP", 10 or MappedTunnelSlot => "интерфейс туннеля",
                    11 => "сервер Xray по TCP", 12 => "сервер Xray по UDP",
                    13 or 14 => "защита DNS", 15 => "прямой выход Xray",
                    BlockSlot => "блокировка вне туннеля", _ => "служебный ICMPv6"
                };
                string family = Layers[layer].Ipv6 ? "IPv6" : "IPv4";
                string direction = Layers[layer].Outbound ? "исходящие" : "входящие";
                Check(result, $"установка фильтра «{rule}» ({family}, {direction})");
            }
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static void Check(uint status, string operation)
    {
        if (status != 0)
            throw new InvalidOperationException($"Kill switch Windows · {operation} · код 0x{status:X8}.");
    }

    private readonly record struct Layer(Guid Key, bool Ipv6, bool Outbound);
    [StructLayout(LayoutKind.Sequential)] private struct Session
    {
        public Guid Key;
        public nint Name, Description;
        public uint Flags, WaitTimeout, ProcessId;
        public nint Sid, UserName;
        public int KernelMode;
    }
    [StructLayout(LayoutKind.Sequential)] private struct Value { public int Type; public nint Data; }
    [StructLayout(LayoutKind.Sequential)] private struct Condition { public Guid Field; public int Match; public Value Value; }
    [StructLayout(LayoutKind.Sequential)] private struct Blob { public uint Size; public nint Data; }
    [StructLayout(LayoutKind.Sequential)] private struct Sublayer
    {
        public Guid Key;
        public nint Name, Description;
        public uint Flags;
        public nint Provider;
        public Blob ProviderData;
        public ushort Weight;
    }
    [StructLayout(LayoutKind.Sequential)] private struct Filter
    {
        public Guid Key;
        public nint Name, Description;
        public uint Flags;
        public nint Provider;
        public Blob ProviderData;
        public Guid LayerKey, SublayerKey;
        public Value Weight;
        public uint ConditionCount;
        public nint Conditions;
        public uint Action;
        public Guid ActionKey;
        public ulong Context, ContextPadding;
        public nint Reserved;
        public ulong Id;
        public Value EffectiveWeight;
    }

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint FwpmEngineOpen0(string? server, uint authnService, nint authIdentity, nint session, out nint engine);
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint FwpmEngineOpen0(string? server, uint authnService, nint authIdentity, in Session session, out nint engine);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmEngineClose0(nint engine);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmTransactionBegin0(nint engine, uint flags);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmTransactionCommit0(nint engine);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmTransactionAbort0(nint engine);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmSubLayerAdd0(nint engine, in Sublayer sublayer, nint securityDescriptor);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmSubLayerDeleteByKey0(nint engine, in Guid key);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmFilterAdd0(nint engine, in Filter filter, nint securityDescriptor, out ulong id);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmFilterGetByKey0(nint engine, in Guid key, out nint filter);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmFilterDeleteByKey0(nint engine, in Guid key);
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint FwpmGetAppIdFromFileName0(string path, out nint appId);
    [DllImport("fwpuclnt.dll")] private static extern void FwpmFreeMemory0(ref nint pointer);
}
