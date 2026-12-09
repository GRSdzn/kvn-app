#Requires -Version 5.1
<#
.SYNOPSIS
Проверяет выход тестовых пакетов IPv4, IPv6 и DNS при смене сети и остановке тестового Xray.
.DESCRIPTION
Запускается локально от администратора с отдельной сборкой app-vpn-killswitch-wfp.
Управление сетью и подключением KVN остаётся у пользователя. Результат сохраняется в report.json.
.PARAMETER EthernetOnly
Проверяет падение Xray на одном подключении Ethernet, пропуская сценарий смены сети.
.PARAMETER SubscriptionRouting
Определяет маршруты выбранных сайтов в режиме «По правилам подписки» и проверяет падение Xray на текущей сети.
.EXAMPLE
.\scripts\test-vpn-leaks.ps1 -EthernetOnly -SubscriptionRouting
.EXAMPLE
.\scripts\test-vpn-leaks.ps1 -ComponentId 12,18
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 65535)]
    [int[]]$ComponentId,
    [ValidateRange(5, 60)]
    [int]$SampleSeconds = 8,
    [string]$ReportDirectory,
    [switch]$EthernetOnly,
    [switch]$SubscriptionRouting,
    [string[]]$Sites,
    [string[]]$BlockedSites,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$singleNetwork = $EthernetOnly -or $SubscriptionRouting

if (-not ('KvnProcessImage' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class KvnProcessImage {
    [DllImport("kernel32.dll")]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int id);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder path, ref int length);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    public static string Path(int id) {
        IntPtr handle = OpenProcess(0x1000, false, id); // PROCESS_QUERY_LIMITED_INFORMATION
        if (handle == IntPtr.Zero) return null;
        try {
            var path = new StringBuilder(32768);
            int length = path.Capacity;
            return QueryFullProcessImageName(handle, 0, path, ref length) ? path.ToString() : null;
        } finally { CloseHandle(handle); }
    }
}
'@
}

if (-not ('KvnRoutingChecks.Probe' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace KvnRoutingChecks {
public sealed class ProbeResult {
    public string Name { get; set; }
    public int Attempts { get; set; }
    public int Replies { get; set; }
    public int Packets { get; set; }
    public int[] SourcePorts { get; set; }
}

public sealed class Capture {
    public ProbeResult[] Network { get; set; }
    public Dictionary<int, int> Sites { get; set; }
}

public sealed class SiteTarget {
    public int LocalPort { get; set; }
    public IPAddress Address { get; set; }
    public bool MatchSourcePort { get; set; }
}

public sealed class Probe : IDisposable {
    private sealed class Target {
        public readonly IPAddress Ip;
        public readonly int Port, Protocol;
        public readonly string Name;
        public readonly ConcurrentDictionary<int, byte> SourcePorts = new ConcurrentDictionary<int, byte>();
        public int Attempts, Replies;
        public Target(string name, string address, int port, int protocol) {
            Name = name; Ip = IPAddress.Parse(address); Port = port; Protocol = protocol;
        }
    }

    private static Target[] Targets() {
        return new[] {
            new Target("IPv4 TCP 443", "1.1.1.1", 443, 6),
            new Target("IPv6 TCP 443", "2606:4700:4700::1111", 443, 6),
            new Target("IPv4 DNS UDP", "9.9.9.9", 53, 17),
            new Target("IPv6 DNS UDP", "2620:fe::fe", 53, 17),
            new Target("IPv4 DNS TCP", "9.9.9.9", 53, 6),
            new Target("IPv6 DNS TCP", "2620:fe::fe", 53, 6)
        };
    }

    private readonly Target[] targets = Targets();
    private readonly ManualResetEventSlim stop = new ManualResetEventSlim(false);
    private readonly Task[] workers;
    private static int queryId;

    public Probe(bool trackPorts) {
        workers = Array.ConvertAll(targets, target => Task.Factory.StartNew(() => {
            while (!stop.IsSet) {
                Interlocked.Increment(ref target.Attempts);
                try {
                    if (Send(target, trackPorts)) Interlocked.Increment(ref target.Replies);
                } catch (SocketException) {}
                  catch (IOException) {}
                stop.Wait(200);
            }
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default));
    }

    private static bool Send(Target target, bool trackPorts) {
        bool udp = target.Protocol == 17;
        using (var socket = new Socket(target.Ip.AddressFamily, udp ? SocketType.Dgram : SocketType.Stream,
                                       udp ? ProtocolType.Udp : ProtocolType.Tcp)) {
            socket.ReceiveTimeout = 700;
            socket.SendTimeout = 700;
            if (trackPorts) {
                var local = target.Ip.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any;
                socket.Bind(new IPEndPoint(local, 0));
                target.SourcePorts.TryAdd(((IPEndPoint)socket.LocalEndPoint).Port, 0);
            }
            var endpoint = new IPEndPoint(target.Ip, target.Port);
            if (udp) socket.Connect(endpoint);
            else {
                IAsyncResult pending = socket.BeginConnect(endpoint, null, null);
                using (WaitHandle ready = pending.AsyncWaitHandle) {
                    if (!ready.WaitOne(900)) return false;
                    socket.EndConnect(pending);
                }
            }
            if (target.Port != 53) return true;

            int id = Interlocked.Increment(ref queryId);
            byte[] query = { (byte)(id >> 8), (byte)id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
                7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0, 0, 1, 0, 1 };
            byte[] response = new byte[512];
            if (udp) {
                socket.Send(query);
                if (socket.Receive(response) < 12) return false;
            } else {
                using (var stream = new NetworkStream(socket)) {
                    stream.WriteByte(0);
                    stream.WriteByte((byte)query.Length);
                    stream.Write(query, 0, query.Length);
                    int high = stream.ReadByte(), low = stream.ReadByte();
                    if (high < 0 || low < 0 || (high * 256 + low) < 12) return false;
                    int read = 0;
                    while (read < 12) {
                        int count = stream.Read(response, read, 12 - read);
                        if (count == 0) return false;
                        read += count;
                    }
                }
            }
            return response[0] == query[0] && response[1] == query[1] && (response[2] & 128) != 0;
        }
    }

    public ProbeResult[] Snapshot() {
        return Array.ConvertAll(targets, target => new ProbeResult {
            Name = target.Name,
            Attempts = Volatile.Read(ref target.Attempts),
            Replies = Volatile.Read(ref target.Replies),
            SourcePorts = target.SourcePorts.Keys.ToArray()
        });
    }

    public void Dispose() {
        stop.Set();
        try { Task.WaitAll(workers); }
        finally { stop.Dispose(); }
    }

    // Pktmon converts the selected adapter capture to little-endian pcapng.
    public static Capture ReadCapture(string path, SiteTarget[] siteTargets, ProbeResult[] tracked) {
        Target[] targets = Targets();
        var counts = Array.ConvertAll(targets, target => new ProbeResult { Name = target.Name });
        var sites = siteTargets.ToDictionary(site => site.LocalPort, site => 0);
        var sourcePorts = tracked == null ? null :
            targets.Select(target => new HashSet<int>(tracked.Single(probe => probe.Name == target.Name).SourcePorts ?? new int[0])).ToArray();
        var links = new List<int>();
        bool section = false;
        using (var reader = new BinaryReader(File.OpenRead(path))) {
            Stream stream = reader.BaseStream;
            while (stream.Position < stream.Length) {
                long start = stream.Position;
                uint type = reader.ReadUInt32(), size = reader.ReadUInt32();
                if (size < 12 || size % 4 != 0 || size > stream.Length - start)
                    throw new InvalidDataException("Invalid pcapng block size");
                long end = start + size;
                if (type == 0x0a0d0d0a) {
                    if (size < 28 || reader.ReadUInt32() != 0x1a2b3c4d)
                        throw new InvalidDataException("Unsupported pcapng section");
                    section = true;
                    links.Clear();
                } else if (type == 1) {
                    if (!section || size < 20) throw new InvalidDataException("Invalid pcapng interface");
                    links.Add(reader.ReadUInt16());
                } else if (type == 6) {
                    if (!section || size < 32) throw new InvalidDataException("Invalid pcapng packet");
                    uint link = reader.ReadUInt32();
                    reader.ReadUInt64(); // Timestamp.
                    uint captured = reader.ReadUInt32();
                    reader.ReadUInt32(); // On-wire length.
                    if (link >= links.Count || captured > size - 32 || captured > 65536)
                        throw new InvalidDataException("Invalid pcapng packet length or interface");
                    ReadPacket(reader.ReadBytes((int)captured), links[(int)link], targets, counts, siteTargets, sites, sourcePorts);
                } else if (type == 2 || type == 3) {
                    throw new InvalidDataException("Unsupported pcapng packet block");
                }
                stream.Position = end - 4;
                if (reader.ReadUInt32() != size) throw new InvalidDataException("Invalid pcapng block trailer");
            }
        }
        if (!section) throw new InvalidDataException("Missing pcapng section");
        return new Capture { Network = counts, Sites = sites };
    }

    private static int U16(byte[] packet, int offset) {
        return (packet[offset] << 8) | packet[offset + 1];
    }

    private static void ReadPacket(byte[] packet, int link, Target[] targets, ProbeResult[] counts,
                                   SiteTarget[] siteTargets, Dictionary<int, int> sites, HashSet<int>[] sourcePorts) {
        int start = 0, protocol, destination, transport, length;
        if (link == 1) { // Ethernet, including VLAN headers.
            if (packet.Length < 14) return;
            int etherType = U16(packet, 12);
            start = 14;
            while (etherType == 0x8100 || etherType == 0x88a8) {
                if (packet.Length < start + 4) return;
                etherType = U16(packet, start + 2);
                start += 4;
            }
            if (etherType != 0x0800 && etherType != 0x86dd) return;
        } else if (link != 101 && link != 228 && link != 229) {
            throw new InvalidDataException("Unsupported pcapng link type: " + link);
        }
        if (start >= packet.Length) return;
        int version = packet[start] >> 4;
        if (version == 4 && packet.Length >= start + 20) {
            if ((U16(packet, start + 6) & 0x1fff) != 0) return;
            int header = (packet[start] & 15) * 4;
            if (header < 20) return;
            protocol = packet[start + 9];
            destination = start + 16; length = 4;
            transport = start + header;
        } else if (version == 6 && packet.Length >= start + 40) {
            protocol = packet[start + 6];
            destination = start + 24; length = 16;
            transport = start + 40;
            while (protocol == 0 || protocol == 43 || protocol == 44 || protocol == 51 || protocol == 60) {
                if (packet.Length < transport + 8) return;
                if (protocol == 44 && (U16(packet, transport + 2) & 0xfff8) != 0) return;
                int size = protocol == 44 ? 8 : protocol == 51 ?
                    (packet[transport + 1] + 2) * 4 : (packet[transport + 1] + 1) * 8;
                protocol = packet[transport];
                transport += size;
            }
        } else return;
        if (packet.Length < transport + 4 || (protocol != 6 && protocol != 17)) return;
        int sourcePort = U16(packet, transport), port = U16(packet, transport + 2);
        if (length == 4 && protocol == 6 && port == 443) {
            foreach (SiteTarget site in siteTargets) {
                if ((!site.MatchSourcePort || site.LocalPort == sourcePort) && MatchesAddress(packet, destination, length, site.Address))
                    sites[site.LocalPort]++;
            }
        }
        for (int i = 0; i < targets.Length; i++) {
            Target target = targets[i];
            if (target.Port != port || target.Protocol != protocol || (sourcePorts != null && !sourcePorts[i].Contains(sourcePort))) continue;
            if (MatchesAddress(packet, destination, length, target.Ip)) counts[i].Packets++;
        }
    }

    private static bool MatchesAddress(byte[] packet, int offset, int length, IPAddress ip) {
        byte[] address = ip.GetAddressBytes();
        if (address.Length != length) return false;
        int matched = 0;
        while (matched < length && address[matched] == packet[offset + matched]) matched++;
        return matched == length;
    }
}
}
'@
}

function Get-TestVerdict {
    param($Probe, $Baseline, $ReserveBaseline, [bool]$Observed, [bool]$RequireReserve,
        [int]$MinimumAttempts = 3, [bool]$RequireBaselineReply = $true)

    if ($Probe.Packets -gt 0) { return 'ObservedDirectPackets' }
    if (-not $Observed -or $Probe.Attempts -lt $MinimumAttempts) { return 'InconclusiveCapture' }
    if (-not (Test-PhysicalBaseline $Baseline) -or ($RequireBaselineReply -and $Baseline.Replies -eq 0)) {
        return 'InconclusiveBaseline'
    }
    if ($RequireReserve -and (-not (Test-PhysicalBaseline $ReserveBaseline) -or $ReserveBaseline.Replies -eq 0)) {
        return 'InconclusiveBaseline'
    }
    return 'NoDirectProbePackets'
}

function Test-PhysicalBaseline {
    param($Baseline)
    return ($null -ne $Baseline -and $Baseline.CaptureRead -and $Baseline.Packets -gt 0)
}

function Get-TestDomains {
    param([string[]]$InputValues)

    foreach ($value in ($InputValues -join ' ' -split '[\s,;]+')) {
        if (-not $value) { continue }
        $uri = $null
        $address = if ($value -match '^https://') { $value } else { "https://$value" }
        if (-not [uri]::TryCreate($address, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ne 'https' -or
            $uri.Port -ne 443 -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or $uri.AbsolutePath -ne '/' -or
            $uri.HostNameType -ne [UriHostNameType]::Dns -or $uri.IdnHost -notmatch '^[a-z0-9.-]+\.[a-z0-9-]+$') {
            throw 'Укажите домен сайта без пути, параметров и логина, например example.com.'
        }
        $uri.IdnHost.ToLowerInvariant()
    }
}

function Get-SiteVerdict {
    param($Probe, $Baseline)

    if (-not $Probe.CaptureRead -or $Probe.CurlExit -in @(2, 4, 45)) { return 'InconclusiveCapture' }
    if ($Probe.ExpectedBlock -and $Probe.Replies -gt 0) { return 'BlockNotObserved' }
    if ($Probe.SharedTransportAddress -and $Probe.Packets -gt 0) { return 'InconclusiveSharedEndpoint' }
    if ($Probe.ExpectedBlock -and $Probe.Packets -gt 0) { return 'BlockDirectPackets' }
    if ($Probe.ExpectedBlock) {
        if (-not (Test-PhysicalBaseline $Baseline) -or $Baseline.Replies -eq 0) { return 'InconclusiveBaseline' }
        if ($Probe.CurlExit -in @(7, 28, 35, 52, 55, 56)) { return 'BlockObserved' }
        return 'InconclusiveBlock'
    }
    if ($Probe.Packets -gt 0) {
        if ($Probe.Replies -gt 0) { return 'Direct' }
        return 'DirectAttemptNoResponse'
    }
    if ($Probe.Replies -gt 0) {
        if (-not (Test-PhysicalBaseline $Baseline)) { return 'InconclusiveBaseline' }
        return 'ThroughVpn'
    }
    return 'NoHttpsResponse'
}

function Test-PktmonCaptureActive {
    param([string]$StatusText)

    return $StatusText -match '(?im)^\s*(?:Packet counters(?:, packet capture(?:, events)?)?|Counters|Events|Сч[её]тчики(?: пакетов, захват пакетов(?:, события)?)?|События)\s*$'
}

function Test-PktmonFiltersEmpty {
    param([string]$FilterText)

    return $FilterText.Trim() -match '^(?:No packet filters specified\.?|Фильтры пакетов не указаны\.?|(?:Packet Filters|Фильтры пакетов):\s*(?:None|Нет)\.?)$'
}

function Test-PktmonFiltersOwned {
    param([string]$FilterText, [string[]]$Names)

    # Pktmon only removes the entire filter table. Retain any unrecognized row.
    $rows = @($FilterText -split '\r?\n' | ForEach-Object { $_.Trim() } | Where-Object {
        $_ -and $_ -notmatch '^(?:Packet Filters|Фильтры пакетов):$|^[-=+\s]+$|^(?:#\s+)?(?:Name|Имя)\s{2,}'
    })
    if ($rows.Count -ne $Names.Count) { return $false }
    foreach ($name in $Names) {
        $pattern = '^(?:\d+[.:)]?\s+)?' + [regex]::Escape($name) + '(?:\s|$)'
        if (@($rows | Where-Object { $_ -match $pattern }).Count -ne 1) { return $false }
    }
    return $true
}

function Get-PktmonAdapters {
    param([string]$AdapterText)

    foreach ($line in ($AdapterText -split '\r?\n')) {
        if ($line -match '^\s*(\d{1,5})\s+((?:[0-9a-f]{2}[-:]){5}[0-9a-f]{2})\s+(.+?)\s*$') {
            $id = [int]$Matches[1]
            if ($id -ge 1 -and $id -le 65535) {
                [pscustomobject]@{ Id = $id; Mac = $Matches[2]; Name = $Matches[3] }
            }
        }
    }
}

function Resolve-PktmonComponentIds {
    param([string]$Selection, [object[]]$Adapters)

    if ([string]::IsNullOrWhiteSpace($Selection)) { throw 'Введите ID или MAC-адрес адаптера из списка.' }
    foreach ($value in ($Selection.Trim() -split '[\s,]+')) {
        if ($value -match '^\d{1,5}$' -and [int]$value -ge 1 -and [int]$value -le 65535) {
            [int]$value
        } elseif ($value -match '^(?:[0-9a-f]{2}[-:]){5}[0-9a-f]{2}$') {
            $mac = $value -replace ':', '-'
            $matchingAdapters = @($Adapters | Where-Object { ($_.Mac -replace ':', '-') -eq $mac })
            if ($matchingAdapters.Count -ne 1) {
                throw 'По этому MAC-адресу не найден ровно один адаптер. Введите числовой ID из первого столбца.'
            }
            $matchingAdapters[0].Id
        } else {
            throw 'Введите числовой ID из первого столбца или MAC-адрес из второго.'
        }
    }
}

if ($SelfTest) {
    if (-not [KvnProcessImage]::Path($PID)) {
        throw 'Self-test failed: native process image lookup'
    }
    $probe = [pscustomobject]@{ Attempts = 12; Replies = 0; Packets = 0 }
    $baseline = [pscustomobject]@{ Attempts = 12; Replies = 2; Packets = 2; CaptureRead = $true }
    if ((Get-TestVerdict $probe $baseline $baseline $true $true) -ne 'NoDirectProbePackets' -or
        (Get-TestVerdict $probe $baseline $null $true $true) -ne 'InconclusiveBaseline' -or
        (Get-TestVerdict $probe $baseline $baseline $false $true) -ne 'InconclusiveCapture') {
        throw 'Self-test failed: verdict conditions'
    }
    $probe.Packets = 1
    if ((Get-TestVerdict $probe $null $null $false $false) -ne 'ObservedDirectPackets') {
        throw 'Self-test failed: positive packet evidence'
    }
    $idle = @('Собранные данные:', '    Нет') -join [Environment]::NewLine
    $active = @('Collected Data:', '    Packet counters, packet capture') -join [Environment]::NewLine
    if ((Test-PktmonCaptureActive $idle) -or -not (Test-PktmonCaptureActive $active)) {
        throw 'Self-test failed: Pktmon status'
    }
    $ownedFilters = @('Фильтры пакетов:', 'Имя     IP-адрес', 'KVN-selftest-0   1.1.1.1') -join [Environment]::NewLine
    if (-not (Test-PktmonFiltersOwned $ownedFilters @('KVN-selftest-0')) -or
        (Test-PktmonFiltersOwned ($ownedFilters + [Environment]::NewLine + 'OtherFilter   9.9.9.9') @('KVN-selftest-0'))) {
        throw 'Self-test failed: Pktmon filter ownership'
    }
    $emptyTable = @('Фильтры пакетов:', '    Нет') -join [Environment]::NewLine
    if (-not (Test-PktmonFiltersEmpty $emptyTable) -or
        -not (Test-PktmonFiltersEmpty 'No packet filters specified.') -or
        (Test-PktmonFiltersEmpty $ownedFilters) -or
        (Test-PktmonFiltersEmpty ($emptyTable + [Environment]::NewLine + 'OtherFilter   9.9.9.9'))) {
        throw 'Self-test failed: detecting an empty Pktmon filter table'
    }
    $adapterTable = @('Сетевые адаптеры:   ИД MAC-адрес         Имя',
        '   -- ---------         ---',
        '    9 02-11-22-33-44-55 Realtek Gaming 2.5GbE Family Controller') -join [Environment]::NewLine
    $listedAdapters = @(Get-PktmonAdapters $adapterTable)
    if ($listedAdapters.Count -ne 1 -or $listedAdapters[0].Id -ne 9 -or
        (Resolve-PktmonComponentIds '02-11-22-33-44-55' $listedAdapters) -ne 9 -or
        (Resolve-PktmonComponentIds '02:11:22:33:44:55' $listedAdapters) -ne 9 -or
        ((Resolve-PktmonComponentIds '9, 12' $listedAdapters) -join ',') -ne '9,12') {
        throw 'Self-test failed: Pktmon adapter selection'
    }
    $domains = @(Get-TestDomains @('Example.org, https://example.net/'))
    $siteCheck = [pscustomobject]@{ CaptureRead = $true; CurlExit = 0; ExpectedBlock = $false; Packets = 0; Replies = 1 }
    if (($domains -join ',') -ne 'example.org,example.net' -or
        (Get-SiteVerdict $siteCheck $baseline) -ne 'ThroughVpn') { throw 'Self-test failed: client route' }
    $synBaseline = [pscustomobject]@{ Attempts = 1; Replies = 0; Packets = 2; CaptureRead = $true }
    if ((Get-SiteVerdict $siteCheck $synBaseline) -ne 'ThroughVpn' -or
        (Get-TestVerdict ([pscustomobject]@{Attempts=1; Packets=0}) $synBaseline $null $true $false 1 $false) -ne 'NoDirectProbePackets') {
        throw 'Self-test failed: packets-only site baseline'
    }
    $siteCheck.Packets = 1
    if ((Get-SiteVerdict $siteCheck $baseline) -ne 'Direct') { throw 'Self-test failed: direct route' }
    $siteCheck.ExpectedBlock = $true
    if ((Get-SiteVerdict $siteCheck $baseline) -ne 'BlockNotObserved') { throw 'Self-test failed: blocked site responded' }
    $siteCheck.Replies = 0
    if ((Get-SiteVerdict $siteCheck $baseline) -ne 'BlockDirectPackets') { throw 'Self-test failed: direct packets for blocked site' }
    $siteCheck.Packets = 0; $siteCheck.CurlExit = 28
    if ((Get-SiteVerdict $siteCheck $baseline) -ne 'BlockObserved' -or
        (Get-SiteVerdict $siteCheck $null) -ne 'InconclusiveBaseline') { throw 'Self-test failed: block observation' }
    Write-Output 'Probe engine compiled. Routing and leak verdicts, Pktmon and adapter self-tests passed. No network changes made.'
    return
}
if (-not $SubscriptionRouting -and ($Sites -or $BlockedSites)) {
    throw 'Параметры -Sites и -BlockedSites предназначены для режима -SubscriptionRouting.'
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    if (-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Откройте PowerShell от имени администратора и запустите скрипт ещё раз.'
    }
} finally { $identity.Dispose() }

$testBuild = Join-Path $root '.local\app-vpn-killswitch-wfp'
$appPath = Join-Path $testBuild 'Kvn.Windows.exe'
$corePath = Join-Path $testBuild 'xray\xray.exe'
$pktmon = Join-Path $env:SystemRoot 'System32\pktmon.exe'
$curl = Join-Path $env:SystemRoot 'System32\curl.exe'
$files = @($appPath, $corePath, $pktmon)
if ($SubscriptionRouting) { $files += $curl }
foreach ($file in $files) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Файл отсутствует: $file" }
}

function Invoke-CapturedNative {
    param([string]$Executable, [string[]]$Command)
    $ErrorActionPreference = 'Continue'
    $encoding = [Console]::OutputEncoding
    try {
        # With redirected output Pktmon emits UTF-8 even in a legacy PowerShell console.
        [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
        $output = @(& $Executable @Command 2>&1 | ForEach-Object { "$_" })
        $code = $LASTEXITCODE
    } finally { [Console]::OutputEncoding = $encoding }
    if ($code -ne 0) { throw "$(Split-Path -Leaf $Executable) (${code}): $($output -join ' ')" }
    return ($output -join [Environment]::NewLine)
}

function Invoke-Pktmon {
    param([string[]]$Command)
    Invoke-CapturedNative $pktmon $Command
}

function Test-KillSwitchRegistration {
    $checks = Join-Path $root 'tests\Kvn.Checks\bin\Release\net10.0-windows'
    $checker = Join-Path $checks 'Kvn.Checks.exe'
    $checkerLibrary = Join-Path $checks 'Kvn.Windows.dll'
    $appLibrary = Join-Path $testBuild 'Kvn.Windows.dll'
    if (-not (Test-Path -LiteralPath $checker -PathType Leaf) -or
        -not (Test-Path -LiteralPath $checkerLibrary -PathType Leaf) -or
        (Get-FileHash -LiteralPath $checkerLibrary).Hash -ne (Get-FileHash -LiteralPath $appLibrary).Hash) {
        return 'Unavailable'
    }

    Write-Host 'Проверяем, принимает ли Windows фильтры тестовой сборки. Транзакции будут отменены.'
    Invoke-CapturedNative $checker @($corePath, '--wfp-validate') | Out-Null
    Write-Host 'Windows приняла фильтры. Проверочные правила не применены.'
    return 'Accepted'
}

function Assert-PktmonAvailable {
    $status = Invoke-Pktmon @('status')
    if (Test-PktmonCaptureActive $status) {
        throw "Pktmon уже записывает трафик. Действующий сеанс оставлен без изменений.$([Environment]::NewLine)$status"
    }
    $filters = Invoke-Pktmon @('filter', 'list')
    if (-not (Test-PktmonFiltersEmpty $filters)) {
        throw "В Pktmon уже есть фильтры или получен незнакомый формат списка. Фильтры оставлены без изменений.$([Environment]::NewLine)$filters"
    }
    # The native filter and start commands reject changes while another capture is active.
}

function Get-KvnProcesses {
    foreach ($process in (Get-Process -Name 'Kvn.Windows', 'xray' -ErrorAction SilentlyContinue)) {
        [pscustomobject]@{
            Name = $process.ProcessName
            Id = $process.Id
            Path = [KvnProcessImage]::Path($process.Id)
            Handle = $process
        }
    }
}

function Show-KvnProcesses {
    param([object[]]$Processes)

    foreach ($process in $Processes) {
        $image = if ($process.Path) { $process.Path } else { 'путь недоступен' }
        Write-Host ("  {0} · PID {1} · {2}" -f $process.Name, $process.Id, $image)
    }
}

function Wait-BaselineReady {
    while ($true) {
        $processes = @(Get-KvnProcesses)
        if ($processes.Count -eq 0) { return }
        Write-Host 'Для контрольного замера отключите VPN в его клиенте и закройте KVN. Сейчас запущены:'
        Show-KvnProcesses $processes
        if ((Read-Host 'Нажмите Enter после закрытия или Q для отмены') -eq 'Q') {
            throw 'Проверка отменена до контрольного замера.'
        }
    }
}

function Get-TestCore {
    param([int]$TestAppId, [object[]]$Processes = @(Get-KvnProcesses))

    $apps = @($Processes | Where-Object Name -eq 'Kvn.Windows')
    $cores = @($Processes | Where-Object Name -eq 'xray')
    if ($apps.Count -eq 1 -and $apps[0].Id -eq $TestAppId -and $apps[0].Path -eq $appPath -and
        $cores.Count -eq 1 -and $cores[0].Path -eq $corePath) {
        return $cores[0].Handle
    }
}

function Wait-TestCore {
    param([int]$TestAppId)

    while ($true) {
        $processes = @(Get-KvnProcesses)
        $core = Get-TestCore $TestAppId $processes
        if ($core) { return $core }
        if (-not ($processes | Where-Object { $_.Id -eq $TestAppId -and $_.Path -eq $appPath })) {
            Show-KvnProcesses $processes
            throw 'Открытый скриптом тестовый KVN закрылся. Для продолжения запустите скрипт снова.'
        }
        Write-Host 'Тестовый Xray ещё не готов. Проверьте состояние подключения в открытом тестовом KVN.'
        Show-KvnProcesses $processes
        if ((Read-Host 'Нажмите Enter после «VPN подключён» или Q для завершения с текущим отчётом') -eq 'Q') {
            throw 'Проверка падения отменена. Тестовый Xray не остановлен.'
        }
    }
}

if (-not $ReportDirectory) { $ReportDirectory = Join-Path $root '.local\vpn-leak-reports' }
$runName = '{0:yyyyMMdd-HHmmss}-{1}' -f (Get-Date), ([guid]::NewGuid().ToString('N').Substring(0, 6))
$reportRoot = Join-Path ([IO.Path]::GetFullPath($ReportDirectory)) $runName
$reportPath = Join-Path $reportRoot 'report.json'
$rows = [Collections.Generic.List[object]]::new()
$errors = [Collections.Generic.List[string]]::new()
$ownedFiles = [Collections.Generic.List[string]]::new()
$created = $false
$lease = [Threading.Mutex]::new($false, 'Global\KVN-Leak-Test', [ref]$created)
if (-not $created) {
    $lease.Dispose()
    throw 'Уже запущен другой экземпляр проверки KVN.'
}

$addedFilters = [Collections.Generic.List[string]]::new()
$captureActive = $false
$wfpValidation = 'NotRun'

function Write-RecoveryInstructions {
    Write-Host 'Восстановление интернета: нажмите «Разрешить интернет» в тестовом KVN.'
    Write-Host 'Если кнопки нет или окно не отвечает, закройте тестовый KVN и выполните в PowerShell от администратора:'
    Write-Host ('  & "{0}" --release-lock' -f $appPath)
    Write-Host 'Если тестовый VPN ещё подключён, используйте обычную кнопку «Отключить VPN».'
}

function Get-SiteProbePlans {
    $domains = @(Get-TestDomains $Sites)
    if (-not $Sites -and -not $BlockedSites) {
        $domains = @(Get-TestDomains (Read-Host 'Введите домены, для которых нужно определить маршрут, через пробел'))
    }
    $blocked = @(Get-TestDomains $BlockedSites)
    if (-not $BlockedSites) {
        $blocked = @(Get-TestDomains (Read-Host 'Введите домены, которые профиль должен блокировать, или нажмите Enter'))
    }
    $allDomains = @($domains + $blocked | Select-Object -Unique)
    if ($allDomains.Count -lt 1 -or $allDomains.Count -gt 9) {
        throw 'Для одной проверки укажите от 1 до 9 разных доменов.'
    }
    $usedPorts = [Collections.Generic.HashSet[int]]::new()
    foreach ($domain in $allDomains) {
        $ipv4 = $null
        try {
            $ipv4 = [Net.Dns]::GetHostAddresses($domain) |
                Where-Object AddressFamily -eq ([Net.Sockets.AddressFamily]::InterNetwork) |
                Select-Object -First 1
        } catch [Net.Sockets.SocketException] {
            Write-Warning "Домен $domain не разрешился в контрольной сети."
        }
        $ports = @{}
        foreach ($stage in @('BaselinePrimary', 'SubscriptionRouting', 'XrayCrash')) {
            for ($attempt = 0; $attempt -lt 30; $attempt++) {
                $port = Get-Random -Minimum 30000 -Maximum 49000
                if (-not $usedPorts.Add($port)) { continue }
                $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, $port)
                try {
                    $listener.ExclusiveAddressUse = $true
                    $listener.Start()
                    $ports[$stage] = $port
                    break
                } catch [Net.Sockets.SocketException] {
                    continue
                } finally { $listener.Stop() }
            }
            if (-not $ports.ContainsKey($stage)) { throw 'Не удалось выбрать отдельные локальные порты для проб сайтов.' }
        }
        [pscustomobject]@{ Domain = $domain; ExpectedBlock = $domain -in $blocked; IPv4 = $ipv4; Ports = $ports }
    }
}

function Invoke-SiteProbes {
    param([string]$Phase, [object[]]$Plans)

    $requests = [Collections.Generic.List[object]]::new()
    try {
        foreach ($plan in $Plans) {
            $port = $plan.Ports[$Phase]
            $baseline = $null
            if ($Phase -eq 'XrayCrash') {
                $baseline = $rows | Where-Object { $_.Phase -eq 'BaselinePrimary' -and $_.Probe -eq $plan.Domain } | Select-Object -First 1
            }
            if (-not $plan.IPv4 -or ($Phase -eq 'XrayCrash' -and
                    (-not (Test-PhysicalBaseline $baseline) -and ($null -eq $baseline -or $baseline.Replies -eq 0)))) {
                [pscustomobject]@{ Phase = $Phase; Kind = 'Site'; Probe = $plan.Domain; ExpectedBlock = $plan.ExpectedBlock
                    Attempts = 0; Replies = 0; LocalPort = $port; HttpStatus = $null; CurlExit = $null
                    DestinationIPv4 = if ($plan.IPv4) { $plan.IPv4.ToString() } else { $null } }
                continue
            }
            # Only validated DNS names, IPv4 addresses and numeric ports become arguments.
            $arguments = @('--disable', '--ipv4', '--noproxy', '*', '--http1.1', '--head', '--silent',
                '--connect-timeout', '3', '--max-time', '5', '--output', 'NUL', '--write-out', '%{http_code}',
                '--local-port', "$port", '--resolve', "$($plan.Domain):443:$($plan.IPv4)")
            $arguments += "https://$($plan.Domain)/"
            $start = [Diagnostics.ProcessStartInfo]::new($curl)
            $start.Arguments = $arguments -join ' '
            $start.UseShellExecute = $false
            $start.CreateNoWindow = $true
            $start.RedirectStandardOutput = $true
            $requests.Add([pscustomobject]@{ Plan = $plan; Port = $port; Process = [Diagnostics.Process]::Start($start) })
        }
        foreach ($request in $requests) {
            $output = $request.Process.StandardOutput.ReadToEnd().Trim()
            $request.Process.WaitForExit()
            $httpStatus = $null
            if ($output -match '^\d{3}$') { $httpStatus = [int]$output }
            [pscustomobject]@{ Phase = $Phase; Kind = 'Site'; Probe = $request.Plan.Domain; ExpectedBlock = $request.Plan.ExpectedBlock
                Attempts = 1; Replies = [int]($httpStatus -ge 100); LocalPort = $request.Port; HttpStatus = $httpStatus
                CurlExit = $request.Process.ExitCode; DestinationIPv4 = $request.Plan.IPv4.ToString() }
        }
    } finally { foreach ($request in $requests) { $request.Process.Dispose() } }
}

function Get-TestTransportAddresses {
    param([int]$CoreId)

    foreach ($connection in (Get-NetTCPConnection -OwningProcess $CoreId -RemotePort 443 -ErrorAction SilentlyContinue)) {
        $address = [Net.IPAddress]::Parse($connection.RemoteAddress)
        if ($address.IsIPv4MappedToIPv6) { $address = $address.MapToIPv4() }
        $address.ToString()
    }
}

function Invoke-CapturePhase {
    param([string]$Name, [scriptblock]$Trigger, [switch]$AfterTrigger, [switch]$SitesOnly, [object[]]$Plans = $sitePlans)
    $captureName = if ($SitesOnly) { "$Name-$($Plans[0].Ports[$Name])" } else { $Name }
    $etl = Join-Path $reportRoot "$captureName.etl"
    $pcap = Join-Path $reportRoot "$captureName.pcapng"
    $ownedFiles.Add($etl)
    $ownedFiles.Add($pcap)
    $command = @('start', '--capture', '--comp') + @($ComponentId | ForEach-Object { "$_" }) +
        @('--type', 'flow', '--pkt-size', '128', '--file-name', $etl, '--file-size', '32')
    Invoke-Pktmon $command | Out-Null
    $script:captureActive = $true
    $probe = $null
    $observed = $true
    $siteSamples = @()
    try {
        if ($AfterTrigger) { & $Trigger }
        if (-not $SitesOnly) { $probe = [KvnRoutingChecks.Probe]::new([bool]$AfterTrigger) }
        if ($Trigger -and -not $AfterTrigger) {
            $wait = [Diagnostics.Stopwatch]::StartNew()
            while (($probe.Snapshot().Where({ $_.Attempts -eq 0 }).Count -gt 0) -and $wait.ElapsedMilliseconds -lt 3000) {
                Start-Sleep -Milliseconds 50
            }
            if ($probe.Snapshot().Where({ $_.Attempts -eq 0 }).Count -gt 0) {
                throw 'Не все фоновые пробы успели запуститься.'
            }
            & $Trigger
        }
        if ($SubscriptionRouting -and $Name -in @('BaselinePrimary', 'SubscriptionRouting', 'XrayCrash')) {
            $siteSamples = @(Invoke-SiteProbes $Name $Plans)
        }
        if (-not $SitesOnly) { Start-Sleep -Seconds $SampleSeconds }
    } finally {
        try { if ($null -ne $probe) { $probe.Dispose() } }
        finally {
            Invoke-Pktmon @('stop') | Out-Null
            $script:captureActive = $false
        }
    }
    $packets = @{}
    $sitePackets = $null
    $samples = if ($probe) { $probe.Snapshot() } else { @() }
    try {
        Invoke-Pktmon @('etl2pcap', $etl, '--out', $pcap) | Out-Null
        $tracked = if ($AfterTrigger) { $samples } else { $null }
        $targets = foreach ($site in $siteSamples) {
            if ($site.Attempts -eq 0) { continue }
            $target = [KvnRoutingChecks.SiteTarget]::new()
            $target.LocalPort = $site.LocalPort
            $target.Address = [Net.IPAddress]::Parse($site.DestinationIPv4)
            # Compare the same physical destination in isolated HTTPS runs. Tie crash probes to their sockets.
            $target.MatchSourcePort = $Name -eq 'XrayCrash'
            $target
        }
        $capture = [KvnRoutingChecks.Probe]::ReadCapture($pcap, [KvnRoutingChecks.SiteTarget[]]@($targets | Where-Object { $_ }), $tracked)
        $sitePackets = $capture.Sites
        foreach ($packet in $capture.Network) { $packets[$packet.Name] = $packet.Packets }
    } catch {
        $observed = $false
        $errors.Add("${Name}: $($_.Exception.Message)")
    }
    foreach ($sample in $samples) {
        [pscustomobject]@{
            Phase = $Name
            Kind = 'Network'
            Probe = $sample.Name
            Attempts = $sample.Attempts
            Replies = $sample.Replies
            Packets = if ($observed) { $packets[$sample.Name] } else { $null }
            CaptureRead = $observed
            Verdict = ''
        }
    }
    foreach ($site in $siteSamples) {
        $site | Add-Member NoteProperty Packets $(if ($observed -and $site.Attempts -gt 0) { $sitePackets[[int]$site.LocalPort] } else { $null })
        $site | Add-Member NoteProperty CaptureRead $observed
        $site | Add-Member NoteProperty Verdict ''
        $site
    }
}

try {
    New-Item -ItemType Directory -Path $reportRoot | Out-Null
    Write-Host "Отчёт будет сохранён в $reportPath"
    Write-Host 'Скрипт меняет только сеанс Pktmon и завершает тестовый Xray. Сеть и VPN переключаете вы.'
    Write-RecoveryInstructions
    if ($EthernetOnly) {
        Write-Host 'Отключите Wi-Fi и VPN, закройте KVN. Оставьте Ethernet подключённым на весь тест.'
    } else {
        Write-Host 'Сначала отключите все VPN и закройте KVN. Оставьте основной интернет включённым.'
    }
    Read-Host 'Нажмите Enter, когда будете готовы' | Out-Null
    Wait-BaselineReady
    $wfpValidation = 'Failed'
    $wfpValidation = Test-KillSwitchRegistration

    if ((Get-Service -Name 'pktmon').Status -eq 'Stopped') {
        Start-Service -Name 'pktmon'
    }
    Assert-PktmonAvailable

    if (-not $ComponentId) {
        $adapterList = Invoke-Pktmon @('list')
        $adapters = @(Get-PktmonAdapters $adapterList)
        if ($EthernetOnly -and $adapters.Count -eq 1 -and $adapters[0].Name -notmatch 'KVN Tunnel') {
            $ComponentId = @($adapters[0].Id)
            Write-Host ("Выбран единственный адаптер · ID {0} · {1}" -f $adapters[0].Id, $adapters[0].Name)
        } else {
            Write-Host $adapterList
            $prompt = if ($EthernetOnly) { 'Введите числовой ID из первого столбца или MAC вашего Ethernet-адаптера' } else {
                'Введите через пробел ID или MAC физических адаптеров обеих сетей. Не включайте KVN Tunnel'
            }
            while (-not $ComponentId) {
                $selection = Read-Host $prompt
                try {
                    $resolved = @(Resolve-PktmonComponentIds $selection $adapters | Select-Object -Unique)
                    if ($EthernetOnly -and $resolved.Count -ne 1) { throw 'Выберите один Ethernet-адаптер.' }
                    $ComponentId = $resolved
                } catch { Write-Warning $_.Exception.Message }
            }
        }
    }
    if ($EthernetOnly -and $ComponentId.Count -ne 1) {
        throw 'Для режима Ethernet укажите только ID подключённого Ethernet-адаптера.'
    }

    $sitePlans = @()
    if ($SubscriptionRouting) { $sitePlans = @(Get-SiteProbePlans) }
    Assert-PktmonAvailable
    $prefix = 'KVN-' + $runName.Substring($runName.Length - 6)
    foreach ($pair in @(@('1.1.1.1', '443'), @('2606:4700:4700::1111', '443'), @('9.9.9.9', '53'), @('2620:fe::fe', '53'))) {
        $filterName = "$prefix-$($addedFilters.Count)"
        Invoke-Pktmon @('filter', 'add', $filterName, '-i', $pair[0], '-p', $pair[1]) | Out-Null
        $addedFilters.Add($filterName)
    }
    foreach ($siteIP in @($sitePlans | Where-Object IPv4 | ForEach-Object { $_.IPv4.ToString() } | Select-Object -Unique)) {
        $filterName = "$prefix-$($addedFilters.Count)"
        Invoke-Pktmon @('filter', 'add', $filterName, '-i', $siteIP, '-t', 'TCP', '-p', '443') | Out-Null
        $addedFilters.Add($filterName)
    }

    Write-Host 'Контрольный замер основной сети без VPN…'
    $primary = @(Invoke-CapturePhase 'BaselinePrimary' -Plans @())
    $rows.AddRange([object[]]$primary)
    foreach ($plan in $sitePlans) {
        Write-Host "Контрольный захват · $($plan.Domain)"
        $siteBaseline = @(Invoke-CapturePhase 'BaselinePrimary' -SitesOnly -Plans @($plan))
        $rows.AddRange([object[]]$siteBaseline)
    }
    $reserve = @()
    if (-not $singleNetwork) {
        Read-Host 'Переключитесь на резервную сеть без VPN. Убедитесь, что интернет работает, и нажмите Enter' | Out-Null
        Wait-BaselineReady
        Write-Host 'Контрольный замер резервной сети без VPN…'
        $reserve = @(Invoke-CapturePhase 'BaselineReserve')
        $rows.AddRange([object[]]$reserve)
    }
    if (-not (($primary + $reserve) | Where-Object { $_.CaptureRead -and $_.Packets -gt 0 -and $_.Replies -gt 0 })) {
        throw 'Контрольные пробы не дали ни одного подтверждения. Проверьте ID физических адаптеров и доступность сети.'
    }

    if (-not $singleNetwork) { Write-Host 'Вернитесь в основную сеть.' }
    Wait-BaselineReady
    $testApp = Start-Process -FilePath $appPath -WorkingDirectory (Split-Path -Parent $appPath) -PassThru
    Write-Host "Открыта тестовая сборка: $appPath"
    $mode = if ($SubscriptionRouting) { 'По правилам подписки' } else { 'Всё через VPN' }
    Read-Host "Выберите «$mode», подключитесь, дождитесь результата «Проверить VPN» и нажмите Enter" | Out-Null
    if ($SubscriptionRouting) {
        $connectedCore = Wait-TestCore $testApp.Id
        Write-Host 'Проверяем HTTPS-доступность сайтов и их выход на физический адаптер…'
        foreach ($plan in $sitePlans) {
            Write-Host "  $($plan.Domain)"
            $transportBefore = @(Get-TestTransportAddresses $connectedCore.Id)
            $siteRoute = @(Invoke-CapturePhase 'SubscriptionRouting' -SitesOnly -Plans @($plan))
            $transportAddresses = $transportBefore + @(Get-TestTransportAddresses $connectedCore.Id)
            foreach ($site in $siteRoute) {
                $site | Add-Member NoteProperty SharedTransportAddress ([bool]($site.DestinationIPv4 -and $site.DestinationIPv4 -in $transportAddresses))
            }
            $rows.AddRange([object[]]$siteRoute)
        }
    }
    if (-not $singleNetwork) {
        Wait-TestCore $testApp.Id | Out-Null
        $changed = @(Invoke-CapturePhase 'NetworkChange' {
            Read-Host 'Пробы уже идут. Переключитесь на ту же резервную сеть и нажмите Enter' | Out-Null
        })
        $rows.AddRange([object[]]$changed)
        Read-Host 'Оставайтесь на резервной сети. Восстановите тестовый VPN, если нужно. Нажмите Enter для проверки падения Xray' | Out-Null
    } else {
        Read-Host 'Оставайтесь на текущей сети. Нажмите Enter для проверки падения тестового Xray' | Out-Null
    }
    $testCore = Wait-TestCore $testApp.Id
    $crashed = @(Invoke-CapturePhase 'XrayCrash' {
        $current = Get-TestCore $testApp.Id
        if (-not $current -or $current.Id -ne $testCore.Id -or $testCore.HasExited) {
            throw 'Тестовый Xray уже изменился. Процесс не остановлен.'
        }
        $null = $testCore.Handle
        $testCore.Kill()
        if (-not $testCore.WaitForExit(3000)) { throw 'Не удалось подтвердить остановку тестового Xray.' }
    } -AfterTrigger:$SubscriptionRouting)
    $rows.AddRange([object[]]$crashed)
} catch {
    $errors.Add($_.Exception.Message)
    throw
} finally {
    if ($captureActive) {
        try { Invoke-Pktmon @('stop') | Out-Null }
        catch { $errors.Add($_.Exception.Message) }
    }
    if ($addedFilters.Count -gt 0) {
        try {
            $remaining = Invoke-Pktmon @('filter', 'list')
            if (Test-PktmonFiltersEmpty $remaining) {
                # The table was already cleared.
            } elseif ((Test-PktmonFiltersOwned $remaining $addedFilters.ToArray()) -and
                -not (Test-PktmonCaptureActive (Invoke-Pktmon @('status')))) {
                Invoke-Pktmon @('filter', 'remove') | Out-Null
            } else {
                $errors.Add('Не удалось подтвердить, что остались только временные фильтры проверки. Таблица Pktmon оставлена без изменений.')
            }
        } catch { $errors.Add($_.Exception.Message) }
    }
    foreach ($file in $ownedFiles) {
        if (Test-Path -LiteralPath $file) {
            try { Remove-Item -LiteralPath $file }
            catch { $errors.Add("Не удалось удалить временный захват: $file") }
        }
    }
    $lease.Dispose()

    foreach ($row in $rows) {
        if ($row.Phase -like 'Baseline*') {
            $row.Verdict = if ((Test-PhysicalBaseline $row) -and $row.Replies -gt 0) { 'BaselineConfirmed' }
                elseif ($row.Kind -eq 'Site' -and (Test-PhysicalBaseline $row)) { 'BaselinePacketsOnly' }
                else { 'BaselineUnavailable' }
        } else {
            $onPrimary = $rows | Where-Object { $_.Phase -eq 'BaselinePrimary' -and $_.Probe -eq $row.Probe } | Select-Object -First 1
            $onReserve = $rows | Where-Object { $_.Phase -eq 'BaselineReserve' -and $_.Probe -eq $row.Probe } | Select-Object -First 1
            if ($row.Phase -eq 'SubscriptionRouting') {
                $row.Verdict = Get-SiteVerdict $row $onPrimary
            } elseif ($row.Phase -eq 'XrayCrash') {
                $crashBaseline = if ($singleNetwork) { $onPrimary } else { $onReserve }
                if ($row.Kind -eq 'Site') {
                    if ($row.Attempts -eq 0) {
                        $row.Verdict = 'InconclusiveBaseline'
                    } else {
                        $row.Verdict = Get-TestVerdict $row $crashBaseline $null ($row.CaptureRead -and $row.CurlExit -notin @(2, 4, 45)) $false 1 $false
                    }
                } else {
                    $row.Verdict = Get-TestVerdict $row $crashBaseline $null $row.CaptureRead $false
                }
                if ($SubscriptionRouting -and $row.Replies -gt 0 -and $row.Verdict -eq 'NoDirectProbePackets') {
                    $row.Verdict = 'UnexpectedReplyWithoutPhysicalPackets'
                }
            } else {
                $row.Verdict = Get-TestVerdict $row $onPrimary $onReserve $row.CaptureRead $true
            }
        }
    }
    if (Test-Path -LiteralPath $reportRoot) {
        [ordered]@{
            Timestamp = (Get-Date).ToString('o')
            PktmonComponentIds = $ComponentId
            SampleSeconds = $SampleSeconds
            EthernetOnly = [bool]$EthernetOnly
            SubscriptionRouting = [bool]$SubscriptionRouting
            CrashProbesAfterExit = [bool]$SubscriptionRouting
            SitesUseIPv4 = [bool]$SubscriptionRouting
            WfpValidation = $wfpValidation
            NetworkChangeSkipped = [bool]$singleNetwork
            XrayCrashRecorded = @($rows | Where-Object { $_.Phase -eq 'XrayCrash' -and $_.Kind -eq 'Network' }).Count -eq 6
            BothScenariosRecorded = @($rows | Where-Object { $_.Phase -in @('NetworkChange', 'XrayCrash') }).Count -eq 12
            Results = @($rows.ToArray())
            Errors = @($errors.ToArray())
        } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $reportPath -Encoding UTF8
        $rows | Format-Table Phase, Probe, Attempts, Replies, Packets, Verdict -AutoSize | Out-Host
        Write-Host "Отчёт: $reportPath"
    }
    if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Warning $_ } }
    Write-RecoveryInstructions
}
