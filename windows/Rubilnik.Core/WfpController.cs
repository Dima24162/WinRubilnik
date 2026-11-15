using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Rubilnik.Core;

public sealed record WfpFilterSpec(
    string Name,
    bool IsIPv6,
    bool Permit,
    byte Weight,
    CidrBlock RemoteCidr,
    ulong? LocalInterfaceLuid);

public sealed class WfpController : IDisposable
{
    public static readonly WfpController Shared = new();

    public static readonly Guid RubilnikProviderGuid = new("d7b41c8e-9c2a-4c3e-9a40-62a512a0f101");
    public static readonly Guid RubilnikSubLayerGuid = new("d7b41c8e-9c2a-4c3e-9a40-62a512a0f102");

    private static readonly Guid FwpmLayerAleAuthConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid FwpmLayerAleAuthConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    private static readonly Guid FwpmConditionIpRemoteAddress = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    private static readonly Guid FwpmConditionIpLocalInterface = new("4cd62a49-59c3-4969-b7f3-bda5d32890a4");

    private const uint RpcCAuthnDefault = 0xFFFFFFFF;
    private const uint FwpmSessionFlagDynamic = 0x00000001;
    private const uint FwpActionBlock = 0x00001001;
    private const uint FwpActionPermit = 0x00001002;
    private const int FwpMatchEqual = 0;

    private const int FwpDataTypeUint8 = 1;
    private const int FwpDataTypeUint64 = 4;
    private const int FwpDataTypeV4AddrMask = 0x100;
    private const int FwpDataTypeV6AddrMask = 0x101;
    private const uint FwpEAlreadyExists = 0x80320009;

    private readonly object _gate = new();
    private IntPtr _engineHandle;
    private readonly List<ulong> _installedFilterIds = [];

    public int InstalledRuleCount
    {
        get
        {
            lock (_gate) return _installedFilterIds.Count;
        }
    }

    public FirewallAttachMode AttachMode
    {
        get
        {
            lock (_gate) return _engineHandle != IntPtr.Zero && _installedFilterIds.Count > 0 ? FirewallAttachMode.WfpDynamic : FirewallAttachMode.None;
        }
    }

    /// Pure rule-plan generator shared with unit tests (verifies allowlist > tunnel > block precedence).
    public static List<WfpFilterSpec> BuildFilterPlan(
        IEnumerable<string> targetCidrsOrIps,
        IEnumerable<string> vpnEndpoints,
        IEnumerable<ulong> tunnelLuids)
    {
        var specs = new List<WfpFilterSpec>();
        var parsedTargets = ParseCidrs(targetCidrsOrIps);
        var parsedVpn = ParseCidrs(vpnEndpoints);
        var luids = tunnelLuids.Distinct().ToList();

        // 1. Highest priority: VPN server IPs (allow reconnect when AI ranges overlap Cloudflare/tunnel).
        foreach (var vpn in parsedVpn)
        {
            specs.Add(new WfpFilterSpec("Rubilnik Allow VPN Endpoint", !vpn.IsIPv4, Permit: true, Weight: 15, vpn, LocalInterfaceLuid: null));
        }

        // 2. Medium priority: allow AI traffic only when exiting through an active VPN tunnel interface.
        foreach (var luid in luids)
        {
            foreach (var target in parsedTargets)
            {
                specs.Add(new WfpFilterSpec("Rubilnik Allow Tunnel AI", !target.IsIPv4, Permit: true, Weight: 10, target, LocalInterfaceLuid: luid));
            }
        }

        // 3. Lowest priority in Rubilnik sublayer: block direct AI egress on all non-tunnel interfaces.
        foreach (var target in parsedTargets)
        {
            specs.Add(new WfpFilterSpec("Rubilnik Block Direct AI", !target.IsIPv4, Permit: false, Weight: 1, target, LocalInterfaceLuid: null));
        }

        return specs;
    }

    private static List<CidrBlock> ParseCidrs(IEnumerable<string> items)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<CidrBlock>();
        foreach (var raw in items)
        {
            var trimmed = raw.Trim();
            if (!seen.Add(trimmed)) continue;
            if (CidrBlock.TryParse(trimmed, out var block))
                list.Add(block);
        }
        return list;
    }

    public (bool Success, string? Error) ApplyRules(
        IEnumerable<string> targetCidrsOrIps,
        IEnumerable<string> vpnEndpoints,
        IEnumerable<ulong> tunnelLuids)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "WFP is only available on Windows");

        var plan = BuildFilterPlan(targetCidrsOrIps, vpnEndpoints, tunnelLuids);

        lock (_gate)
        {
            CloseEngineLocked();

            var allocations = new List<IntPtr>();
            try
            {
                var session = new FWPM_SESSION0
                {
                    DisplayData = AllocDisplayData("Rubilnik Session", "Dynamic AI VPN kill switch session", allocations),
                    Flags = FwpmSessionFlagDynamic
                };

                var status = FwpmEngineOpen0(null, RpcCAuthnDefault, IntPtr.Zero, ref session, out var engine);
                if (status != 0 || engine == IntPtr.Zero)
                    return (false, $"FwpmEngineOpen0 failed (0x{status:X8})");

                _engineHandle = engine;

                status = FwpmTransactionBegin0(engine, 0);
                if (status != 0)
                {
                    CloseEngineLocked();
                    return (false, $"FwpmTransactionBegin0 failed (0x{status:X8})");
                }

                try
                {
                    var provider = new FWPM_PROVIDER0
                    {
                        ProviderKey = RubilnikProviderGuid,
                        DisplayData = AllocDisplayData("Rubilnik Provider", "PleaseForbes Rubilnik WFP Provider", allocations),
                        Flags = 0
                    };
                    var pStat = FwpmProviderAdd0(engine, ref provider, IntPtr.Zero);
                    if (pStat != 0 && pStat != FwpEAlreadyExists)
                        throw new InvalidOperationException($"FwpmProviderAdd0 failed (0x{pStat:X8})");

                    var providerKeyPtr = AllocStruct(RubilnikProviderGuid, allocations);
                    var subLayer = new FWPM_SUBLAYER0
                    {
                        SubLayerKey = RubilnikSubLayerGuid,
                        DisplayData = AllocDisplayData("Rubilnik Kill Switch", "Allows AI traffic only via VPN", allocations),
                        Flags = 0,
                        ProviderKey = providerKeyPtr,
                        Weight = 0x7FFF
                    };
                    var sStat = FwpmSubLayerAdd0(engine, ref subLayer, IntPtr.Zero);
                    if (sStat != 0 && sStat != FwpEAlreadyExists)
                        throw new InvalidOperationException($"FwpmSubLayerAdd0 failed (0x{sStat:X8})");

                    foreach (var spec in plan)
                    {
                        var id = AddFilter(engine, spec, providerKeyPtr, allocations);
                        _installedFilterIds.Add(id);
                    }

                    status = FwpmTransactionCommit0(engine);
                    if (status != 0)
                        throw new InvalidOperationException($"FwpmTransactionCommit0 failed (0x{status:X8})");

                    return (true, null);
                }
                catch (Exception ex)
                {
                    _ = FwpmTransactionAbort0(engine);
                    CloseEngineLocked();
                    return (false, ex.Message);
                }
            }
            finally
            {
                foreach (var ptr in allocations)
                    Marshal.FreeHGlobal(ptr);
            }
        }
    }

    public void ClearRules()
    {
        lock (_gate)
        {
            CloseEngineLocked();
        }
    }

    private void CloseEngineLocked()
    {
        if (_engineHandle != IntPtr.Zero)
        {
            foreach (var id in _installedFilterIds)
                _ = FwpmFilterDeleteById0(_engineHandle, id);
            _installedFilterIds.Clear();
            var subLayerKey = RubilnikSubLayerGuid;
            _ = FwpmSubLayerDeleteByKey0(_engineHandle, ref subLayerKey);
            _ = FwpmEngineClose0(_engineHandle);
            _engineHandle = IntPtr.Zero;
        }
    }

    private static ulong AddFilter(IntPtr engine, WfpFilterSpec spec, IntPtr providerKeyPtr, List<IntPtr> allocations)
    {
        var conds = new List<FWPM_FILTER_CONDITION0>();

        if (spec.IsIPv6)
        {
            var addrBytes = spec.RemoteCidr.Network.GetAddressBytes();
            var v6 = new FWP_V6_ADDR_AND_MASK(addrBytes, spec.RemoteCidr.PrefixLength);
            var v6Ptr = AllocStruct(v6, allocations);
            conds.Add(new FWPM_FILTER_CONDITION0
            {
                FieldKey = FwpmConditionIpRemoteAddress,
                MatchType = FwpMatchEqual,
                ConditionValue = new FWP_VALUE0 { Type = FwpDataTypeV6AddrMask, Value = v6Ptr }
            });
        }
        else
        {
            var v4 = new FWP_V4_ADDR_AND_MASK
            {
                Addr = spec.RemoteCidr.ToIPv4HostOrder(),
                Mask = spec.RemoteCidr.ToIPv4MaskHostOrder()
            };
            var v4Ptr = AllocStruct(v4, allocations);
            conds.Add(new FWPM_FILTER_CONDITION0
            {
                FieldKey = FwpmConditionIpRemoteAddress,
                MatchType = FwpMatchEqual,
                ConditionValue = new FWP_VALUE0 { Type = FwpDataTypeV4AddrMask, Value = v4Ptr }
            });
        }

        if (spec.LocalInterfaceLuid is { } luid)
        {
            var luidPtr = AllocStruct(luid, allocations);
            conds.Add(new FWPM_FILTER_CONDITION0
            {
                FieldKey = FwpmConditionIpLocalInterface,
                MatchType = FwpMatchEqual,
                ConditionValue = new FWP_VALUE0 { Type = FwpDataTypeUint64, Value = luidPtr }
            });
        }

        var condArrayPtr = AllocArray(conds.ToArray(), allocations);
        var filter = new FWPM_FILTER0
        {
            FilterKey = Guid.NewGuid(),
            DisplayData = AllocDisplayData(spec.Name, spec.RemoteCidr.Network.ToString(), allocations),
            Flags = 0,
            ProviderKey = providerKeyPtr,
            LayerKey = spec.IsIPv6 ? FwpmLayerAleAuthConnectV6 : FwpmLayerAleAuthConnectV4,
            SubLayerKey = RubilnikSubLayerGuid,
            Weight = new FWP_VALUE0 { Type = FwpDataTypeUint8, Value = (IntPtr)spec.Weight },
            NumFilterConditions = (uint)conds.Count,
            FilterCondition = condArrayPtr,
            Action = new FWPM_ACTION0 { Type = spec.Permit ? FwpActionPermit : FwpActionBlock }
        };

        var stat = FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out var id);
        if (stat != 0)
            throw new InvalidOperationException($"FwpmFilterAdd0({spec.Name}) failed (0x{stat:X8})");
        return id;
    }

    private static FWPM_DISPLAY_DATA0 AllocDisplayData(string name, string description, List<IntPtr> allocations)
    {
        var namePtr = Marshal.StringToHGlobalUni(name);
        var descPtr = Marshal.StringToHGlobalUni(description);
        allocations.Add(namePtr);
        allocations.Add(descPtr);
        return new FWPM_DISPLAY_DATA0 { Name = namePtr, Description = descPtr };
    }

    private static IntPtr AllocStruct<T>(T value, List<IntPtr> allocations) where T : struct
    {
        var ptr = Marshal.AllocHGlobal(Marshal.SizeOf<T>());
        allocations.Add(ptr);
        Marshal.StructureToPtr(value, ptr, false);
        return ptr;
    }

    private static IntPtr AllocArray<T>(T[] items, List<IntPtr> allocations) where T : struct
    {
        var size = Marshal.SizeOf<T>();
        var ptr = Marshal.AllocHGlobal(size * items.Length);
        allocations.Add(ptr);
        for (int i = 0; i < items.Length; i++)
            Marshal.StructureToPtr(items[i], IntPtr.Add(ptr, i * size), false);
        return ptr;
    }

    public void Dispose() => ClearRules();

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_DISPLAY_DATA0
    {
        public IntPtr Name;
        public IntPtr Description;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWP_BYTE_BLOB
    {
        public uint Size;
        public IntPtr Data;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_SESSION0
    {
        public Guid SessionKey;
        public FWPM_DISPLAY_DATA0 DisplayData;
        public uint Flags;
        public uint TxnWaitTimeoutInMSec;
        public uint ProcessId;
        public IntPtr Sid;
        public IntPtr Username;
        [MarshalAs(UnmanagedType.Bool)]
        public bool KernelMode;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_PROVIDER0
    {
        public Guid ProviderKey;
        public FWPM_DISPLAY_DATA0 DisplayData;
        public uint Flags;
        public FWP_BYTE_BLOB ProviderData;
        public IntPtr ServiceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_SUBLAYER0
    {
        public Guid SubLayerKey;
        public FWPM_DISPLAY_DATA0 DisplayData;
        public ushort Flags;
        public IntPtr ProviderKey;
        public FWP_BYTE_BLOB ProviderData;
        public ushort Weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWP_VALUE0
    {
        public int Type;
        public IntPtr Value;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_FILTER_CONDITION0
    {
        public Guid FieldKey;
        public int MatchType;
        public FWP_VALUE0 ConditionValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_ACTION0
    {
        public uint Type;
        public Guid FilterType;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_FILTER0
    {
        public Guid FilterKey;
        public FWPM_DISPLAY_DATA0 DisplayData;
        public uint Flags;
        public IntPtr ProviderKey;
        public FWP_BYTE_BLOB ProviderData;
        public Guid LayerKey;
        public Guid SubLayerKey;
        public FWP_VALUE0 Weight;
        public uint NumFilterConditions;
        public IntPtr FilterCondition;
        public FWPM_ACTION0 Action;
        public Guid ProviderContextKey;
        public IntPtr Reserved;
        public ulong FilterId;
        public FWP_VALUE0 EffectiveWeight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWP_V4_ADDR_AND_MASK
    {
        public uint Addr;
        public uint Mask;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct FWP_V6_ADDR_AND_MASK
    {
        public fixed byte Addr[16];
        public byte PrefixLength;

        public FWP_V6_ADDR_AND_MASK(byte[] bytes, byte prefixLength)
        {
            for (int i = 0; i < 16 && i < bytes.Length; i++)
                Addr[i] = bytes[i];
            PrefixLength = prefixLength;
        }
    }

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmEngineOpen0(
        string? serverName,
        uint authnService,
        IntPtr authIdentity,
        ref FWPM_SESSION0 session,
        out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmProviderAdd0(IntPtr engineHandle, ref FWPM_PROVIDER0 provider, IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FWPM_SUBLAYER0 subLayer, IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FWPM_FILTER0 filter, IntPtr sd, out ulong id);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);
}
