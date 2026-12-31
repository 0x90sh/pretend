//! Network adapters, addresses, routes and ports, from the same data as in `nsi.rs`.

use super::*;
use crate::net::{self as nets, Looked, SERVER};
use crate::owner::{self, Dice};
use crate::windows::nsi::{self, ETHERNET, LEASE};
use crate::windows::ports;

struct Adapter {
    name: String,
    maker: String,
    service: String,
    id: String,
    guid: String,
    index: u32,
    real: bool,
}

fn adapters(k: &Maker) -> Vec<Adapter> {
    let me = &k.m.sys.world.me;
    let of = |(i, x): (usize, crate::windows::devices::Device)| {
        let real = x.bus() == "PCI";
        let guid = if real { me.card } else { Dice(me.place as u64 ^ (60 + i as u64) << 40).uuid() };
        let desc = plug::shown(&x.desc);
        Adapter {
            name: if x.name.is_empty() { desc } else { x.name.clone() },
            maker: plug::shown(&x.maker),
            service: x.service.clone(),
            guid: format!("{{{}}}", owner::text(guid).to_uppercase()),
            index: if real { ETHERNET.index } else { 13 + i as u32 },
            id: x.id,
            real,
        }
    };
    plug::of_class(k, "Net").into_iter().enumerate().map(of).collect()
}

fn mac(k: &Maker, between: &str) -> String {
    k.m.sys.world.me.mac.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(between)
}

fn span(seconds: u64) -> String {
    format!("{:08}{:02}{:02}{:02}.000000:000", seconds / 86_400, seconds / 3600 % 24, seconds / 60 % 60, seconds % 60)
}

const FOR_EVER: &str = "99999999235959.999999:000";
fn mask(bits: u8) -> String {
    std::net::Ipv4Addr::from(u32::MAX.checked_shl(32 - bits as u32).unwrap_or(0)).to_string()
}

pub fn ping(k: &mut Maker) -> Result<bool, Why> {
    if &*k.class.name != "Win32_PingStatus" {
        return Ok(false);
    }
    let Some(name) = k.test.and_then(|t| t.must("Address")).and_then(|v| v.text()).map(|t| t.to_string()) else {
        return Err(Why::Code(no::SUPPORT));
    };
    let mut o = Object::new(k.class);
    for p in k.class.properties.iter().filter(|p| p.key) {
        if let Some(v) = k.test.and_then(|t| t.must(&p.name)) {
            o.set(&p.name, v.clone())
        }
    }
    let ip = name.parse().ok().or_else(|| match nets::resolve(k.m, &name, 1) {
        Looked::Is(ip) => Some(ip),
        _ => None,
    });
    let far = ip.and_then(|ip| nsi::answers(k.m, ip));
    k.m.event(What::Net {
        text: format!("echo request to {name}: {}", if far.is_some() { "answered" } else { "no answer" }).into(),
    });
    match (ip, far) {
        // WSAHOST_NOT_FOUND
        (None, _) => o.set("PrimaryAddressResolutionStatus", 11001),
        (Some(ip), None) => {
            o = o.with(
                row! { "PrimaryAddressResolutionStatus": 0, "ProtocolAddress": ip.to_string(), "StatusCode": 11010 },
            )
        }
        (Some(ip), Some((ms, left))) => {
            let size = o.get("BufferSize").clone();
            o = o.with(row! {
                "PrimaryAddressResolutionStatus": 0, "ProtocolAddress": ip.to_string(), "ProtocolAddressResolved": "", "StatusCode": 0, "ResponseTime": ms, "ResponseTimeToLive": left, "ReplySize": size,
                "ReplyInconsistency": false,
            })
        }
    }
    k.out.push(o);
    Ok(true)
}

pub fn all(k: &mut Maker) -> bool {
    let name = &*k.class.name.clone();
    let boot = k.m.unix() - k.m.now();
    let me = k.m.sys.world.me.clone();
    let (v4, v6) = (me.ip.to_string(), me.link_local.to_string());
    match name {
        "Win32_NetworkConnection" | "Win32_IP4PersistedRouteTable" | "Win32_ServerConnection" | "Win32_ServerSession" | "Win32_ConnectionShare" | "Win32_SessionConnection" => {}
        "Win32_NetworkAdapter" => {
            for (i, a) in adapters(k).iter().enumerate() {
                let more = if a.real {
                    row! {
                        "AdapterType": "Ethernet 802.3", "AdapterTypeId": 0, "GUID": a.guid.as_str(), "MACAddress": mac(k, ":"), "NetConnectionID": ETHERNET.name, "NetConnectionStatus": 2,
                        "NetEnabled": true, "Speed": ETHERNET.speed,
                    }
                } else {
                    vec![]
                };
                let mut row = row! {
                    "Caption": format!("[{i:08}] {}", a.name), "Description": a.name.as_str(), "Name": a.name.as_str(), "ProductName": a.name.as_str(), "DeviceID": i.to_string(), "Index": i,
                    "InterfaceIndex": a.index, "Installed": true, "Manufacturer": a.maker.as_str(), "MaxNumberControlled": 0, "PhysicalAdapter": a.real, "PNPDeviceID": a.id.as_str(),
                    "PowerManagementSupported": false, "ServiceName": a.service.as_str(), "Availability": 3, "ConfigManagerErrorCode": 0, "ConfigManagerUserConfig": false, "TimeOfLastReset": k.time(boot),
                };
                row.extend(more);
                k.add(row)
            }
        }
        "Win32_NetworkAdapterConfiguration" => {
            let since = k.m.unix() - (LEASE - nsi::left(k.m)) as u64 * 1_000_000_000;
            for (i, a) in adapters(k).iter().enumerate() {
                let more = if a.real {
                    row! {
                        "MACAddress": mac(k, ":"), "DHCPEnabled": true, "DHCPLeaseObtained": k.time(since), "DHCPLeaseExpires": k.time(since + LEASE as u64 * 1_000_000_000), "DHCPServer": SERVER.to_string(),
                        "IPAddress": vec![v4.as_str(), v6.as_str()], "IPSubnet": vec!["255.255.255.0", "64"], "DefaultIPGateway": vec![SERVER.to_string()], "GatewayCostMetric": vec![0],
                        "DNSServerSearchOrder": vec![SERVER.to_string()], "DNSHostName": &*k.m.sys.world.host, "DNSEnabledForWINSResolution": false, "DomainDNSRegistrationEnabled": false,
                        "FullDNSRegistrationEnabled": true, "IPConnectionMetric": ETHERNET.metric, "IPFilterSecurityEnabled": false, "TcpipNetbiosOptions": 0, "WINSEnableLMHostsLookup": true, "WINSScopeID": "",
                        "DatabasePath": r"%SystemRoot%\System32\drivers\etc",
                    }
                } else {
                    row! { "DHCPEnabled": a.service == "kdnic" }
                };
                let mut row = row! {
                    "Caption": format!("[{i:08}] {}", a.name), "Description": a.name.as_str(), "Index": i, "InterfaceIndex": a.index, "IPEnabled": a.real, "ServiceName": a.service.as_str(),
                    "SettingID": a.guid.as_str(),
                };
                row.extend(more);
                k.add(row)
            }
        }
        "Win32_NetworkClient" => {
            for (caption, name, text) in [
                ("LanmanWorkstation", "Microsoft Windows Network", "LanmanWorkstation"),
                ("RDPNP", "Microsoft Terminal Services", "RDPNP"),
                ("webclient", "Web Client Network", "webclient"),
            ] {
                k.add(row! { "Caption": caption, "Name": name, "Description": text, "Manufacturer": "Microsoft Corporation", "Status": "OK" })
            }
        }
        "Win32_NetworkProtocol" => {
            for (family, size) in [("TCP/IP", 16), ("TCP/IPv6", 28)] {
                for (kind, stream, raw) in [("Tcpip", true, false), ("Tcpip", false, false), ("Tcpip", false, true)] {
                    let short = match (stream, raw) {
                        (true, _) => family.to_string(),
                        (_, raw) => family.replace("TCP", if raw { "RAW" } else { "UDP" }),
                    };
                    k.add(row! {
                        "Caption": kind, "Name": format!("MSAFD Tcpip [{short}]"), "Description": format!("MSAFD Tcpip [{short}]"), "ConnectionlessService": !stream, "GuaranteesDelivery": stream,
                        "GuaranteesSequencing": stream, "MaximumAddressSize": size, "MinimumAddressSize": size, "MaximumMessageSize": if stream { 0 } else { 65_507 }, "MessageOriented": !stream,
                        "PseudoStreamOriented": false, "SupportsBroadcasting": !stream, "SupportsConnectData": false, "SupportsDisconnectData": false, "SupportsEncryption": false, "SupportsExpeditedData": stream,
                        "SupportsGracefulClosing": stream, "SupportsGuaranteedBandwidth": false, "SupportsMulticasting": !stream, "SupportsQualityofService": false, "Status": "OK",
                    })
                }
            }
        }
        "Win32_IP4RouteTable" => {
            for r in nsi::routes(&me, false) {
                let (to, mask, next) = (r.to.to_string(), mask(r.bits), r.next.to_string());
                let far = next != "0.0.0.0";
                k.add(row! {
                    "Caption": to.as_str(), "Name": to.as_str(), "Destination": to.as_str(), "Description": format!("{to} - {mask} - {next}"), "Mask": mask, "NextHop": next, "InterfaceIndex": r.card.index,
                    "Metric1": r.card.metric + if far { 0 } else { 256 }, "Metric2": -1, "Metric3": -1, "Metric4": -1, "Metric5": -1, "Protocol": if far { 3 } else { 2 }, "Type": if far { 4 } else { 3 },
                    "Information": "0.0", "Age": 40 + k.m.now() / 1_000_000_000,
                })
            }
        }
        "MSFT_NetAdapter" => {
            for a in adapters(k).iter().filter(|a| a.real) {
                k.add(row! {
                    "Name": ETHERNET.name, "InterfaceDescription": a.name.as_str(), "DriverDescription": a.name.as_str(), "InterfaceIndex": a.index, "InterfaceName": "ethernet_32769", "InterfaceGuid": a.guid.as_str(),
                    "DeviceID": a.guid.as_str(), "InstanceID": a.guid.as_str(), "DeviceName": format!(r"\Device\{}", a.guid), "PnPDeviceID": a.id.as_str(), "SystemName": &*k.m.sys.world.host,
                    "CreationClassName": "MSFT_NetAdapter", "SystemCreationClassName": "CIM_NetworkPort", "ComponentID": r"pci\ven_8086&dev_125c", "ConnectorPresent": true, "HardwareInterface": true, "Virtual": false,
                    "Hidden": false, "State": 2, "InterfaceAdminStatus": 1, "InterfaceOperationalStatus": 1, "MediaConnectState": 1, "MediaDuplexState": 2, "FullDuplex": true, "InterfaceType": 6,
                    "NdisMedium": 0, "NdisPhysicalMedium": 14, "MtuSize": ETHERNET.mtu, "ActiveMaximumTransmissionUnit": ETHERNET.mtu, "NetworkAddresses": vec![mac(k, "")], "PermanentAddress": mac(k, ""),
                    "Speed": ETHERNET.speed, "ReceiveLinkSpeed": ETHERNET.speed, "TransmitLinkSpeed": ETHERNET.speed, "NetLuid": ETHERNET.luid, "NetLuidIndex": 32769, "DriverProvider": a.maker.as_str(),
                    "DriverName": r"\SystemRoot\System32\drivers\e2fn.sys", "DriverDate": "2023-05-24", "DriverVersionString": "2.1.3.15", "DriverMajorNdisVersion": 6, "DriverMinorNdisVersion": 85,
                    "MajorDriverVersion": 2, "MinorDriverVersion": 1, "AdminLocked": false, "DeviceWakeUpEnable": false, "EndPointInterface": false, "IMFilter": false, "iSCSIInterface": false,
                    "NotUserRemovable": false, "OperationalStatusDownDefaultPortNotAuthenticated": false, "OperationalStatusDownInterfacePaused": false, "OperationalStatusDownLowPowerState": false,
                    "OperationalStatusDownMediaDisconnected": false, "PromiscuousMode": false, "WdmInterface": false, "PortNumber": 0, "VlanID": 0,
                })
            }
        }
        "MSFT_NetIPAddress" => {
            let left = span(nsi::left(k.m) as u64);
            for (ip, card, bits, lent) in [(v4.as_str(), 0, 24, true), (v6.as_str(), 0, 64, false), ("127.0.0.1", 1, 8, false), ("::1", 1, 128, false)] {
                let (wide, card) = (ip.contains(':'), if card == 0 { &ETHERNET } else { &nsi::LOOP });
                let life = if lent { left.as_str() } else { FOR_EVER };
                let shown = if wide && ip != "::1" { format!("{ip}%{}", card.index) } else { ip.to_string() };
                k.add(row! {
                    "IPAddress": shown.as_str(), "Name": shown, "IPv4Address": (!wide).then_some(ip), "IPv6Address": wide.then_some(ip), "AddressFamily": if wide { 23 } else { 2 }, "PrefixLength": bits,
                    "InterfaceAlias": card.name, "InterfaceIndex": card.index, "PrefixOrigin": if lent { 3 } else { 2 }, "SuffixOrigin": if lent { 3 } else if wide && ip != "::1" { 4 } else { 2 },
                    "AddressState": 4, "Type": 1, "Store": 1, "SkipAsSource": false, "ValidLifetime": life, "PreferredLifetime": life, "ProtocolIFType": if wide { 4097 } else { 4096 },
                    "CreationClassName": "", "SystemCreationClassName": "", "SystemName": "",
                })
            }
        }
        "MSFT_NetIPInterface" => {
            for (card, wide) in [(&ETHERNET, false), (&ETHERNET, true), (&nsi::LOOP, false), (&nsi::LOOP, true)] {
                let real = card.index == ETHERNET.index;
                k.add(row! {
                    "Name": format!("{}:{}", card.index, wide as u32), "InterfaceAlias": card.name, "InterfaceIndex": card.index, "AddressFamily": if wide { 23 } else { 2 }, "ConnectionState": 1, "Dhcp": (real && !wide) as u32,
                    "InterfaceMetric": card.metric, "AutomaticMetric": 1, "NlMtu": card.mtu, "CompartmentId": 1, "Store": 1, "Forwarding": 0, "Advertising": 0, "WeakHostReceive": 0, "WeakHostSend": 0,
                    "BaseReachableTime": 30_000, "RetransmitTime": 1000, "DadTransmits": if real { 3 - 2 * wide as u32 } else { 0 }, "DadRetransmitTime": 1000, "CreationClassName": "", "SystemCreationClassName": "",
                    "SystemName": "", "DeviceID": "",
                })
            }
        }
        "MSFT_NetRoute" => {
            for r in [false, true].into_iter().flat_map(|wide| nsi::routes(&me, wide)) {
                let far = !r.next.is_unspecified();
                k.add(row! {
                    "InstanceID": format!("{}/{} {} {}", r.to, r.bits, r.next, r.card.index), "DestinationPrefix": format!("{}/{}", r.to, r.bits), "NextHop": r.next.to_string(), "InterfaceAlias": r.card.name,
                    "InterfaceIndex": r.card.index, "InterfaceMetric": r.card.metric, "RouteMetric": if far { 0 } else { 256 }, "AddressFamily": if r.to.is_ipv6() { 23 } else { 2 }, "Protocol": if far { 3 } else { 2 },
                    "Publish": 0, "State": 1, "Store": 1, "CompartmentId": 1, "ValidLifetime": FOR_EVER, "PreferredLifetime": FOR_EVER,
                })
            }
        }
        "MSFT_NetTCPConnection" | "MSFT_NetUDPEndpoint" => {
            let stream = name == "MSFT_NetTCPConnection";
            for (ip, port, pid) in ports::of_system(k.w, k.m, stream) {
                let any = if ip.is_ipv6() { "::" } else { "0.0.0.0" };
                let mut row = row! {
                    "InstanceID": format!("{ip}++{port}++{any}++0"), "LocalAddress": ip.to_string(), "LocalPort": port, "OwningProcess": pid, "CreationTime": k.time(boot + 4_100_000_000 + pid as u64 * 913_100),
                };
                if stream {
                    row.extend(row! { "RemoteAddress": any, "RemotePort": 0, "State": 2, "AppliedSetting": 0, "OffloadState": 0 })
                }
                k.add(row)
            }
            k.w.partial(k.m, "WMI reports only the ports of services, not those of the running program")
        }
        "MSFT_NetNeighbor" => {
            let router: Vec<String> = me.router.iter().map(|b| format!("{b:02X}")).collect();
            for (ip, far, state) in [(SERVER.to_string(), router.join("-"), 5), ("224.0.0.22".into(), "01-00-5E-00-00-16".into(), 6), ("224.0.0.251".into(), "01-00-5E-00-00-FB".into(), 6)] {
                k.add(row! {
                    "Name": ip.as_str(), "IPAddress": ip.as_str(), "LinkLayerAddress": far, "State": state, "Store": 1, "AddressFamily": 2, "InterfaceAlias": ETHERNET.name, "InterfaceIndex": ETHERNET.index,
                    "CreationClassName": "", "SystemCreationClassName": "", "SystemName": "",
                })
            }
        }
        "MSFT_NetConnectionProfile" => k.add(row! {
            "InstanceID": adapters(k).iter().find(|a| a.real).map(|a| a.guid.clone()), "Name": "Network", "InterfaceAlias": ETHERNET.name, "InterfaceIndex": ETHERNET.index, "IPv4Connectivity": if k.m.sys.world.net.internet() { 4 } else { 3 },
            "IPv6Connectivity": 1, "NetworkCategory": 1, "DomainAuthenticationKind": 0,
        }),
        "MSFT_DNSClientServerAddress" => {
            for (card, wide) in [(&ETHERNET, false), (&ETHERNET, true), (&nsi::LOOP, false), (&nsi::LOOP, true)] {
                let list = if card.index == ETHERNET.index && !wide { vec![SERVER.to_string()] } else { vec![] };
                k.add(row! {
                    "Name": format!("{}:{}", card.index, wide as u32), "InterfaceAlias": card.name, "InterfaceIndex": card.index, "AddressFamily": if wide { 23 } else { 2 }, "ServerAddresses": list,
                    "CreationClassName": "", "SystemCreationClassName": "", "SystemName": "",
                })
            }
        }
        "MSFT_NetFirewallProfile" => {
            for name in ["Domain", "Private", "Public"] {
                k.add(row! {
                    "Name": name, "InstanceID": format!("MSFT|FW|FirewallProfile|{name}"), "Enabled": 1, "DefaultInboundAction": 0, "DefaultOutboundAction": 0, "AllowInboundRules": 2,
                    "AllowLocalFirewallRules": 2, "AllowLocalIPsecRules": 2, "AllowUnicastResponseToMulticast": 2, "AllowUserApps": 2, "AllowUserPorts": 2, "EnableStealthModeForIPsec": 2, "NotifyOnListen": 1,
                    "LogFileName": r"%systemroot%\system32\LogFiles\Firewall\pfirewall.log", "LogMaxSizeKilobytes": 4096, "LogAllowed": 0, "LogBlocked": 0, "LogIgnored": 2,
                    "DisabledInterfaceAliases": vec!["NotConfigured"],
                })
            }
        }
        _ => return false,
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn spans() {
        assert_eq!((mask(0), mask(24), mask(32)), ("0.0.0.0".into(), "255.255.255.0".into(), "255.255.255.255".into()));
        assert_eq!(span(86_400 + 3661), "00000001010101.000000:000");
    }
}
