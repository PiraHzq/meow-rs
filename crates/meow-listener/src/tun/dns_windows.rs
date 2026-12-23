//! Windows DNS guard backend — native `iphlpapi` / registry, no child processes.
//!
//! 旧实现每次启停 TUN 都要启动 3~5 个 `powershell.exe` 并逐个网卡调用
//! CIM cmdlet（`Get-NetAdapter` / `Get-DnsClientServerAddress` /
//! `Set-DnsClientServerAddress`），实测 `dns-guard setup` 单独耗时
//! 11~13 秒；CIM 失效时注入还会静默失败。现在全部改为进程内 Win32 调用，
//! 整个 DNS 守卫耗时降到毫秒级：
//!
//! - 适配器枚举：`GetAdaptersAddresses`（含未连接适配器，与 `Get-NetAdapter` 对齐）
//! - 原始配置判定：注册表 `...\Services\Tcpip{,6}\Parameters\Interfaces\{guid}`
//!   的 `NameServer`（非空 = static，空/缺失 = auto/DHCP）
//! - 写入 / 清除：`iphlpapi!SetInterfaceDnsSettings`
//! - 刷新缓存：`dnsapi!DnsFlushResolverCache`

use std::ffi::{c_char, c_void, CStr};
use std::io;
use std::net::IpAddr;

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, SetInterfaceDnsSettings, DNS_INTERFACE_SETTINGS, DNS_SETTING_IPV6,
    DNS_SETTING_NAMESERVER, GAA_FLAG_INCLUDE_ALL_INTERFACES, GAA_FLAG_SKIP_ANYCAST,
    GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
use windows_sys::Win32::System::Registry::{
    RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ,
};

const IPV6_SEPARATOR: &str = "---IPV6---";

#[link(name = "dnsapi")]
unsafe extern "system" {
    /// 清空 Windows DNS 客户端缓存；返回值无实际意义，失败也不影响调用方。
    fn DnsFlushResolverCache() -> i32;
}

/// 一个网卡的稳定标识（注册表 GUID）与显示名（用于日志/诊断）。
struct AdapterInfo {
    guid: String,
    alias: String,
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn parse_guid(input: &str) -> Option<windows_sys::core::GUID> {
    let hex: String = input
        .chars()
        .filter(|ch| ch.is_ascii_hexdigit())
        .collect();
    if hex.len() != 32 {
        return None;
    }
    let byte_at = |index: usize| u8::from_str_radix(&hex[index..index + 2], 16).ok();
    Some(windows_sys::core::GUID {
        data1: u32::from_str_radix(&hex[0..8], 16).ok()?,
        data2: u16::from_str_radix(&hex[8..12], 16).ok()?,
        data3: u16::from_str_radix(&hex[12..16], 16).ok()?,
        data4: [
            byte_at(16)?,
            byte_at(18)?,
            byte_at(20)?,
            byte_at(22)?,
            byte_at(24)?,
            byte_at(26)?,
            byte_at(28)?,
            byte_at(30)?,
        ],
    })
}

/// 枚举全部网卡（含未连接适配器），返回小写 GUID 与别名。
fn enumerate_adapters() -> io::Result<Vec<AdapterInfo>> {
    let flags = GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_INCLUDE_ALL_INTERFACES;
    let mut size: u32 = 16 * 1024;
    let mut buf = vec![0u64; (size as usize).div_ceil(8)];
    let mut status = 0;
    let mut ok = false;
    for _ in 0..4 {
        status = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        if status == ERROR_BUFFER_OVERFLOW {
            buf = vec![0u64; (size as usize).div_ceil(8)];
            continue;
        }
        ok = true;
        break;
    }
    if !ok {
        return Err(io::Error::other("GetAdaptersAddresses: 缓冲区不足"));
    }
    if status == 232 {
        // ERROR_NO_DATA：当前没有任何网卡
        return Ok(Vec::new());
    }
    if status != ERROR_SUCCESS {
        return Err(io::Error::other(format!(
            "GetAdaptersAddresses 失败（Win32 错误 {status}）"
        )));
    }

    let mut adapters = Vec::new();
    let mut ptr = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    // SAFETY: `buf` 持有 GetAdaptersAddresses 写入的完整适配器链表，
    // `ptr` 沿 `Next` 遍历到空指针为止，均在本次调用栈内有效。
    unsafe {
        while !ptr.is_null() {
            let adapter = &*ptr;
            let guid = if adapter.AdapterName.is_null() {
                String::new()
            } else {
                CStr::from_ptr(adapter.AdapterName as *const c_char)
                    .to_string_lossy()
                    .trim_matches(|ch| ch == '{' || ch == '}')
                    .to_ascii_lowercase()
            };
            if !guid.is_empty() {
                let alias = if adapter.FriendlyName.is_null() {
                    String::new()
                } else {
                    let mut len = 0usize;
                    while *adapter.FriendlyName.add(len) != 0 {
                        len += 1;
                    }
                    String::from_utf16_lossy(std::slice::from_raw_parts(adapter.FriendlyName, len))
                };
                adapters.push(AdapterInfo { guid, alias });
            }
            ptr = adapter.Next;
        }
    }
    Ok(adapters)
}

/// 读取网卡在注册表中的静态 DNS 列表；返回 `None` 表示未设置静态 DNS（自动/DHCP）。
fn registry_static_servers(guid: &str, ipv6: bool) -> Option<Vec<String>> {
    let service = if ipv6 { "Tcpip6" } else { "Tcpip" };
    let subkey = wide(&format!(
        "SYSTEM\\CurrentControlSet\\Services\\{service}\\Parameters\\Interfaces\\{{{guid}}}"
    ));
    let value = wide("NameServer");
    let mut size: u32 = 0;
    // SAFETY: 子键名与值名都是有效 UTF-16 字符串；第一次调用只查询所需字节数。
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if status != ERROR_SUCCESS || size == 0 {
        return None;
    }
    let mut buf = vec![0u16; (size as usize).div_ceil(2)];
    let mut read = size;
    // SAFETY: `buf` 容量按上一次查询的字节数分配；写入不超过其容量。
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast::<c_void>(),
            &mut read,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let len = buf.iter().position(|&ch| ch == 0).unwrap_or(buf.len());
    let text = String::from_utf16_lossy(&buf[..len]);
    let servers: Vec<String> = text
        .split(|ch: char| ch == ',' || ch == ';' || ch == ' ' || ch == '\t')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect();
    (!servers.is_empty()).then_some(servers)
}

/// 写入网卡的静态 DNS；`servers` 为空串表示清除静态配置（回到 DHCP/自动）。
/// 返回 Win32 错误码，0 表示成功。
fn apply_servers(guid: &str, ipv6: bool, servers: &str) -> u32 {
    let Some(id) = parse_guid(guid) else {
        return 87; // ERROR_INVALID_PARAMETER
    };
    let name = wide(servers);
    let flags = u64::from(DNS_SETTING_NAMESERVER)
        | if ipv6 { u64::from(DNS_SETTING_IPV6) } else { 0 };
    let settings = DNS_INTERFACE_SETTINGS {
        Version: 1,
        Flags: flags,
        NameServer: name.as_ptr().cast_mut(),
        ..Default::default()
    };
    // SAFETY: `settings` 在调用期间存活，`NameServer` 指向的 UTF-16 缓冲区
    // 同样存活到调用结束；其余指针保持默认空值。
    unsafe { SetInterfaceDnsSettings(id, &settings) }
}

pub(super) fn clear_dns_cache() {
    // SAFETY: 无参数、无副作用的缓存刷新调用。
    unsafe {
        DnsFlushResolverCache();
    }
}

/// 读取全部网卡的 DNS 原始配置，生成 `guid|alias|mode|servers` 备份文本。
pub(super) fn backup() -> io::Result<String> {
    let adapters = enumerate_adapters()?;
    let mut v4 = Vec::with_capacity(adapters.len());
    let mut v6 = Vec::with_capacity(adapters.len());
    for adapter in &adapters {
        match registry_static_servers(&adapter.guid, false) {
            Some(servers) => v4.push(format!(
                "{}|{}|static|{}",
                adapter.guid,
                adapter.alias,
                servers.join(",")
            )),
            None => v4.push(format!("{}|{}|auto|", adapter.guid, adapter.alias)),
        }
        match registry_static_servers(&adapter.guid, true) {
            Some(servers) => v6.push(format!(
                "{}|{}|static|{}",
                adapter.guid,
                adapter.alias,
                servers.join(",")
            )),
            None => v6.push(format!("{}|{}|auto|", adapter.guid, adapter.alias)),
        }
    }
    Ok(format!(
        "{}\n{IPV6_SEPARATOR}\n{}",
        v4.join("\n"),
        v6.join("\n")
    ))
}

struct InstallEntry<'a> {
    line: &'a str,
    guid: &'a str,
    family: &'static str,
    loopback: &'static str,
    mode: &'a str,
    servers: &'a str,
}

fn install_entries(backup: &str) -> Vec<InstallEntry<'_>> {
    let (v4, v6) = match backup.split_once(IPV6_SEPARATOR) {
        Some((v4, v6)) => (v4, v6),
        None => (backup, ""),
    };
    let mut entries = Vec::new();
    for (family, loopback, section) in [("IPv4", "127.0.0.1", v4), ("IPv6", "::1", v6)] {
        for line in section
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            let mut parts = line.splitn(4, '|');
            let (Some(guid), Some(_alias), Some(mode), Some(servers)) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let guid = guid.trim().trim_matches(|c| c == '{' || c == '}');
            if guid.is_empty() || !matches!(mode, "static" | "auto") {
                continue;
            }
            entries.push(InstallEntry {
                line,
                guid,
                family,
                loopback,
                mode,
                servers,
            });
        }
    }
    entries
}

/// 精确等于 loopback 的既有静态配置视为用户配置：不需要写，也不认领为本次改动。
fn needs_injection(entry: &InstallEntry<'_>) -> bool {
    let servers: Vec<&str> = entry
        .servers
        .split(',')
        .map(str::trim)
        .filter(|server| !server.is_empty())
        .collect();
    !(entry.mode == "static" && servers.len() == 1 && servers[0] == entry.loopback)
}

/// 合并上一次异常退出留下的备份条目（同一 `(guid, family)` 以本次为准）。
fn merge_crash_backup(claimed: &str, previous: &str) -> String {
    let mut seen = std::collections::HashSet::new();
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for entry in install_entries(claimed)
        .into_iter()
        .chain(install_entries(previous))
    {
        let key = (entry.guid.to_ascii_lowercase(), entry.family);
        if seen.insert(key) {
            if entry.family == "IPv4" {
                v4.push(entry.line);
            } else {
                v6.push(entry.line);
            }
        }
    }
    format!("{}\n{IPV6_SEPARATOR}\n{}", v4.join("\n"), v6.join("\n"))
}

fn crash_backup_path() -> std::path::PathBuf {
    std::env::temp_dir().join("meow-rs-tun-dns-backup.txt")
}

/// 把备份中需要改写的条目全部指向 loopback，并返回只包含写入成功条目的备份。
pub(super) fn set_all(backup: &str) -> io::Result<String> {
    let entries = install_entries(backup);
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for entry in entries.iter().filter(|entry| needs_injection(entry)) {
        let code = apply_servers(entry.guid, entry.family == "IPv6", entry.loopback);
        if code == 0 {
            if entry.family == "IPv4" {
                v4.push(entry.line);
            } else {
                v6.push(entry.line);
            }
        } else {
            super::warn!(
                "tun dns-guard: SetInterfaceDnsSettings({}, {}) failed: Win32 error {code}",
                entry.guid,
                entry.family
            );
        }
    }
    let newly_claimed = format!("{}\n{IPV6_SEPARATOR}\n{}", v4.join("\n"), v6.join("\n"));

    let backup_file = crash_backup_path();
    let previous = std::fs::read_to_string(&backup_file).unwrap_or_default();
    let combined = if previous.trim().is_empty() {
        newly_claimed
    } else {
        super::warn!("tun dns-guard: recovered Windows DNS backup from a previous unclean shutdown");
        merge_crash_backup(&newly_claimed, &previous)
    };
    if !combined.trim().is_empty() && combined.trim() != IPV6_SEPARATOR {
        let _ = std::fs::write(&backup_file, &combined);
    }
    Ok(combined)
}

fn parse_loopback_only(servers: &[String], loopback: IpAddr) -> bool {
    servers.len() == 1
        && servers[0]
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip == loopback)
}

/// 按认领的备份恢复：仅当该网卡/地址族当前仍是 loopback 时写回。
pub(super) fn restore(backup: &str) -> io::Result<()> {
    let entries = install_entries(backup);
    let mut failures = Vec::new();
    for entry in &entries {
        let ipv6 = entry.family == "IPv6";
        let loopback: IpAddr = if ipv6 {
            IpAddr::from(std::net::Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::from(std::net::Ipv4Addr::LOCALHOST)
        };
        let still_loopback = registry_static_servers(entry.guid, ipv6)
            .is_some_and(|servers| parse_loopback_only(&servers, loopback));
        if !still_loopback {
            super::debug!(
                "tun dns-guard: {} DNS on {} no longer holds {}; skipping restore",
                entry.family,
                entry.guid,
                entry.loopback
            );
            continue;
        }
        let target = if entry.mode == "static" {
            let servers: Vec<&str> = entry
                .servers
                .split(',')
                .map(str::trim)
                .filter(|server| !server.is_empty())
                .collect();
            if servers.is_empty() {
                continue;
            }
            servers.join(",")
        } else {
            String::new()
        };
        tracing::info!(
            "tun dns-guard: restoring {} DNS on adapter '{}' ({}) if it still holds {}",
            entry.family,
            entry
                .line
                .split('|')
                .nth(1)
                .map(str::trim)
                .unwrap_or_default(),
            entry.guid,
            entry.loopback
        );
        let code = apply_servers(entry.guid, ipv6, &target);
        if code != 0 {
            super::warn!(
                "tun dns-guard: failed to restore {} DNS on {}: Win32 error {code}",
                entry.family,
                entry.guid
            );
            failures.push(format!("{}|{}", entry.guid, entry.family));
        }
    }
    if failures.is_empty() {
        let _ = std::fs::remove_file(crash_backup_path());
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "failed restore entries: {}",
            failures.join(";")
        )))
    }
}

/// 启动清理：恢复上次异常退出留下的崩溃备份，并把残留的纯 loopback 静态 DNS
/// 清为自动。只有存在 TUN 类适配器时才清除孤立的 loopback 项，避免误伤用户
/// 主动配置的 `127.0.0.1` / `::1` DNS。
pub(super) fn cleanup_stale() -> io::Result<Option<String>> {
    let mut restored = 0usize;
    let backup_file = crash_backup_path();
    if let Ok(previous) = std::fs::read_to_string(&backup_file) {
        let entries = install_entries(&previous);
        restored = entries.len();
        if restored > 0 {
            restore(&previous)?;
        } else {
            let _ = std::fs::remove_file(&backup_file);
        }
    }

    let adapters = enumerate_adapters()?;
    let has_tun = adapters.iter().any(|adapter| {
        let alias = adapter.alias.to_ascii_lowercase();
        alias.starts_with("vgate") || alias.contains("meow")
    });
    let mut cleared = 0usize;
    if has_tun {
        for adapter in &adapters {
            for ipv6 in [false, true] {
                let Some(servers) = registry_static_servers(&adapter.guid, ipv6) else {
                    continue;
                };
                let loopback: IpAddr = if ipv6 {
                    IpAddr::from(std::net::Ipv6Addr::LOCALHOST)
                } else {
                    IpAddr::from(std::net::Ipv4Addr::LOCALHOST)
                };
                if !parse_loopback_only(&servers, loopback) {
                    continue;
                }
                let code = apply_servers(&adapter.guid, ipv6, "");
                if code == 0 {
                    cleared += 1;
                } else {
                    super::warn!(
                        "tun dns-guard: failed to clear stale {} loopback DNS on '{}' ({guid}): Win32 error {code}",
                        if ipv6 { "IPv6" } else { "IPv4" },
                        adapter.alias,
                        guid = adapter.guid,
                    );
                }
            }
        }
    }
    if cleared > 0 {
        clear_dns_cache();
    }
    if restored == 0 && cleared == 0 {
        return Ok(None);
    }
    Ok(Some(format!(
        "已恢复 {restored} 条残留网卡 DNS，清除 {cleared} 条残留 loopback DNS"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_entries_skip_preexisting_exact_loopback() {
        let backup = format!(
            "G1|Ethernet|static|127.0.0.1\nG2|Wi-Fi|auto|\nG3|VPN|static|8.8.8.8\n{IPV6_SEPARATOR}\nG2|Wi-Fi|auto|"
        );
        let entries = install_entries(&backup);
        assert!(!entries
            .iter()
            .filter(|entry| needs_injection(entry))
            .any(|entry| entry.guid == "G1"));
        assert!(entries
            .iter()
            .any(|entry| needs_injection(entry) && entry.guid == "G2"));
        assert!(entries
            .iter()
            .any(|entry| needs_injection(entry) && entry.guid == "G3"));
    }

    #[test]
    fn crash_backup_merges_previous_entries_without_duplicates() {
        let claimed = format!("G2|Wi-Fi|auto|\n{IPV6_SEPARATOR}\n");
        let previous =
            format!("G1|Ethernet|static|8.8.8.8\nG2|Wi-Fi|static|1.1.1.1\n{IPV6_SEPARATOR}\nG1|Ethernet|auto|");
        let merged = merge_crash_backup(&claimed, &previous);
        assert!(merged.contains("G2|Wi-Fi|auto|"));
        assert!(merged.contains("G1|Ethernet|static|8.8.8.8"));
        assert!(!merged.contains("1.1.1.1"), "current claim wins for G2");
        assert!(merged.contains("G1|Ethernet|auto|"));
    }

    #[test]
    fn parses_guid_with_or_without_braces() {
        let id = parse_guid("{F655BB41-5283-4980-BB95-D8BE7B118E90}").expect("valid GUID");
        assert_eq!(id.data1, 0xF655BB41);
        assert_eq!(id.data2, 0x5283);
        assert_eq!(id.data3, 0x4980);
        assert_eq!(id.data4, [0xBB, 0x95, 0xD8, 0xBE, 0x7B, 0x11, 0x8E, 0x90]);
        let bare = parse_guid("F655BB41-5283-4980-BB95-D8BE7B118E90").expect("valid GUID");
        assert_eq!(
            (bare.data1, bare.data2, bare.data3, bare.data4),
            (id.data1, id.data2, id.data3, id.data4)
        );
        assert!(parse_guid("not-a-guid").is_none());
    }

    #[test]
    fn backup_runs_and_is_wellformed() {
        let backup = backup().expect("backup must succeed on a real Windows host");
        assert!(backup.contains(IPV6_SEPARATOR), "sections are separated");
        for line in backup.lines() {
            let line = line.trim();
            if line.is_empty() || line == IPV6_SEPARATOR {
                continue;
            }
            let parts: Vec<&str> = line.splitn(4, '|').collect();
            assert_eq!(
                parts.len(),
                4,
                "adapter line must be 'guid|alias|mode|servers': {line:?}"
            );
            assert!(
                matches!(parts[2], "static" | "auto"),
                "unexpected mode in {line:?}"
            );
        }
    }
}
