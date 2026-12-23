//! OS DNS resolver configuration for the TUN inbound.
//!
//! When `dns-hijack` is active, the OS resolver must be pointed at a
//! DNS server that returns fake IPs.  On macOS/Linux this is an address
//! the fake-IP pool reserves ([`GuardAddrs`]; `198.18.0.2` by default) —
//! queries enter the TUN device and are answered by `dns-hijack`.  On
//! Windows a local DNS server
//! (`tun/local_dns.rs`) is bound to `127.0.0.1:53` and `[::1]:53`, and
//! the system DNS is set to those loopback addresses.
//!
//! `DnsGuard` backs up the current resolver configuration at startup,
//! installs the DNS server addresses on all active adapters, and
//! restores the original configuration on drop.
//!
//! Individual failures are logged and skipped: a DNS configuration error
//! does not abort the TUN listener startup, and a recovery failure is
//! similarly non-fatal.

use std::net::{IpAddr, Ipv4Addr};
use tracing::{debug, warn};

/// Where the guard points the OS resolver on macOS/Linux, and every
/// address a run may have pointed it at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct GuardAddrs {
    /// The resolver address to install.
    pub(super) dns: IpAddr,
    /// The fake-IP pool's two reserved hosts. An unclean shutdown leaves
    /// one of them as the active DNS — the gateway before the device took
    /// it by default — and neither may ever be backed up as the user's.
    pub(super) own: [IpAddr; 2],
}

impl GuardAddrs {
    /// The fake-IP pool never hands out its range's first four addresses:
    /// network, gateway and the two above. The resolver gets the gateway,
    /// or the address above it when the device owns the gateway (its
    /// default address): a query to the device's own address is local and
    /// never enters the TUN.
    pub(super) fn new(gateway: Ipv4Addr, device: Ipv4Addr) -> Self {
        let spare = Ipv4Addr::from(u32::from(gateway).wrapping_add(1));
        let dns = if device == gateway { spare } else { gateway };
        Self {
            dns: dns.into(),
            own: [gateway.into(), spare.into()],
        }
    }
}

/// 清理上次异常退出残留的 Windows 系统 DNS（恢复崩溃备份并清除纯 loopback 静态项）。
///
/// 供宿主在启动（TUN 可能尚未启用）时调用；非 Windows 平台为无操作。
pub fn cleanup_stale_windows_dns() -> std::io::Result<Option<String>> {
    #[cfg(target_os = "windows")]
    {
        windows::cleanup_stale()
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(None)
    }
}

/// RAII guard that restores original DNS settings on drop.
///
/// When created, it saves the current OS DNS state and replaces it with
/// the loopback DNS addresses on all active network interfaces. On drop,
/// the original configuration is restored. Failed operations are logged
/// at `warn!` level rather than panicking.
pub(super) struct DnsGuard {
    #[cfg(target_os = "windows")]
    backup: String,
    #[cfg(target_os = "macos")]
    dns_addr: IpAddr,
    #[cfg(target_os = "macos")]
    backup: Vec<(String, Vec<IpAddr>)>,
    #[cfg(target_os = "linux")]
    backup: Option<linux::ResolvConfBackup>,
}

impl DnsGuard {
    /// Save current DNS settings and set all interfaces to `addrs.dns`.
    /// Returns `None` on platforms without a supported backend, or when
    /// the backup fails.
    ///
    /// On Windows `addrs` is ignored — the system DNS is always set
    /// to `127.0.0.1` (IPv4) and `::1` (IPv6) so queries reach the
    /// local DNS server (`tun/local_dns.rs`).
    pub(super) fn setup(addrs: GuardAddrs) -> Option<Self> {
        #[cfg(target_os = "windows")]
        {
            let _ = (addrs.dns, addrs.own);
            // 先清理上次异常退出留下的 loopback DNS 与崩溃备份，避免把残留
            // 误当成用户静态配置而跳过注入 / 恢复。
            if let Err(e) = windows::cleanup_stale() {
                warn!("tun dns-guard: stale DNS cleanup before setup failed: {e}");
            }
            match windows::backup() {
                Ok(backup) => {
                    meow_dns::set_tun_dns_guard_exclusions(vec![
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                    ]);
                    let claimed = match windows::set_all(&backup) {
                        Ok(claimed) => claimed,
                        Err(e) => {
                            meow_dns::set_tun_dns_guard_exclusions(Vec::new());
                            warn!("tun dns-guard: failed to set DNS: {e}");
                            return None;
                        }
                    };
                    windows::clear_dns_cache();
                    debug!("tun dns-guard: DNS set to 127.0.0.1 / ::1 (loopback)");
                    Some(Self { backup: claimed })
                }
                Err(e) => {
                    warn!("tun dns-guard: failed to back up DNS settings: {e}");
                    None
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let dns_addr = addrs.dns;
            match macos::backup(&addrs.own) {
                Ok(backup) => {
                    meow_dns::set_tun_dns_guard_exclusions(addrs.own.to_vec());
                    let claimed = macos::set_all(dns_addr, &backup);
                    debug!(
                        "tun dns-guard: DNS set to {dns_addr} on {} of {} network services",
                        claimed.len(),
                        backup.len()
                    );
                    Some(Self {
                        dns_addr,
                        backup: claimed,
                    })
                }
                Err(e) => {
                    warn!("tun dns-guard: failed to back up DNS settings: {e}");
                    None
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            let dns_addr = addrs.dns;
            meow_dns::set_tun_dns_guard_exclusions(addrs.own.to_vec());
            match linux::backup_and_set(dns_addr) {
                Ok(backup) => {
                    debug!("tun dns-guard: DNS set to {dns_addr} in /etc/resolv.conf");
                    Some(Self {
                        backup: Some(backup),
                    })
                }
                Err(e) => {
                    meow_dns::set_tun_dns_guard_exclusions(Vec::new());
                    warn!("tun dns-guard: failed to configure DNS: {e}");
                    None
                }
            }
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            let _ = (addrs.dns, addrs.own);
            debug!("tun dns-guard: no DNS backend for this platform; skipping");
            None
        }
    }
}

// Restore runs synchronously in Drop — deliberately. `Tunnel::stop_tun`
// awaits the aborted task, so a config-reload disable→enable cannot start a
// new backup until this restore has finished; offloading to another thread
// would open that race, and the process-exit path must block anyway or the
// restore is lost.
impl Drop for DnsGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        {
            let backup_len = self.backup.len();
            if let Err(e) = windows::restore(&self.backup) {
                warn!(
                    "tun dns-guard: failed to restore DNS settings (backup {} bytes): {e}",
                    backup_len
                );
            } else {
                tracing::info!(
                    "tun dns-guard: DNS settings restored (backup {} bytes)",
                    backup_len
                );
            }
            windows::clear_dns_cache();
            meow_dns::set_tun_dns_guard_exclusions(Vec::new());
        }
        #[cfg(target_os = "macos")]
        {
            if let Err(e) = macos::restore(self.dns_addr, &self.backup) {
                warn!("tun dns-guard: failed to restore DNS settings: {e}");
            } else {
                debug!("tun dns-guard: DNS settings restored");
            }
            meow_dns::set_tun_dns_guard_exclusions(Vec::new());
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(backup) = self.backup.take() {
                if let Err(e) = linux::restore(&backup) {
                    warn!("tun dns-guard: failed to restore /etc/resolv.conf: {e}");
                } else {
                    debug!("tun dns-guard: /etc/resolv.conf restored");
                }
            }
            meow_dns::set_tun_dns_guard_exclusions(Vec::new());
        }
    }
}

// ---------------------------------------------------------------------------
// Windows backend — local DNS server on loopback
//
// Sets IPv4 DNS to 127.0.0.1 and IPv6 DNS to ::1 on all adapters.
// A local DNS server (tun/local_dns.rs) bound to these addresses
// answers queries using the same DnsServer::handle_query pipeline as
// the TUN dns-hijack path, returning fake IPs.
//
// This avoids all the problems with previous approaches:
// - No need to clear IPv6 DNS (WSL/Docker re-inject fec0:0:0:ffff::*)
// - No firewall rules (which didn't actually block the queries)
// - No ::1 loopback redirect without a listener (caused ECONNRESET)
// - Both IPv4 and IPv6 queries are handled directly
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
#[path = "dns_windows.rs"]
mod windows;

// ---------------------------------------------------------------------------
// macOS backend — networksetup
//
// Only services that were snapshotted are ever changed: `set_all` and
// `restore` both iterate the backup, so a service whose
// `-getdnsservers` failed (or that appeared after the snapshot) is left
// untouched rather than pointed at the fake-IP range with nothing to
// restore it from.
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
mod macos {
    use super::networksetup;
    use std::io;
    use std::net::IpAddr;
    use std::process::Command;

    pub(super) fn backup(own: &[IpAddr]) -> io::Result<Vec<(String, Vec<IpAddr>)>> {
        let services = list_services()?;
        let mut result = Vec::with_capacity(services.len());
        for svc in services {
            match get_dns(&svc, own) {
                Ok(servers) => {
                    super::debug!("tun dns-guard: '{svc}' DNS before setup: {servers:?}");
                    result.push((svc, servers));
                }
                Err(e) => super::warn!(
                    "tun dns-guard: failed to get DNS for '{svc}', leaving it untouched: {e}"
                ),
            }
        }
        Ok(result)
    }

    pub(super) fn set_all(
        dns_addr: IpAddr,
        saved: &[(String, Vec<IpAddr>)],
    ) -> Vec<(String, Vec<IpAddr>)> {
        let mut claimed = Vec::with_capacity(saved.len());
        for (svc, servers) in saved {
            match set_dns(svc, std::slice::from_ref(&dns_addr)) {
                Ok(()) => claimed.push((svc.clone(), servers.clone())),
                Err(e) => super::warn!("tun dns-guard: failed to set DNS on '{svc}': {e}"),
            }
        }
        claimed
    }

    pub(super) fn restore(dns_addr: IpAddr, saved: &[(String, Vec<IpAddr>)]) -> io::Result<()> {
        let mut failed = 0usize;
        for (svc, servers) in saved {
            // Compare-and-restore: only overwrite if the service still holds
            // meow's injected address so user edits made while running are
            // never clobbered.
            match get_dns(svc, &[]) {
                Ok(current) if !networksetup::still_holds_injected(&current, dns_addr) => {
                    super::debug!(
                        "tun dns-guard: '{svc}' DNS changed externally ({current:?}); skipping restore"
                    );
                    continue;
                }
                Ok(_) => {}
                Err(e) => {
                    super::warn!(
                        "tun dns-guard: failed to verify current DNS on '{svc}' before restore: {e}"
                    );
                    failed += 1;
                    continue;
                }
            }
            if let Err(e) = set_dns(svc, servers) {
                super::warn!("tun dns-guard: failed to restore DNS on '{svc}': {e}");
                failed += 1;
            }
        }
        summarize(failed, saved.len())
    }

    fn summarize(failed: usize, total: usize) -> io::Result<()> {
        if failed == 0 {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "{failed} of {total} network services failed"
            )))
        }
    }

    fn list_services() -> io::Result<Vec<String>> {
        let stdout = run(&["-listallnetworkservices"])?;
        Ok(networksetup::parse_services(&stdout))
    }

    fn get_dns(service: &str, own: &[IpAddr]) -> io::Result<Vec<IpAddr>> {
        let stdout = run(&["-getdnsservers", service])?;
        Ok(networksetup::saved_dns_servers(&stdout, own))
    }

    fn set_dns(service: &str, servers: &[IpAddr]) -> io::Result<()> {
        let addrs = networksetup::dns_server_args(servers);
        let mut args = vec!["-setdnsservers", service];
        args.extend(addrs.iter().map(String::as_str));
        run(&args)?;
        Ok(())
    }

    /// Run `networksetup` and return its stdout; a non-zero exit is an
    /// error carrying networksetup's diagnostic (see `check_exit`).
    fn run(args: &[&str]) -> io::Result<String> {
        let output = Command::new("networksetup").args(args).output()?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        networksetup::check_exit(
            args.first().copied().unwrap_or_default(),
            output.status.code(),
            &stdout,
            &String::from_utf8_lossy(&output.stderr),
        )?;
        Ok(stdout)
    }
}

// ---------------------------------------------------------------------------
// networksetup output handling for the macOS backend.
//
// Pure functions, also compiled under `cfg(test)` on every platform so the
// Linux and Windows CI legs run their tests — the backend itself only
// builds on macOS. Measured `networksetup` behaviour (macOS 26, #695):
//
// - `-getdnsservers <svc>` with no manual servers: exit 0,
//   "There aren't any DNS Servers set on <svc>." — the service name, not
//   the "this device" wording an exact-match check once assumed.
// - Every failure exits 4 and prints its diagnostic on *stdout* (stderr
//   stays empty): "<svc> is not a recognized network service." /
//   "<arg> is not a valid IP address. No changes were saved...", then
//   "** Error: The parameters were not valid.".
// - `-setdnsservers` is all-or-nothing (one bad address saves nothing),
//   rejects scoped IPv6 (`fe80::1%en0`), and succeeds with exit 0 and no
//   output; the `Empty` keyword clears the manual list (DHCP/automatic).
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "macos", test))]
mod networksetup {
    use std::io;
    use std::net::IpAddr;

    /// `-setdnsservers` keyword that clears a service's manual DNS list.
    const EMPTY: &str = "Empty";

    /// Classify one `networksetup` run. Exit 0 is success; any other exit
    /// — or death by signal (`code == None`) — is an error carrying the
    /// diagnostic, which networksetup prints on stdout (stderr is appended
    /// in case that ever changes), folded onto one line for the log.
    pub(super) fn check_exit(
        subcmd: &str,
        code: Option<i32>,
        stdout: &str,
        stderr: &str,
    ) -> io::Result<()> {
        if code == Some(0) {
            return Ok(());
        }
        let status = code.map_or_else(
            || "terminated by a signal".to_owned(),
            |c| format!("exit status {c}"),
        );
        let lines: Vec<&str> = stdout
            .lines()
            .chain(stderr.lines())
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let detail = if lines.is_empty() {
            "no output".to_owned()
        } else {
            lines.join(" ")
        };
        Err(io::Error::other(format!(
            "networksetup {subcmd} failed ({status}): {detail}"
        )))
    }

    /// Enabled network services from `-listallnetworkservices` stdout.
    /// Line 1 is the "An asterisk (*) denotes that a network service is
    /// disabled." legend; disabled services carry a leading `*`.
    pub(super) fn parse_services(stdout: &str) -> Vec<String> {
        stdout
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('*'))
            .map(str::to_owned)
            .collect()
    }

    /// The server list to back up from `-getdnsservers` stdout (exit 0).
    ///
    /// The list is exactly the lines that parse as an IP address, so the
    /// "There aren't any DNS Servers set on <svc>." sentence — in any
    /// wording — yields an empty list, restored as `Empty`. `own` (the
    /// addresses meow installs, [`super::GuardAddrs::own`]) is dropped
    /// too: after an unclean shutdown one is still the active DNS, and
    /// keeping it would make a later clean exit "restore" the broken state.
    pub(super) fn saved_dns_servers(stdout: &str, own: &[IpAddr]) -> Vec<IpAddr> {
        stdout
            .lines()
            .filter_map(|l| l.trim().parse::<IpAddr>().ok())
            .filter(|ip| !own.contains(ip))
            .collect()
    }

    /// `-setdnsservers <svc>` arguments for `servers`; an empty list
    /// becomes `Empty`.
    pub(super) fn dns_server_args(servers: &[IpAddr]) -> Vec<String> {
        if servers.is_empty() {
            vec![EMPTY.to_owned()]
        } else {
            servers.iter().map(ToString::to_string).collect()
        }
    }

    /// True iff `current` still equals the single address meow injected,
    /// meaning no external edit has replaced our override.
    pub(super) fn still_holds_injected(current: &[IpAddr], injected: IpAddr) -> bool {
        current == [injected]
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::net::Ipv4Addr;

        /// The default fake-IP pool's reserved hosts (`198.18.0.1`, `.2`).
        const OWN: &[IpAddr] = &[
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)),
        ];

        /// networksetup's trailer on every parameter error.
        const PARAMS_INVALID: &str = "** Error: The parameters were not valid.";

        fn ips(list: &[&str]) -> Vec<IpAddr> {
            list.iter().map(|s| s.parse().unwrap()).collect()
        }

        #[test]
        fn no_servers_sentence_names_the_service() {
            // Real macOS 26 output (#695): the sentence names the service,
            // so the old exact match against "...on this device." missed it
            // and backed the sentence up as the server list.
            for svc in ["Ethernet", "Wi-Fi", "USB 10/100/1000 LAN"] {
                let out = format!("There aren't any DNS Servers set on {svc}.\n");
                assert!(saved_dns_servers(&out, OWN).is_empty(), "{out:?}");
            }
        }

        #[test]
        fn legacy_this_device_sentence_is_empty() {
            let out = "There aren't any DNS Servers set on this device.\n";
            assert!(saved_dns_servers(out, OWN).is_empty());
        }

        #[test]
        fn ipv4_and_ipv6_lists_are_kept_in_order() {
            assert_eq!(saved_dns_servers("9.9.9.9\n", OWN), ips(&["9.9.9.9"]));
            assert_eq!(
                saved_dns_servers("1.1.1.1\n2606:4700:4700::1111\n8.8.8.8\n", OWN),
                ips(&["1.1.1.1", "2606:4700:4700::1111", "8.8.8.8"]),
            );
        }

        #[test]
        fn tolerates_crlf_padding_and_blank_lines() {
            assert_eq!(
                saved_dns_servers("  8.8.8.8 \r\n\r\n2001:4860:4860::8888\t\r\n", OWN),
                ips(&["8.8.8.8", "2001:4860:4860::8888"]),
            );
            assert!(
                saved_dns_servers("There aren't any DNS Servers set on Ethernet. \r\n", OWN)
                    .is_empty()
            );
            assert!(saved_dns_servers("", OWN).is_empty());
        }

        #[test]
        fn own_gateway_is_never_backed_up() {
            // Cycle 2 of the #695 repro: the leaked gateway is the only
            // "original" server — it must restore as `Empty`.
            assert!(saved_dns_servers("198.18.0.1\n", OWN).is_empty());
            assert_eq!(
                saved_dns_servers("198.18.0.1\n1.1.1.1\n", OWN),
                ips(&["1.1.1.1"])
            );
            // The address above it, installed when the device owns the
            // gateway, leaks the same way.
            assert!(saved_dns_servers("198.18.0.2\n", OWN).is_empty());
            assert_eq!(
                saved_dns_servers("1.1.1.1\n198.18.0.2\n", OWN),
                ips(&["1.1.1.1"])
            );
        }

        #[test]
        fn scoped_ipv6_is_not_a_server() {
            // `-setdnsservers` rejects it (exit 4), so it can never be a
            // configured server — and could never be restored.
            assert_eq!(
                saved_dns_servers("1.1.1.1\nfe80::1%en0\n", OWN),
                ips(&["1.1.1.1"])
            );
        }

        #[test]
        fn error_text_never_parses_as_servers() {
            let out =
                format!("No Such Service is not a recognized network service.\n{PARAMS_INVALID}\n");
            assert!(saved_dns_servers(&out, OWN).is_empty());
            let err = check_exit("-getdnsservers", Some(4), &out, "").unwrap_err();
            assert_eq!(
                err.to_string(),
                format!(
                    "networksetup -getdnsservers failed (exit status 4): \
                     No Such Service is not a recognized network service. {PARAMS_INVALID}"
                ),
            );
        }

        #[test]
        fn check_exit_accepts_only_exit_zero() {
            assert!(check_exit("-setdnsservers", Some(0), "", "").is_ok());
            assert!(check_exit("-getdnsservers", Some(0), "9.9.9.9\n", "").is_ok());
            assert!(check_exit(
                "-getdnsservers",
                Some(0),
                "There aren't any DNS Servers set on Ethernet.\n",
                ""
            )
            .is_ok());
        }

        #[test]
        fn check_exit_surfaces_rejected_set() {
            // The exact failure #695 hid: restoring the backed-up sentence.
            let out = format!(
                "There aren't any DNS Servers set on Ethernet. is not a valid IP address. \
                 No changes were saved...\n{PARAMS_INVALID}\n"
            );
            let err = check_exit("-setdnsservers", Some(4), &out, "").unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.starts_with("networksetup -setdnsservers failed (exit status 4): "),
                "{msg}"
            );
            assert!(
                msg.contains("is not a valid IP address. No changes were saved..."),
                "{msg}"
            );
            assert!(msg.ends_with(PARAMS_INVALID), "{msg}");
            assert!(!msg.contains('\n'), "folded onto one line: {msg}");

            let out = format!(
                "bogus is not a valid IP address. No changes were saved...\n{PARAMS_INVALID}\n"
            );
            assert!(check_exit("-setdnsservers", Some(4), &out, "").is_err());
        }

        #[test]
        fn check_exit_without_output() {
            let err = check_exit("-setdnsservers", None, "", "").unwrap_err();
            assert_eq!(
                err.to_string(),
                "networksetup -setdnsservers failed (terminated by a signal): no output"
            );
            let err = check_exit("-listallnetworkservices", Some(1), "", "boom\n").unwrap_err();
            assert!(err.to_string().ends_with("(exit status 1): boom"), "{err}");
        }

        #[test]
        fn empty_list_restores_as_empty_keyword() {
            assert_eq!(dns_server_args(&[]), ["Empty"]);
            // The full #695 path for a DHCP service: snapshot the
            // no-servers sentence, restore with `Empty` (exit 0, no
            // output) — never the sentence itself.
            let saved = saved_dns_servers("There aren't any DNS Servers set on Ethernet.\n", OWN);
            assert_eq!(dns_server_args(&saved), ["Empty"]);
        }

        #[test]
        fn server_args_round_trip() {
            let servers = ips(&["1.1.1.1", "2606:4700:4700::1111"]);
            assert_eq!(
                dns_server_args(&servers),
                ["1.1.1.1", "2606:4700:4700::1111"]
            );
            let out = "1.1.1.1\n2606:4700:4700::1111\n";
            assert_eq!(saved_dns_servers(out, OWN), servers);
        }

        #[test]
        fn services_skip_legend_and_disabled() {
            let out = "An asterisk (*) denotes that a network service is disabled.\n\
                       Ethernet\nWi-Fi\n*Thunderbolt Bridge\nUSB 10/100/1000 LAN\r\n\n";
            assert_eq!(
                parse_services(out),
                ["Ethernet", "Wi-Fi", "USB 10/100/1000 LAN"]
            );
            assert!(parse_services("").is_empty());
        }

        #[test]
        fn compare_and_restore_only_matches_exact_injected_address() {
            let injected: IpAddr = "198.18.0.2".parse().unwrap();
            assert!(still_holds_injected(&ips(&["198.18.0.2"]), injected));
            assert!(!still_holds_injected(&ips(&["1.1.1.1"]), injected));
            assert!(!still_holds_injected(
                &ips(&["198.18.0.2", "1.1.1.1"]),
                injected
            ));
            assert!(!still_holds_injected(&[], injected));
        }
    }
}

// ---------------------------------------------------------------------------
// Linux backend — /etc/resolv.conf
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "linux", test))]
mod linux {
    use std::fs;
    use std::io;
    use std::net::IpAddr;
    use std::path::{Path, PathBuf};

    const MARKER: &str = "# Generated by meow-rs TUN dns-guard";
    /// On-disk copy of the pre-meow resolv.conf, written before we touch
    /// the real file so the original survives an unclean shutdown.
    #[cfg(target_os = "linux")]
    const SIDECAR: &str = "/etc/resolv.conf.meow-backup";

    pub(super) struct ResolvConfBackup {
        path: PathBuf,
        sidecar: PathBuf,
        content: Vec<u8>,
        installed: Vec<u8>,
    }

    #[cfg(target_os = "linux")]
    pub(super) fn backup_and_set(dns_addr: IpAddr) -> io::Result<ResolvConfBackup> {
        backup_and_set_at(Path::new("/etc/resolv.conf"), Path::new(SIDECAR), dns_addr)
    }

    fn write_atomic_or_in_place(target: &Path, bytes: &[u8]) -> io::Result<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

        // Preserve symlinks (e.g. systemd-resolved's /etc/resolv.conf ->
        // /run/systemd/resolve/stub-resolv.conf): never replace a symlink
        // with a regular file via rename.
        if fs::symlink_metadata(target).is_ok_and(|m| m.file_type().is_symlink()) {
            return fs::write(target, bytes);
        }

        let Some(parent) = target.parent() else {
            return fs::write(target, bytes);
        };
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("resolv.conf");
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(
            ".{file_name}.meow-tmp.{}.{seq}",
            std::process::id()
        ));
        fs::write(&tmp, bytes)?;

        // Preserve existing permissions (or default to 0644 on Unix) so a
        // restrictive root umask (e.g. 0077) never makes /etc/resolv.conf
        // unreadable to non-root processes.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(target).map_or(0o644, |m| m.permissions().mode() & 0o777);
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
        }

        match fs::rename(&tmp, target) {
            Ok(()) => Ok(()),
            Err(err) => {
                let _ = fs::remove_file(&tmp);
                // Bind-mounted /etc/resolv.conf (e.g. Docker) rejects rename
                // with EBUSY/EXDEV; fall back to an in-place write.
                if matches!(
                    err.kind(),
                    io::ErrorKind::ResourceBusy
                        | io::ErrorKind::CrossesDevices
                        | io::ErrorKind::PermissionDenied
                ) {
                    fs::write(target, bytes)
                } else {
                    Err(err)
                }
            }
        }
    }

    pub(super) fn backup_and_set_at(
        path: &Path,
        sidecar: &Path,
        dns_addr: IpAddr,
    ) -> io::Result<ResolvConfBackup> {
        let current = fs::read(path)?;

        let content = if current.starts_with(MARKER.as_bytes()) {
            // resolv.conf is our own generated file — a previous run exited
            // uncleanly. Recover the true original from the sidecar instead
            // of backing up (and later "restoring") the broken state.
            match fs::read(sidecar) {
                Ok(original) => {
                    super::warn!(
                        "tun dns-guard: {} was left over from an unclean \
                         shutdown; recovered the original from {}",
                        path.display(),
                        sidecar.display()
                    );
                    original
                }
                Err(e) => {
                    super::warn!(
                        "tun dns-guard: {} was left over from an unclean \
                         shutdown and no sidecar backup exists ({e}); will restore public \
                         resolvers on exit — reconfigure your resolver manually if needed",
                        path.display()
                    );
                    b"# meow-rs tun dns-guard: the original /etc/resolv.conf was lost in an\n\
                      # unclean shutdown; falling back to public resolvers.\n\
                      nameserver 1.1.1.1\nnameserver 8.8.8.8\n"
                        .to_vec()
                }
            }
        } else {
            write_atomic_or_in_place(sidecar, &current)?;
            current
        };

        let new_content = format!("{MARKER}\nnameserver {dns_addr}\n");
        let installed = new_content.into_bytes();
        write_atomic_or_in_place(path, &installed)?;
        Ok(ResolvConfBackup {
            path: path.to_path_buf(),
            sidecar: sidecar.to_path_buf(),
            content,
            installed,
        })
    }

    pub(super) fn restore(backup: &ResolvConfBackup) -> io::Result<()> {
        // Compare-and-restore: only overwrite if resolv.conf still matches
        // the exact bytes this guard installed (or was removed). Read errors
        // propagate without deleting the sidecar backup.
        match fs::read(&backup.path) {
            Ok(current) if current == backup.installed => {
                write_atomic_or_in_place(&backup.path, &backup.content)?;
            }
            Ok(_) => {
                super::debug!(
                    "tun dns-guard: {} was modified externally; skipping restore",
                    backup.path.display()
                );
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                write_atomic_or_in_place(&backup.path, &backup.content)?;
            }
            Err(err) => return Err(err),
        }
        let _ = fs::remove_file(&backup.sidecar);
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        struct TempDir(PathBuf);

        impl TempDir {
            fn new(tag: &str) -> Self {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos();
                let dir = std::env::temp_dir().join(format!(
                    "meow-tun-dns-guard-{tag}-{}-{nanos}",
                    std::process::id()
                ));
                fs::create_dir_all(&dir).unwrap();
                Self(dir)
            }
        }

        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        #[test]
        fn backup_set_and_restore_round_trips_atomically() {
            let dir = TempDir::new("roundtrip");
            let resolv = dir.0.join("resolv.conf");
            let sidecar = dir.0.join("resolv.conf.meow-backup");
            let original = b"nameserver 192.168.1.1\n";
            fs::write(&resolv, original).unwrap();

            let guard =
                backup_and_set_at(&resolv, &sidecar, "198.18.0.2".parse().unwrap()).unwrap();
            assert_eq!(fs::read(&sidecar).unwrap(), original);
            assert_eq!(
                fs::read_to_string(&resolv).unwrap(),
                format!("{MARKER}\nnameserver 198.18.0.2\n")
            );

            restore(&guard).unwrap();
            assert_eq!(fs::read(&resolv).unwrap(), original);
            assert!(!sidecar.exists());
        }

        #[test]
        fn restore_preserves_external_edits_even_if_marker_kept() {
            let dir = TempDir::new("external");
            let resolv = dir.0.join("resolv.conf");
            let sidecar = dir.0.join("resolv.conf.meow-backup");
            fs::write(&resolv, b"nameserver 192.168.1.1\n").unwrap();

            let guard =
                backup_and_set_at(&resolv, &sidecar, "198.18.0.2".parse().unwrap()).unwrap();
            let user_edit = format!("{MARKER}\nnameserver 9.9.9.9\n");
            fs::write(&resolv, user_edit.as_bytes()).unwrap();

            restore(&guard).unwrap();
            assert_eq!(fs::read_to_string(&resolv).unwrap(), user_edit);
            assert!(!sidecar.exists());
        }

        #[test]
        fn crash_recovery_reuses_sidecar_instead_of_backing_up_marker() {
            let dir = TempDir::new("crash");
            let resolv = dir.0.join("resolv.conf");
            let sidecar = dir.0.join("resolv.conf.meow-backup");
            let original = b"nameserver 10.0.0.1\n";
            fs::write(&sidecar, original).unwrap();
            fs::write(&resolv, format!("{MARKER}\nnameserver 198.18.0.2\n")).unwrap();

            let guard =
                backup_and_set_at(&resolv, &sidecar, "198.18.0.2".parse().unwrap()).unwrap();
            restore(&guard).unwrap();
            assert_eq!(fs::read(&resolv).unwrap(), original);
        }
    }
}

#[cfg(test)]
mod guard_addrs_tests {
    use super::GuardAddrs;
    use std::net::{IpAddr, Ipv4Addr};

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn resolver_never_gets_the_device_address() {
        let gateway = ip("198.18.0.1");
        let spare = ip("198.18.0.2");
        // The default device address is the gateway itself.
        assert_eq!(GuardAddrs::new(gateway, gateway).dns, IpAddr::from(spare));
        // A device on the spare (a Windows retry), or outside the range,
        // leaves the gateway to the resolver.
        assert_eq!(GuardAddrs::new(gateway, spare).dns, IpAddr::from(gateway));
        assert_eq!(
            GuardAddrs::new(gateway, ip("172.19.0.1")).dns,
            IpAddr::from(gateway)
        );
    }

    #[test]
    fn both_reserved_hosts_are_own() {
        let gateway = ip("28.0.0.1");
        for device in [gateway, ip("28.0.0.2"), ip("172.19.0.1")] {
            assert_eq!(
                GuardAddrs::new(gateway, device).own,
                [IpAddr::from(gateway), IpAddr::from(ip("28.0.0.2"))]
            );
        }
    }
}
