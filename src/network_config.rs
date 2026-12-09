//! Platform network configuration used by `--setup`.
//!
//! Windows and macOS deliberately do not delegate setup to `tproxy-config`:
//! Windows teardown invokes `route delete 0.0.0.0 mask 0.0.0.0`, which can
//! delete default routes owned by Windows, VPN clients, and other software, and
//! macOS `tproxy-config` pins bypass/scoped routes to the startup gateway with
//! no reconciliation across Wi-Fi/Ethernet network changes. Both platforms use
//! dedicated transactional implementations that reconcile physical network
//! changes and remove only what they created.

#[cfg(windows)]
pub(crate) type NetworkConfigState = crate::windows_network_config::WindowsNetworkConfig;

#[cfg(target_os = "macos")]
pub(crate) type NetworkConfigState = crate::macos_network_config::MacosNetworkConfig;

#[cfg(not(any(windows, target_os = "macos")))]
pub(crate) type NetworkConfigState = tproxy_config::TproxyState;

pub(crate) async fn setup(args: &tproxy_config::TproxyArgs) -> std::io::Result<NetworkConfigState> {
    #[cfg(windows)]
    {
        crate::windows_network_config::WindowsNetworkConfig::install(args)
    }

    #[cfg(target_os = "macos")]
    {
        crate::macos_network_config::MacosNetworkConfig::install(args)
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    {
        tproxy_config::tproxy_setup(args).await
    }
}

pub(crate) async fn remove(state: Option<NetworkConfigState>) -> std::io::Result<()> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        match state {
            Some(state) => state.remove(),
            None => Ok(()),
        }
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    {
        tproxy_config::tproxy_remove(state).await
    }
}
