mod protocol;

#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

pub use protocol::{HelperRequest, HelperResponse, HELPER_PROTOCOL_VERSION, MAX_HELPER_FRAME};

use dune_core::NetworkController;
use std::sync::Arc;

pub fn set_start_on_login(enabled: bool) -> Result<(), dune_domain::DuneError> {
    #[cfg(target_os = "linux")]
    {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|home| std::path::PathBuf::from(home).join(".config"))
            })
            .ok_or(dune_domain::DuneError::UnsupportedPlatform(
                "configuration directory unavailable",
            ))?;
        let directory = base.join("autostart");
        std::fs::create_dir_all(&directory)
            .map_err(|e| dune_domain::DuneError::Storage(e.to_string()))?;
        let path = directory.join("dune.desktop");
        if enabled {
            let executable = std::env::current_exe()
                .map_err(|e| dune_domain::DuneError::Storage(e.to_string()))?;
            let quoted = executable.to_string_lossy().replace('"', "\\\"");
            let content=format!("[Desktop Entry]\nType=Application\nName=Dune\nExec=\"{quoted}\"\nX-GNOME-Autostart-enabled=true\n");
            std::fs::write(path, content)
                .map_err(|e| dune_domain::DuneError::Storage(e.to_string()))?;
        } else if path.exists() {
            std::fs::remove_file(path)
                .map_err(|e| dune_domain::DuneError::Storage(e.to_string()))?;
        }
        return Ok(());
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::{Foundation::ERROR_SUCCESS, System::Registry::*};
        unsafe {
            let mut key = std::ptr::null_mut();
            let path: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Run\0"
                .encode_utf16()
                .collect();
            if RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, KEY_SET_VALUE, &mut key)
                != ERROR_SUCCESS
            {
                return Err(dune_domain::DuneError::Engine(
                    "cannot open autostart registry key".into(),
                ));
            }
            let name: Vec<u16> = "Dune\0".encode_utf16().collect();
            let status = if enabled {
                let executable = std::env::current_exe()
                    .map_err(|e| dune_domain::DuneError::Storage(e.to_string()))?;
                let value: Vec<u16> = format!("\"{}\"\0", executable.display())
                    .encode_utf16()
                    .collect();
                RegSetValueExW(
                    key,
                    name.as_ptr(),
                    0,
                    REG_SZ,
                    value.as_ptr().cast(),
                    (value.len() * 2) as u32,
                )
            } else {
                RegDeleteValueW(key, name.as_ptr())
            };
            RegCloseKey(key);
            if status == ERROR_SUCCESS {
                return Ok(());
            }
            return Err(dune_domain::DuneError::Engine(format!(
                "autostart registry update failed: {status}"
            )));
        }
    }
    #[cfg(target_os = "android")]
    {
        let _ = enabled;
        return Err(dune_domain::DuneError::UnsupportedPlatform(
            "use Android Always-on VPN for automatic startup",
        ));
    }
    #[allow(unreachable_code)]
    Err(dune_domain::DuneError::UnsupportedPlatform(
        "start on login",
    ))
}

pub fn native_network_controller() -> Arc<dyn NetworkController> {
    #[cfg(target_os = "linux")]
    {
        return Arc::new(linux::LinuxNetwork::default());
    }
    #[cfg(windows)]
    {
        return Arc::new(windows::WindowsNetwork);
    }
    #[cfg(target_os = "android")]
    {
        return Arc::new(android::AndroidNetwork::default());
    }
    #[allow(unreachable_code)]
    Arc::new(dune_core::UnavailableNetwork)
}
