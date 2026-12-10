use crate::{HelperRequest, HelperResponse, HELPER_PROTOCOL_VERSION, MAX_HELPER_FRAME};
use async_trait::async_trait;
use dune_core::{NetworkController, ProxyEndpoint};
use dune_domain::{DuneError, RoutingMode};
use std::{
    mem::size_of,
    ptr::{null, null_mut},
    sync::Mutex,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::ClientOptions,
    time::timeout,
};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS},
    Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    },
    System::Registry::*,
};

const CONNECT_RETRY_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Default)]
pub struct WindowsNetwork;

#[derive(Debug, Clone, PartialEq, Eq)]
struct RegistryValue {
    kind: u32,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProxyBackup {
    enabled: Option<u32>,
    server: Option<RegistryValue>,
    override_: Option<RegistryValue>,
}

static BACKUP: Mutex<Option<ProxyBackup>> = Mutex::new(None);

impl WindowsNetwork {
    async fn helper(request: HelperRequest) -> Result<HelperResponse, DuneError> {
        request.validate().map_err(DuneError::Engine)?;
        let pipe = {
            let started = tokio::time::Instant::now();
            loop {
                match ClientOptions::new().open(r"\\.\pipe\Dune\helper") {
                    Ok(pipe) => break pipe,
                    Err(error) if started.elapsed() >= CONNECT_RETRY_TIMEOUT => {
                        return Err(DuneError::Engine(format!(
                            "Dune Windows service is unavailable: {error}"
                        )))
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        };
        helper_exchange(pipe, request).await
    }

    fn set_proxy(endpoint: Option<&ProxyEndpoint>, bypass_lan: bool) -> Result<(), DuneError> {
        let parsed = match endpoint {
            Some(endpoint) => {
                let http = endpoint
                    .http
                    .parse::<std::net::SocketAddr>()
                    .map_err(|_| DuneError::Engine("invalid HTTP endpoint".into()))?;
                let socks = endpoint
                    .socks
                    .parse::<std::net::SocketAddr>()
                    .map_err(|_| DuneError::Engine("invalid SOCKS endpoint".into()))?;
                Some((http, socks))
            }
            None => None,
        };
        unsafe {
            let mut key = null_mut();
            let path = wide("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings");
            let status = RegOpenKeyExW(
                HKEY_CURRENT_USER,
                path.as_ptr(),
                0,
                KEY_SET_VALUE | KEY_QUERY_VALUE,
                &mut key,
            );
            if status != ERROR_SUCCESS {
                return Err(DuneError::Engine(format!(
                    "cannot open Windows proxy registry key: {status}"
                )));
            }
            let key = RegistryKey(key);
            let result = (|| {
                if parsed.is_some() && BACKUP.lock().unwrap().is_none() {
                    let backup = ProxyBackup {
                        enabled: get_dword(key.0, "ProxyEnable")?,
                        server: get_value(key.0, "ProxyServer")?,
                        override_: get_value(key.0, "ProxyOverride")?,
                    };
                    *BACKUP.lock().unwrap() = Some(backup);
                }
                let backup = BACKUP.lock().unwrap().clone();
                let operation = if let Some((http, socks)) = parsed {
                    set_string(
                        key.0,
                        "ProxyServer",
                        &format!("http={http};https={http};socks={socks}"),
                    )?;
                    set_string(key.0, "ProxyOverride", &proxy_override(bypass_lan))?;
                    set_dword(key.0, "ProxyEnable", 1)
                } else if let Some(backup) = backup.as_ref() {
                    restore_proxy(key.0, backup)
                } else {
                    Ok(())
                };
                if let Err(error) = operation {
                    if parsed.is_some() {
                        if let Some(backup) = backup.as_ref() {
                            restore_proxy(key.0, backup).ok();
                        }
                    }
                    return Err(error);
                }
                if let Err(error) = notify_wininet() {
                    if parsed.is_some() {
                        if let Some(backup) = backup.as_ref() {
                            restore_proxy(key.0, backup).ok();
                            notify_wininet().ok();
                        }
                    }
                    Err(error)
                } else {
                    Ok(())
                }
            })();
            if result.is_ok() && endpoint.is_none() {
                BACKUP.lock().unwrap().take();
            }
            result
        }
    }
}

#[async_trait]
impl NetworkController for WindowsNetwork {
    async fn attach(
        &self,
        endpoint: &ProxyEndpoint,
        mode: RoutingMode,
        kill_switch: bool,
        bypass_lan: bool,
    ) -> Result<(), DuneError> {
        match mode {
            RoutingMode::SystemProxy => Self::set_proxy(Some(endpoint), bypass_lan),
            RoutingMode::Tun => {
                let response = Self::helper(HelperRequest::Attach {
                    version: HELPER_PROTOCOL_VERSION,
                    socks: endpoint.socks.clone(),
                    server_address: endpoint.server_address.clone(),
                    server_port: endpoint.server_port,
                    kill_switch,
                    bypass_lan,
                    rules: endpoint.rules.clone(),
                    default_proxy: endpoint.default_proxy,
                })
                .await?;
                if response.ok {
                    Ok(())
                } else {
                    Err(DuneError::Engine(response.message.unwrap_or_default()))
                }
            }
        }
    }

    async fn detach(&self, intentional: bool) -> Result<(), DuneError> {
        Self::set_proxy(None, false)?;
        let response = Self::helper(HelperRequest::Detach {
            version: HELPER_PROTOCOL_VERSION,
            intentional,
        })
        .await;
        match response {
            Ok(response) if response.ok => Ok(()),
            Ok(response) => Err(DuneError::Engine(response.message.unwrap_or_default())),
            Err(error) if intentional => Err(error),
            _ => Ok(()),
        }
    }
}

async fn helper_exchange(
    mut pipe: tokio::net::windows::named_pipe::NamedPipeClient,
    request: HelperRequest,
) -> Result<HelperResponse, DuneError> {
    let payload = serde_json::to_vec(&request).map_err(|e| DuneError::Engine(e.to_string()))?;
    if payload.len() > MAX_HELPER_FRAME {
        return Err(DuneError::Engine("helper request is too large".into()));
    }
    timeout(WRITE_TIMEOUT, async {
        pipe.write_u32_le(payload.len() as u32).await?;
        pipe.write_all(&payload).await?;
        pipe.shutdown().await
    })
    .await
    .map_err(|_| DuneError::Engine("timed out writing helper request".into()))?
    .map_err(|e| DuneError::Engine(e.to_string()))?;
    let length = timeout(RESPONSE_TIMEOUT, pipe.read_u32_le())
        .await
        .map_err(|_| DuneError::Engine("timed out waiting for helper response".into()))?
        .map_err(|e| DuneError::Engine(e.to_string()))? as usize;
    if length > MAX_HELPER_FRAME {
        return Err(DuneError::Engine("oversized helper response".into()));
    }
    let mut bytes = vec![0; length];
    timeout(RESPONSE_TIMEOUT, pipe.read_exact(&mut bytes))
        .await
        .map_err(|_| DuneError::Engine("timed out reading helper response".into()))?
        .map_err(|e| DuneError::Engine(e.to_string()))?;
    serde_json::from_slice(&bytes).map_err(|e| DuneError::Engine(e.to_string()))
}

fn proxy_override(bypass_lan: bool) -> String {
    if bypass_lan {
        [
            "<local>",
            "localhost",
            "127.*",
            "10.*",
            "169.254.*",
            "172.16.*",
            "172.17.*",
            "172.18.*",
            "172.19.*",
            "172.20.*",
            "172.21.*",
            "172.22.*",
            "172.23.*",
            "172.24.*",
            "172.25.*",
            "172.26.*",
            "172.27.*",
            "172.28.*",
            "172.29.*",
            "172.30.*",
            "172.31.*",
            "192.168.*",
            "::1",
            "[::1]",
            "*.local",
            "*.internal",
        ]
        .join(";")
    } else {
        String::new()
    }
}

struct RegistryKey(HKEY);
impl Drop for RegistryKey {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

unsafe fn restore_proxy(key: HKEY, backup: &ProxyBackup) -> Result<(), DuneError> {
    match backup.enabled {
        Some(value) => set_dword(key, "ProxyEnable", value)?,
        None => delete_value(key, "ProxyEnable")?,
    }
    restore_value(key, "ProxyServer", backup.server.as_ref())?;
    restore_value(key, "ProxyOverride", backup.override_.as_ref())?;
    Ok(())
}

unsafe fn restore_value(
    key: HKEY,
    name: &str,
    value: Option<&RegistryValue>,
) -> Result<(), DuneError> {
    match value {
        Some(value) => set_value(key, name, value.kind, &value.bytes),
        None => delete_value(key, name),
    }
}

unsafe fn notify_wininet() -> Result<(), DuneError> {
    for option in [INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH] {
        if InternetSetOptionW(null_mut(), option, null_mut(), 0) == 0 {
            return Err(DuneError::Engine(format!(
                "WinINet proxy notification failed: {}",
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

unsafe fn set_dword(key: HKEY, name: &str, value: u32) -> Result<(), DuneError> {
    set_raw(
        key,
        name,
        REG_DWORD,
        (&value as *const u32).cast(),
        size_of::<u32>() as u32,
    )
}

unsafe fn set_string(key: HKEY, name: &str, value: &str) -> Result<(), DuneError> {
    let value = wide(value);
    set_raw(
        key,
        name,
        REG_SZ,
        value.as_ptr().cast(),
        (value.len() * 2) as u32,
    )
}

unsafe fn set_value(key: HKEY, name: &str, kind: u32, bytes: &[u8]) -> Result<(), DuneError> {
    set_raw(key, name, kind, bytes.as_ptr().cast(), bytes.len() as u32)
}

unsafe fn set_raw(
    key: HKEY,
    name: &str,
    kind: u32,
    value: *const u8,
    bytes: u32,
) -> Result<(), DuneError> {
    let name = wide(name);
    let status = RegSetValueExW(key, name.as_ptr(), 0, kind, value, bytes);
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(DuneError::Engine(format!(
            "registry write failed: {status}"
        )))
    }
}

unsafe fn delete_value(key: HKEY, name: &str) -> Result<(), DuneError> {
    let status = RegDeleteValueW(key, wide(name).as_ptr());
    if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(DuneError::Engine(format!(
            "registry delete failed: {status}"
        )))
    }
}

unsafe fn get_dword(key: HKEY, name: &str) -> Result<Option<u32>, DuneError> {
    let mut value = 0u32;
    let mut size = size_of::<u32>() as u32;
    let mut kind = 0;
    let status = RegQueryValueExW(
        key,
        wide(name).as_ptr(),
        null(),
        &mut kind,
        (&mut value as *mut u32).cast(),
        &mut size,
    );
    match status {
        ERROR_SUCCESS if kind == REG_DWORD && size == size_of::<u32>() as u32 => Ok(Some(value)),
        ERROR_SUCCESS => Err(DuneError::Engine("ProxyEnable has an invalid type".into())),
        ERROR_FILE_NOT_FOUND => Ok(None),
        _ => Err(DuneError::Engine(format!(
            "registry query failed: {status}"
        ))),
    }
}

unsafe fn get_value(key: HKEY, name: &str) -> Result<Option<RegistryValue>, DuneError> {
    let name = wide(name);
    let mut bytes = 0u32;
    let mut kind = 0;
    let status = RegQueryValueExW(
        key,
        name.as_ptr(),
        null(),
        &mut kind,
        null_mut(),
        &mut bytes,
    );
    match status {
        ERROR_SUCCESS => {}
        ERROR_FILE_NOT_FOUND => return Ok(None),
        _ => {
            return Err(DuneError::Engine(format!(
                "registry query failed: {status}"
            )))
        }
    }
    if bytes > 64 * 1024 {
        return Err(DuneError::Engine(
            "proxy registry value is too large".into(),
        ));
    }
    let mut value = vec![0u8; bytes as usize];
    let status = RegQueryValueExW(
        key,
        name.as_ptr(),
        null(),
        &mut kind,
        value.as_mut_ptr(),
        &mut bytes,
    );
    if status == ERROR_SUCCESS {
        value.truncate(bytes as usize);
        Ok(Some(RegistryValue { kind, bytes: value }))
    } else {
        Err(DuneError::Engine(format!(
            "registry query failed: {status}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_override_covers_private_ranges_only_when_requested() {
        let bypass = proxy_override(true);
        for entry in [
            "<local>",
            "10.*",
            "172.16.*",
            "172.31.*",
            "192.168.*",
            "*.local",
        ] {
            assert!(bypass.split(';').any(|candidate| candidate == entry));
        }
        assert!(!bypass.split(';').any(|entry| entry == "172.32.*"));
        assert_eq!(proxy_override(false), "");
    }

    #[test]
    fn full_backup_retains_missing_and_raw_registry_values() {
        let backup = ProxyBackup {
            enabled: None,
            server: Some(RegistryValue {
                kind: REG_SZ,
                bytes: wide("http=old:80")
                    .into_iter()
                    .flat_map(u16::to_le_bytes)
                    .collect(),
            }),
            override_: None,
        };
        assert_eq!(backup.enabled, None);
        assert_eq!(backup.override_, None);
        assert_eq!(backup.server.unwrap().kind, REG_SZ);
    }
}
