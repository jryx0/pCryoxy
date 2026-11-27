use serde::{Deserialize, Serialize};

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySettings {
    pub enable: Option<u32>,
    pub server: Option<String>,
    #[serde(rename = "override")]
    pub bypass: Option<String>,
}

impl ProxySettings {
    pub fn from_values(
        enable: Option<u32>,
        server: Option<String>,
        bypass: Option<String>,
    ) -> Self {
        Self {
            enable,
            server,
            bypass,
        }
    }

    pub fn system_proxy(port: u16) -> Self {
        Self {
            enable: Some(1),
            server: Some(format!(
                "http=127.0.0.1:{port};https=127.0.0.1:{port};socks=127.0.0.1:{port}"
            )),
            bypass: Some("<local>".to_owned()),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxySettingsValue {
    Absent,
    Present(ProxySettings),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SystemProxyError {
    PermissionDenied,
    Io,
    Integrity,
}

pub trait SystemProxyBackend: Send + Sync + 'static {
    fn read(&self) -> Result<ProxySettings, SystemProxyError>;
    fn write(&self, value: &ProxySettings) -> Result<(), SystemProxyError>;
}

#[cfg(windows)]
pub struct WindowsRegistryProxy;

#[cfg(windows)]
mod windows_backend {
    use std::ptr;

    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, WIN32_ERROR};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_SZ, RegCloseKey,
        RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };

    use super::{ProxySettings, SystemProxyBackend, SystemProxyError, WindowsRegistryProxy};

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain([0]).collect()
    }

    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: this handle is opened by RegOpenKeyExW and closed once.
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn open() -> Result<Key, SystemProxyError> {
        let key_path = wide("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings");
        let mut key = ptr::null_mut();
        // SAFETY: wide subkey is NUL terminated; key receives a fresh handle.
        let result = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                key_path.as_ptr(),
                0,
                KEY_QUERY_VALUE | KEY_SET_VALUE,
                &mut key,
            )
        };
        map_result(result).map(|()| Key(key))
    }

    fn map_result(result: WIN32_ERROR) -> Result<(), SystemProxyError> {
        match result {
            ERROR_SUCCESS => Ok(()),
            5 => Err(SystemProxyError::PermissionDenied),
            _ => Err(SystemProxyError::Io),
        }
    }

    fn read_dword(key: HKEY, name: &str) -> Result<Option<u32>, SystemProxyError> {
        let name = wide(name);
        let mut kind = 0;
        let mut value = 0u32;
        let mut length = 4u32;
        // SAFETY: the output buffer and length match one u32.
        let result = unsafe {
            RegQueryValueExW(
                key,
                name.as_ptr(),
                ptr::null(),
                &mut kind,
                (&raw mut value).cast(),
                &mut length,
            )
        };
        if result == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        map_result(result)?;
        if kind != REG_DWORD || length != 4 {
            return Err(SystemProxyError::Integrity);
        }
        Ok(Some(value))
    }

    fn read_string(key: HKEY, name: &str) -> Result<Option<String>, SystemProxyError> {
        let name = wide(name);
        let mut kind = 0;
        let mut length = 0u32;
        // SAFETY: a null output buffer with length zero requests the required size.
        let result = unsafe {
            RegQueryValueExW(
                key,
                name.as_ptr(),
                ptr::null(),
                &mut kind,
                ptr::null_mut(),
                &mut length,
            )
        };
        if result == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        map_result(result)?;
        if kind != REG_SZ || length < 2 {
            return Err(SystemProxyError::Integrity);
        }
        let mut bytes = vec![0u8; length as usize];
        // SAFETY: bytes is at least the requested length.
        let result = unsafe {
            RegQueryValueExW(
                key,
                name.as_ptr(),
                ptr::null(),
                &mut kind,
                bytes.as_mut_ptr(),
                &mut length,
            )
        };
        map_result(result)?;
        bytes.truncate(length as usize);
        let words: &[u16] =
            unsafe { std::slice::from_raw_parts(bytes.as_ptr().cast(), bytes.len() / 2) };
        let end = words
            .iter()
            .position(|value| *value == 0)
            .unwrap_or(words.len());
        String::from_utf16(&words[..end])
            .map_err(|_| SystemProxyError::Integrity)
            .map(Some)
    }

    fn write_dword(key: HKEY, name: &str, value: Option<u32>) -> Result<(), SystemProxyError> {
        match value {
            Some(value) => {
                let name = wide(name);
                map_result(unsafe {
                    RegSetValueExW(
                        key,
                        name.as_ptr(),
                        0,
                        REG_DWORD,
                        (&raw const value).cast(),
                        4,
                    )
                })
            }
            None => delete_value(key, name),
        }
    }

    fn write_string(key: HKEY, name: &str, value: Option<&str>) -> Result<(), SystemProxyError> {
        match value {
            Some(value) => {
                let name = wide(name);
                let wide: Vec<u16> = value.encode_utf16().chain([0]).collect();
                let byte_length =
                    u32::try_from(wide.len() * 2).map_err(|_| SystemProxyError::Integrity)?;
                map_result(unsafe {
                    RegSetValueExW(
                        key,
                        name.as_ptr(),
                        0,
                        REG_SZ,
                        wide.as_ptr().cast(),
                        byte_length,
                    )
                })
            }
            None => delete_value(key, name),
        }
    }

    fn delete_value(key: HKEY, name: &str) -> Result<(), SystemProxyError> {
        let name = wide(name);
        // SAFETY: name is static NUL terminated and key is open with SET_VALUE.
        let result = unsafe { RegDeleteValueW(key, name.as_ptr()) };
        if result == ERROR_SUCCESS || result == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            map_result(result)
        }
    }

    impl SystemProxyBackend for WindowsRegistryProxy {
        fn read(&self) -> Result<ProxySettings, SystemProxyError> {
            let key = open()?;
            Ok(ProxySettings {
                enable: read_dword(key.0, "ProxyEnable")?,
                server: read_string(key.0, "ProxyServer")?,
                bypass: read_string(key.0, "ProxyOverride")?,
            })
        }

        fn write(&self, value: &ProxySettings) -> Result<(), SystemProxyError> {
            let key = open()?;
            let before = self.read()?;
            let applied = write_dword(key.0, "ProxyEnable", value.enable)
                .and_then(|()| write_string(key.0, "ProxyServer", value.server.as_deref()))
                .and_then(|()| write_string(key.0, "ProxyOverride", value.bypass.as_deref()));
            if applied.is_err() {
                let _ = write_dword(key.0, "ProxyEnable", before.enable);
                let _ = write_string(key.0, "ProxyServer", before.server.as_deref());
                let _ = write_string(key.0, "ProxyOverride", before.bypass.as_deref());
            }
            applied
        }
    }
}

#[cfg(test)]
#[derive(Default)]
pub struct MockSystemProxy {
    value: std::sync::Mutex<ProxySettings>,
}

#[cfg(test)]
impl MockSystemProxy {
    pub fn with_value(value: ProxySettings) -> Self {
        Self {
            value: std::sync::Mutex::new(value),
        }
    }
}

#[cfg(test)]
impl SystemProxyBackend for MockSystemProxy {
    fn read(&self) -> Result<ProxySettings, SystemProxyError> {
        self.value
            .lock()
            .map(|value| value.clone())
            .map_err(|_| SystemProxyError::Integrity)
    }

    fn write(&self, value: &ProxySettings) -> Result<(), SystemProxyError> {
        *self.value.lock().map_err(|_| SystemProxyError::Integrity)? = value.clone();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_proxy_never_touches_the_real_registry() {
        let previous = ProxySettings::from_values(
            Some(1),
            Some("socks=127.0.0.1:10808".to_owned()),
            Some("<local>".to_owned()),
        );
        let backend = MockSystemProxy::with_value(previous.clone());
        assert!(backend.read().ok().unwrap() == previous);
        let owned = ProxySettings::system_proxy(10810);
        backend.write(&owned).ok().unwrap();
        assert!(backend.read().ok().unwrap() == owned);
        backend.write(&previous).ok().unwrap();
        assert!(backend.read().ok().unwrap() == previous);
    }
}
