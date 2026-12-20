//! Thin helpers around the Win32 registry API (HKCU/HKLM reads and HKCU writes).

use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
    RegSetValueExW, HKEY, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE,
    REG_OPTION_NON_VOLATILE,
    REG_SZ, RRF_RT_REG_DWORD, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
};

use crate::errors::{AppError, AppResult};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn get_string(root: HKEY, subkey: &str, value: &str) -> Option<String> {
    unsafe {
        let mut buf = vec![0u16; 2048];
        let mut size = (buf.len() * 2) as u32;
        let sub = wide(subkey);
        let val = wide(value);
        let err = RegGetValueW(
            root,
            PCWSTR(sub.as_ptr()),
            PCWSTR(val.as_ptr()),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
            None,
            Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
            Some(&mut size),
        );
        if err == ERROR_SUCCESS {
            let chars = ((size as usize) / 2).min(buf.len());
            let s = String::from_utf16_lossy(&buf[..chars]);
            let s = s.trim_end_matches('\0').to_string();
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        } else {
            None
        }
    }
}

pub fn get_dword(root: HKEY, subkey: &str, value: &str) -> Option<u32> {
    unsafe {
        let mut data = 0u32;
        let mut size = 4u32;
        let sub = wide(subkey);
        let val = wide(value);
        let err = RegGetValueW(
            root,
            PCWSTR(sub.as_ptr()),
            PCWSTR(val.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some(&mut data as *mut u32 as *mut core::ffi::c_void),
            Some(&mut size),
        );
        if err == ERROR_SUCCESS {
            Some(data)
        } else {
            None
        }
    }
}

/// Set (or delete when `data` is `None`) a REG_SZ value under `root\subkey`.
pub fn set_string(root: HKEY, subkey: &str, value: &str, data: Option<&str>) -> AppResult<()> {
    unsafe {
        let mut hkey = HKEY::default();
        let sub = wide(subkey);
        let err = RegCreateKeyExW(
            root,
            PCWSTR(sub.as_ptr()),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_QUERY_VALUE,
            None,
            &mut hkey,
            None,
        );
        if err != ERROR_SUCCESS {
            return Err(AppError::Internal(format!("Could not open registry key (error {}).", err.0)));
        }
        let val = wide(value);
        let result = match data {
            Some(text) => {
                let w = wide(text);
                let bytes = std::slice::from_raw_parts(w.as_ptr() as *const u8, w.len() * 2);
                RegSetValueExW(hkey, PCWSTR(val.as_ptr()), Some(0), REG_SZ, Some(bytes))
            }
            None => RegDeleteValueW(hkey, PCWSTR(val.as_ptr())),
        };
        let _ = RegCloseKey(hkey);
        if result == ERROR_SUCCESS || (data.is_none() && result == ERROR_FILE_NOT_FOUND) {
            Ok(())
        } else {
            Err(AppError::Internal(format!("Registry write failed (error {}).", result.0)))
        }
    }
}

/// Enumerate immediate subkey names of `root\subkey`.
pub fn enum_subkeys(root: HKEY, subkey: &str) -> Vec<String> {
    let mut out = Vec::new();
    unsafe {
        let mut hkey = HKEY::default();
        let sub = wide(subkey);
        if RegOpenKeyExW(root, PCWSTR(sub.as_ptr()), Some(0), KEY_READ | KEY_ENUMERATE_SUB_KEYS, &mut hkey)
            != ERROR_SUCCESS
        {
            return out;
        }
        let mut index = 0u32;
        loop {
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            let err = RegEnumKeyExW(
                hkey,
                index,
                Some(windows::core::PWSTR(buf.as_mut_ptr())),
                &mut len,
                None,
                None,
                None,
                None,
            );
            if err == ERROR_SUCCESS {
                out.push(String::from_utf16_lossy(&buf[..len as usize]));
                index += 1;
                if index > 5000 {
                    break;
                }
            } else if err == ERROR_NO_MORE_ITEMS {
                break;
            } else {
                break;
            }
        }
        let _ = RegCloseKey(hkey);
    }
    out
}

pub fn open_read(root: HKEY, subkey: &str) -> Option<HKEY> {
    unsafe {
        let mut hkey = HKEY::default();
        let sub = wide(subkey);
        if RegOpenKeyExW(root, PCWSTR(sub.as_ptr()), Some(0), KEY_READ, &mut hkey) == ERROR_SUCCESS {
            Some(hkey)
        } else {
            None
        }
    }
}

pub fn close(hkey: HKEY) {
    unsafe {
        let _ = RegCloseKey(hkey);
    }
}
