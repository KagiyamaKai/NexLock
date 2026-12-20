use std::fs::File;
use std::io::Read;

use sha2::{Digest, Sha256};
use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn read_wide_ptr(ptr: *const u16, max_chars: usize) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    unsafe {
        while len < max_chars && *ptr.add(len) != 0 {
            len += 1;
        }
        if len == 0 {
            return None;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        let s = String::from_utf16_lossy(slice).trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }
}

fn version_string(path: &str, key: &str) -> Option<String> {
    let wide_path = wide(path);
    unsafe {
        let mut handle = 0u32;
        let size = GetFileVersionInfoSizeW(PCWSTR(wide_path.as_ptr()), Some(&mut handle));
        if size == 0 {
            return None;
        }
        let mut buffer = vec![0u8; size as usize];
        GetFileVersionInfoW(PCWSTR(wide_path.as_ptr()), Some(0), size, buffer.as_mut_ptr() as *mut core::ffi::c_void).ok()?;

        // Find the first translation (language, code page).
        let translation_key = wide(r"\VarFileInfo\Translation");
        let mut trans_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut trans_len = 0u32;
        if !VerQueryValueW(
            buffer.as_ptr() as *const core::ffi::c_void,
            PCWSTR(translation_key.as_ptr()),
            &mut trans_ptr,
            &mut trans_len,
        )
        .as_bool()
            || trans_ptr.is_null()
            || trans_len < 4
        {
            return None;
        }
        let lang = *(trans_ptr as *const u16);
        let codepage = *((trans_ptr as *const u16).add(1));
        let query = format!(r"\StringFileInfo\{:04X}{:04X}\{}", lang, codepage, key);
        let wide_query = wide(&query);
        let mut value_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut value_len = 0u32;
        if !VerQueryValueW(
            buffer.as_ptr() as *const core::ffi::c_void,
            PCWSTR(wide_query.as_ptr()),
            &mut value_ptr,
            &mut value_len,
        )
        .as_bool()
            || value_ptr.is_null()
        {
            return None;
        }
        read_wide_ptr(value_ptr as *const u16, 512)
    }
}

/// Company / publisher from the executable's version resource.
pub fn publisher(path: &str) -> Option<String> {
    version_string(path, "CompanyName").filter(|s| !s.is_empty())
}

/// Friendly file description (e.g. "Google Chrome").
pub fn file_description(path: &str) -> Option<String> {
    version_string(path, "FileDescription")
}

pub fn product_name(path: &str) -> Option<String> {
    version_string(path, "ProductName")
}

/// Streaming SHA-256 of a file (lower-case hex).
pub fn sha256_file(path: &str) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}
