use std::path::Path;

use windows::core::PCWSTR;
use windows::Win32::Graphics::Gdi::{
    CreateCompatibleDC, DeleteDC, DeleteObject, GetDC, GetDIBits, GetObjectW, ReleaseDC, BITMAP,
    BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HGDIOBJ,
};
use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
use windows::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON};
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, ICONINFO};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Extract the large shell icon of an executable and store it as a PNG.
/// Returns the destination path on success. Best-effort: failures return None.
pub fn extract_icon_png(exe_path: &str, dest_path: &Path) -> Option<String> {
    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent).ok()?;
    }
    let wide_path = wide(exe_path);
    unsafe {
        let mut shfi = SHFILEINFOW::default();
        let result = SHGetFileInfoW(
            PCWSTR(wide_path.as_ptr()),
            FILE_ATTRIBUTE_NORMAL,
            Some(&mut shfi),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        );
        if result == 0 || shfi.hIcon.is_invalid() {
            return None;
        }
        let hicon = shfi.hIcon;

        let mut icon_info = ICONINFO::default();
        if GetIconInfo(hicon, &mut icon_info).is_err() {
            let _ = DestroyIcon(hicon);
            return None;
        }

        let mut bitmap = BITMAP::default();
        let got = GetObjectW(
            HGDIOBJ(icon_info.hbmColor.0),
            std::mem::size_of::<BITMAP>() as i32,
            Some(&mut bitmap as *mut BITMAP as *mut core::ffi::c_void),
        );
        let width = bitmap.bmWidth;
        let height = bitmap.bmHeight;
        if got == 0 || width <= 0 || height <= 0 || width > 512 || height > 512 {
            let _ = DeleteObject(HGDIOBJ(icon_info.hbmColor.0));
            let _ = DeleteObject(HGDIOBJ(icon_info.hbmMask.0));
            let _ = DestroyIcon(hicon);
            return None;
        }

        let hdc_screen = GetDC(None);
        let hdc_mem = CreateCompatibleDC(Some(hdc_screen));

        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width,
                biHeight: -height, // top-down
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut pixels = vec![0u8; (width as usize) * (height as usize) * 4];
        let lines = GetDIBits(
            hdc_mem,
            icon_info.hbmColor,
            0,
            height as u32,
            Some(pixels.as_mut_ptr() as *mut core::ffi::c_void),
            &mut bmi,
            DIB_RGB_COLORS,
        );

        let _ = DeleteObject(HGDIOBJ(icon_info.hbmColor.0));
        let _ = DeleteObject(HGDIOBJ(icon_info.hbmMask.0));
        let _ = DeleteDC(hdc_mem);
        ReleaseDC(None, hdc_screen);
        let _ = DestroyIcon(hicon);

        if lines <= 0 {
            return None;
        }

        // BGRA -> RGBA. Many icons arrive with a zero alpha channel; in that
        // case derive transparency from the colour (black background = clear).
        let any_alpha = pixels.chunks_exact(4).any(|p| p[3] != 0);
        let mut rgba = vec![0u8; pixels.len()];
        for (src, dst) in pixels.chunks_exact(4).zip(rgba.chunks_exact_mut(4)) {
            let (b, g, r, a) = (src[0], src[1], src[2], src[3]);
            dst[0] = r;
            dst[1] = g;
            dst[2] = b;
            dst[3] = if any_alpha { a } else if r == 0 && g == 0 && b == 0 { 0 } else { 255 };
        }
        let image = image::RgbaImage::from_raw(width as u32, height as u32, rgba)?;
        image.save(dest_path).ok()?;
        Some(dest_path.to_string_lossy().to_string())
    }
}
