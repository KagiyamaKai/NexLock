use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::{Duration, Instant};

use base64::Engine;
use image::codecs::jpeg::JpegEncoder;
use image::{Rgb, RgbImage};

use crate::database::models::IntruderCapture;
use crate::database::repositories as repo;
use crate::errors::{AppError, AppResult};
use crate::util::now_iso;
use crate::Core;

static CAPTURE_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
static LAST_AUTO_CAPTURE_EPOCH: AtomicI64 = AtomicI64::new(0);
const AUTO_CAPTURE_COOLDOWN_SECS: i64 = 15;

fn captures_dir(core: &Core) -> PathBuf {
    core.data_dir.join("captures")
}

fn validate_capture_id(id: &str) -> AppResult<&str> {
    let trimmed = id.trim();
    if trimmed.len() < 8
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(AppError::Validation("Invalid capture identifier.".into()));
    }
    Ok(trimmed)
}

#[cfg(windows)]
struct ComGuard(bool);

#[cfg(windows)]
impl ComGuard {
    fn init() -> Self {
        use windows::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        Self(hr.is_ok())
    }
}

#[cfg(windows)]
impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe {
                windows::Win32::System::Com::CoUninitialize();
            }
        }
    }
}

#[cfg(windows)]
struct MfGuard(bool);

#[cfg(windows)]
impl MfGuard {
    fn startup() -> AppResult<Self> {
        use windows::Win32::Media::MediaFoundation::{MFStartup, MFSTARTUP_NOSOCKET, MF_VERSION};
        unsafe { MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET) }
            .map_err(|e| AppError::NotSupported(format!("Windows Media Foundation could not start: {e}")))?;
        Ok(Self(true))
    }
}

#[cfg(windows)]
impl Drop for MfGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe {
                let _ = windows::Win32::Media::MediaFoundation::MFShutdown();
            }
        }
    }
}

#[cfg(windows)]
struct DeviceList(*mut Option<windows::Win32::Media::MediaFoundation::IMFActivate>, u32);

#[cfg(windows)]
impl Drop for DeviceList {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let slice = std::slice::from_raw_parts_mut(self.0, self.1 as usize);
                for slot in slice {
                    drop(slot.take());
                }
                windows::Win32::System::Com::CoTaskMemFree(Some(self.0.cast()));
            }
        }
    }
}

/// Check without activating the camera LED whether at least one Windows video
/// capture device is present.
pub fn camera_available() -> bool {
    #[cfg(windows)]
    {
        use windows::Win32::Media::MediaFoundation::{
            IMFAttributes, MFCreateAttributes, MFEnumDeviceSources,
            MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE, MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID,
        };
        let _com = ComGuard::init();
        let Ok(_mf) = MfGuard::startup() else {
            return false;
        };
        unsafe {
            let mut attrs: Option<IMFAttributes> = None;
            if MFCreateAttributes(&mut attrs, 1).is_err() {
                return false;
            }
            let Some(attrs) = attrs else {
                return false;
            };
            if attrs
                .SetGUID(
                    &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE,
                    &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID,
                )
                .is_err()
            {
                return false;
            }
            let mut ptr = std::ptr::null_mut();
            let mut count = 0u32;
            if MFEnumDeviceSources(&attrs, &mut ptr, &mut count).is_err() {
                return false;
            }
            let _list = DeviceList(ptr, count);
            count > 0
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Convert raw `MFVideoFormat_RGB32` (`BGRX`) bytes into a compressed JPEG buffer.
pub(crate) fn bgrx_frame_to_jpeg(
    bytes: &[u8],
    width: u32,
    height: u32,
    stride: i32,
) -> AppResult<Vec<u8>> {
    if width == 0 || height == 0 || width > 8192 || height > 8192 {
        return Err(AppError::Internal("Camera returned invalid frame dimensions.".into()));
    }
    let row_bytes = (width as usize) * 4;
    let abs_stride = stride.unsigned_abs() as usize;
    let eff_stride = if abs_stride >= row_bytes {
        abs_stride
    } else {
        row_bytes
    };
    let needed = eff_stride.saturating_mul(height as usize);
    if bytes.len() < needed {
        return Err(AppError::Internal("Camera frame buffer was smaller than expected.".into()));
    }

    let bottom_up = stride < 0;
    let mut img = RgbImage::new(width, height);
    for y in 0..height {
        let src_y = if bottom_up { height - 1 - y } else { y } as usize;
        let row = &bytes[src_y * eff_stride..src_y * eff_stride + row_bytes];
        for x in 0..width {
            let off = (x as usize) * 4;
            // MFVideoFormat_RGB32 stores [B, G, R, X] in memory (little-endian).
            img.put_pixel(x, y, Rgb([row[off + 2], row[off + 1], row[off]]));
        }
    }

    let mut out = Vec::with_capacity(64 * 1024);
    let mut encoder = JpegEncoder::new_with_quality(&mut out, 85);
    encoder
        .encode_image(&img)
        .map_err(|e| AppError::Internal(format!("Could not encode camera image: {e}")))?;
    Ok(out)
}

#[cfg(windows)]
mod screen_flash {
    use std::ffi::c_void;
    use std::ptr;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{COLORREF, HANDLE, HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::Graphics::Gdi::{
        CreateSolidBrush, DeleteObject, FillRect, BeginPaint, EndPaint, PAINTSTRUCT,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetSystemMetrics,
        PeekMessageW, RegisterClassW, ShowWindow, TranslateMessage, MSG, PM_REMOVE,
        SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
        SW_SHOWNOACTIVATE, WM_ERASEBKGND, WM_PAINT, WNDCLASSW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
        WS_EX_TOPMOST, WS_POPUP,
    };

    const IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS: u32 = 0x0023_0498;
    const IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS: u32 = 0x0023_049C;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct DisplayBrightness {
        display_policy: u8,
        ac_brightness: u8,
        dc_brightness: u8,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn DeviceIoControl(
            h_device: *mut c_void,
            dw_io_control_code: u32,
            lp_in_buffer: *const c_void,
            n_in_buffer_size: u32,
            lp_out_buffer: *mut c_void,
            n_out_buffer_size: u32,
            lp_bytes_returned: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    fn open_lcd_handle() -> Option<*mut c_void> {
        let name: Vec<u16> = "\\\\.\\LCD\0".encode_utf16().collect();
        let h = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if h.is_null() || h == (-1isize as *mut c_void) {
            None
        } else {
            Some(h)
        }
    }

    fn get_lcd_brightness() -> Option<DisplayBrightness> {
        let h = open_lcd_handle()?;
        let mut current = DisplayBrightness {
            display_policy: 0,
            ac_brightness: 0,
            dc_brightness: 0,
        };
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                h,
                IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS,
                ptr::null(),
                0,
                (&mut current as *mut DisplayBrightness).cast(),
                std::mem::size_of::<DisplayBrightness>() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        unsafe { CloseHandle(h) };
        if ok != 0 && returned >= std::mem::size_of::<DisplayBrightness>() as u32 {
            Some(current)
        } else {
            None
        }
    }

    fn set_lcd_brightness(mut target: DisplayBrightness) {
        let Some(h) = open_lcd_handle() else {
            return;
        };
        let mut returned = 0u32;
        unsafe {
            DeviceIoControl(
                h,
                IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS,
                (&mut target as *mut DisplayBrightness).cast(),
                std::mem::size_of::<DisplayBrightness>() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            );
            CloseHandle(h);
        }
    }

    unsafe extern "system" fn flash_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_ERASEBKGND => LRESULT(1),
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let brush = CreateSolidBrush(COLORREF(0x00FF_FFFF));
                let _ = FillRect(hdc, &ps.rcPaint, brush);
                let _ = DeleteObject(brush.into());
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    fn create_white_overlay() -> Option<HWND> {
        unsafe {
            let class_name: Vec<u16> = "NEXLOCK_FLASH_OVERLAY\0".encode_utf16().collect();
            let hmod = GetModuleHandleW(None).ok()?;
            let hinst = HINSTANCE(hmod.0);
            let wc = WNDCLASSW {
                lpfnWndProc: Some(flash_wnd_proc),
                hInstance: hinst,
                lpszClassName: PCWSTR(class_name.as_ptr()),
                ..Default::default()
            };
            let _ = RegisterClassW(&wc);

            let x = GetSystemMetrics(SM_XVIRTUALSCREEN);
            let y = GetSystemMetrics(SM_YVIRTUALSCREEN);
            let cx = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
            let cy = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);

            let hwnd = CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                PCWSTR(class_name.as_ptr()),
                PCWSTR::null(),
                WS_POPUP,
                x,
                y,
                cx,
                cy,
                None,
                None,
                Some(hinst),
                None,
            )
            .ok()?;

            let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            let mut msg = MSG::default();
            for _ in 0..8 {
                if !PeekMessageW(&mut msg, Some(hwnd), 0, 0, PM_REMOVE).as_bool() {
                    break;
                }
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            let _ = HANDLE(hwnd.0);
            Some(hwnd)
        }
    }

    /// Boosts internal LCD brightness to 100% and covers the virtual screen
    /// with a pure-white topmost overlay during fast webcam capture, then
    /// restores brightness and closes the overlay immediately on drop.
    pub struct FlashGuard {
        prev_brightness: Option<DisplayBrightness>,
        hwnd: Option<HWND>,
    }

    impl FlashGuard {
        pub fn activate() -> Self {
            let prev_brightness = get_lcd_brightness();
            if let Some(prev) = prev_brightness {
                // Policy 3 = apply to both AC and DC immediately.
                set_lcd_brightness(DisplayBrightness {
                    display_policy: prev.display_policy.max(3),
                    ac_brightness: 100,
                    dc_brightness: 100,
                });
            }
            let hwnd = create_white_overlay();
            // Brief settle so the white screen illuminates before reading frames.
            std::thread::sleep(std::time::Duration::from_millis(60));
            Self {
                prev_brightness,
                hwnd,
            }
        }
    }

    impl Drop for FlashGuard {
        fn drop(&mut self) {
            if let Some(hwnd) = self.hwnd.take() {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            }
            if let Some(prev) = self.prev_brightness.take() {
                set_lcd_brightness(prev);
            }
        }
    }
}

#[cfg(windows)]
fn capture_jpeg_frame() -> AppResult<Vec<u8>> {
    use windows::Win32::Media::MediaFoundation::{
        IMFAttributes, IMFMediaSource, IMFSample, MFCreateAttributes, MFCreateMediaType,
        MFCreateSourceReaderFromMediaSource, MFEnumDeviceSources, MFMediaType_Video,
        MFVideoFormat_RGB32, MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE,
        MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID, MF_MT_DEFAULT_STRIDE, MF_MT_FRAME_SIZE,
        MF_MT_MAJOR_TYPE, MF_MT_SUBTYPE, MF_SOURCE_READERF_ENDOFSTREAM,
        MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, MF_SOURCE_READER_FIRST_VIDEO_STREAM,
    };

    let _com = ComGuard::init();
    let _mf = MfGuard::startup()?;

    unsafe {
        let mut dev_attrs: Option<IMFAttributes> = None;
        MFCreateAttributes(&mut dev_attrs, 1)
            .map_err(|e| AppError::NotSupported(format!("Camera enumeration attributes failed: {e}")))?;
        let dev_attrs = dev_attrs.ok_or_else(|| AppError::Internal("Empty attribute bag.".into()))?;
        dev_attrs
            .SetGUID(
                &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE,
                &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID,
            )
            .map_err(|e| AppError::NotSupported(format!("Camera query failed: {e}")))?;

        let mut ptr = std::ptr::null_mut();
        let mut count = 0u32;
        MFEnumDeviceSources(&dev_attrs, &mut ptr, &mut count)
            .map_err(|e| AppError::NotSupported(format!("Could not list cameras: {e}")))?;
        let _devices = DeviceList(ptr, count);
        if count == 0 || ptr.is_null() {
            return Err(AppError::NotSupported("No webcam device was found on this computer.".into()));
        }

        let activate = (*ptr)
            .as_ref()
            .ok_or_else(|| AppError::NotSupported("No active camera handle available.".into()))?;
        let source: IMFMediaSource = activate
            .ActivateObject()
            .map_err(|e| AppError::NotSupported(format!("Camera access was denied or busy: {e}")))?;

        struct SourceShutdown(IMFMediaSource);
        impl Drop for SourceShutdown {
            fn drop(&mut self) {
                unsafe {
                    let _ = self.0.Shutdown();
                }
            }
        }
        let _source_guard = SourceShutdown(source.clone());

        let mut reader_attrs: Option<IMFAttributes> = None;
        MFCreateAttributes(&mut reader_attrs, 1)
            .map_err(|e| AppError::Internal(format!("Could not allocate reader attributes: {e}")))?;
        if let Some(ra) = &reader_attrs {
            let _ = ra.SetUINT32(&MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, 1);
        }

        let reader = MFCreateSourceReaderFromMediaSource(&source, reader_attrs.as_ref())
            .map_err(|e| AppError::NotSupported(format!("Could not open camera stream: {e}")))?;

        let stream_idx = MF_SOURCE_READER_FIRST_VIDEO_STREAM.0 as u32;
        let desired = MFCreateMediaType()
            .map_err(|e| AppError::Internal(format!("Could not create media type: {e}")))?;
        desired
            .SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
            .map_err(|e| AppError::Internal(format!("Could not set video major type: {e}")))?;
        desired
            .SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_RGB32)
            .map_err(|e| AppError::Internal(format!("Could not set RGB32 subtype: {e}")))?;
        reader
            .SetCurrentMediaType(stream_idx, None, &desired)
            .map_err(|e| AppError::NotSupported(format!("Camera does not support RGB32 conversion: {e}")))?;

        let current = reader
            .GetCurrentMediaType(stream_idx)
            .map_err(|e| AppError::Internal(format!("Could not inspect negotiated camera format: {e}")))?;
        let packed = current
            .GetUINT64(&MF_MT_FRAME_SIZE)
            .map_err(|e| AppError::Internal(format!("Could not read camera resolution: {e}")))?;
        let width = (packed >> 32) as u32;
        let height = (packed & 0xFFFF_FFFF) as u32;
        let stride = current
            .GetUINT32(&MF_MT_DEFAULT_STRIDE)
            .map(|v| v as i32)
            .unwrap_or((width * 4) as i32);

        // Turn up brightness and flash pure white right as the camera is ready,
        // then snap fast and immediately restore via Drop.
        let _flash = screen_flash::FlashGuard::activate();
        let started = Instant::now();
        let mut last_frame: Option<Vec<u8>> = None;
        let mut valid_frames = 0u32;

        // Fast flash capture: grab just a couple frames while the screen is
        // lit bright white at max brightness, keeping the flash brief.
        for _ in 0..8 {
            if started.elapsed() > Duration::from_millis(900) && last_frame.is_some() {
                break;
            }
            let mut flags = 0u32;
            let mut sample: Option<IMFSample> = None;
            if reader
                .ReadSample(stream_idx, 0, None, Some(&mut flags), None, Some(&mut sample))
                .is_err()
            {
                break;
            }
            if (flags & (MF_SOURCE_READERF_ENDOFSTREAM.0 as u32)) != 0 {
                break;
            }
            if let Some(s) = sample {
                if let Ok(buf) = s.ConvertToContiguousBuffer() {
                    let mut raw_ptr = std::ptr::null_mut();
                    let mut cur_len = 0u32;
                    if buf.Lock(&mut raw_ptr, None, Some(&mut cur_len)).is_ok() {
                        if !raw_ptr.is_null() && cur_len > 0 {
                            let slice = std::slice::from_raw_parts(raw_ptr, cur_len as usize);
                            last_frame = Some(slice.to_vec());
                            valid_frames += 1;
                        }
                        let _ = buf.Unlock();
                    }
                }
            } else {
                std::thread::sleep(Duration::from_millis(15));
            }
            if valid_frames >= 3 {
                break;
            }
        }

        let frame = last_frame
            .ok_or_else(|| AppError::NotSupported("Camera did not deliver a video frame.".into()))?;
        bgrx_frame_to_jpeg(&frame, width, height, stride)
    }
}

#[cfg(not(windows))]
fn capture_jpeg_frame() -> AppResult<Vec<u8>> {
    Err(AppError::NotSupported(
        "Intruder camera capture is only supported on Windows.".into(),
    ))
}

/// Encrypt and persist a JPEG capture in `<data_dir>/captures`, pruning any
/// older captures beyond `retention_limit`.
pub(crate) fn store_capture_bytes(
    core: &Core,
    jpeg_bytes: &[u8],
    reason: &str,
    retention_limit: usize,
) -> AppResult<IntruderCapture> {
    let dir = captures_dir(core);
    fs::create_dir_all(&dir)?;

    let id = uuid::Uuid::new_v4().to_string();
    let captured_at = now_iso();
    let meta = IntruderCapture {
        id: id.clone(),
        file_name: format!("{id}.jpg"),
        captured_at,
        size_bytes: jpeg_bytes.len() as u64,
        reason: reason.to_string(),
    };

    let enc = core.vault.encrypt(jpeg_bytes)?;
    fs::write(dir.join(format!("{id}.enc")), enc)?;
    let json_bytes = serde_json::to_vec(&meta)
        .map_err(|e| AppError::Internal(format!("Could not encode capture metadata: {e}")))?;
    fs::write(dir.join(format!("{id}.json")), json_bytes)?;

    prune_excess_captures(&dir, retention_limit.clamp(1, 100));
    Ok(meta)
}

fn prune_excess_captures(dir: &Path, retention_limit: usize) {
    let mut items = load_capture_metadata(dir);
    if items.len() <= retention_limit {
        return;
    }
    // `load_capture_metadata` returns newest-first; delete from the tail.
    for old in items.drain(retention_limit..) {
        let _ = fs::remove_file(dir.join(format!("{}.enc", old.id)));
        let _ = fs::remove_file(dir.join(format!("{}.json", old.id)));
    }
}

fn load_capture_metadata(dir: &Path) -> Vec<IntruderCapture> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = fs::read(&path) else {
            continue;
        };
        let Ok(meta) = serde_json::from_slice::<IntruderCapture>(&raw) else {
            continue;
        };
        if validate_capture_id(&meta.id).is_err() {
            continue;
        }
        if !dir.join(format!("{}.enc", meta.id)).is_file() {
            continue;
        }
        out.push(meta);
    }
    out.sort_by(|a, b| b.captured_at.cmp(&a.captured_at));
    out
}

/// Synchronously capture a webcam frame, store it encrypted at rest, log an
/// audit event, and enforce retention.
pub fn capture_and_store(
    core: &Core,
    user_id: Option<i64>,
    reason: &str,
    retention_limit: usize,
) -> AppResult<IntruderCapture> {
    let jpeg = capture_jpeg_frame()?;
    let meta = store_capture_bytes(core, &jpeg, reason, retention_limit)?;
    let conn = core.db.lock();
    let _ = repo::insert_event(
        &conn,
        &repo::NewEvent {
            user_id,
            event_type: "intruder_captured",
            severity: "warning",
            description: &format!("Intruder webcam photo captured ({reason})."),
            app_id: None,
            metadata: Some(&format!(
                "{{\"captureId\":\"{}\",\"sizeBytes\":{}}}",
                meta.id, meta.size_bytes
            )),
        },
    );
    Ok(meta)
}

/// Send an intruder alert email via the user's configured SMTP server,
/// attaching the JPEG snapshot when available. Respects notification prefs
/// (`email_enabled` and `suspicious_activity`) and never throws.
fn maybe_email_intruder_alert(
    core: &Core,
    user_id: Option<i64>,
    reason: &str,
    captured_at: &str,
    jpeg_bytes: Option<&[u8]>,
    file_name: Option<&str>,
) {
    if !crate::email::smtp::smtp_configured(core) {
        return;
    }
    let Some((uid, email, allowed)) = ({
        let conn = core.db.lock();
        let user = user_id
            .and_then(|id| repo::get_user_by_id(&conn, id).ok().flatten())
            .or_else(|| repo::get_user(&conn).ok().flatten());
        user.map(|u| {
            let allowed = repo::get_notification_prefs(&conn, u.id)
                .map(|p| p.email_enabled && p.suspicious_activity)
                .unwrap_or(true);
            (u.id, u.email, allowed)
        })
    }) else {
        return;
    };
    if !allowed {
        return;
    }
    let attached = jpeg_bytes.is_some();
    let content = crate::email::templates::intruder_alert_email(reason, captured_at, attached);
    let attachment = match (jpeg_bytes, file_name) {
        (Some(bytes), Some(name)) => Some((name, "image/jpeg", bytes)),
        _ => None,
    };
    let outcome = crate::email::smtp::send_and_record_with_attachment(
        core,
        Some(uid),
        "intruder_alert",
        &email,
        &content.subject,
        &content.text,
        &content.html,
        attachment,
    );
    let conn = core.db.lock();
    if outcome.sent {
        let _ = repo::insert_event(
            &conn,
            &repo::NewEvent {
                user_id: Some(uid),
                event_type: "intruder_email_sent",
                severity: "warning",
                description: if attached {
                    "Intruder alert email with webcam photo sent via SMTP."
                } else {
                    "Intruder alert email sent via SMTP (no webcam photo available)."
                },
                app_id: None,
                metadata: None,
            },
        );
    } else if let Some(err) = outcome.error {
        let _ = repo::insert_event(
            &conn,
            &repo::NewEvent {
                user_id: Some(uid),
                event_type: "intruder_email_failed",
                severity: "info",
                description: &format!("Intruder alert email could not be sent: {err}"),
                app_id: None,
                metadata: None,
            },
        );
    }
}

/// Capture a webcam frame (with brightness boost + white-screen flash),
/// store it encrypted locally, and email it via configured SMTP to test the
/// full intruder-alert pipeline. Returns `(meta, email_sent, email_error)`.
pub fn capture_and_email_test(
    core: &Core,
    user_id: i64,
    retention_limit: usize,
) -> AppResult<(IntruderCapture, bool, Option<String>)> {
    if !crate::email::smtp::smtp_configured(core) {
        return Err(AppError::Email(
            "Configure and save SMTP settings first before sending a test photo alert.".into(),
        ));
    }
    let email = {
        let conn = core.db.lock();
        repo::get_user_by_id(&conn, user_id)?
            .ok_or_else(|| AppError::NotFound("Account not found.".into()))?
            .email
    };
    let jpeg = capture_jpeg_frame()?;
    let reason = "Manual intruder email alert test";
    let meta = store_capture_bytes(core, &jpeg, reason, retention_limit)?;
    {
        let conn = core.db.lock();
        let _ = repo::insert_event(
            &conn,
            &repo::NewEvent {
                user_id: Some(user_id),
                event_type: "intruder_captured",
                severity: "info",
                description: "Test intruder webcam photo captured.",
                app_id: None,
                metadata: Some(&format!(
                    "{{\"captureId\":\"{}\",\"sizeBytes\":{}}}",
                    meta.id, meta.size_bytes
                )),
            },
        );
    }
    let content = crate::email::templates::intruder_alert_email(reason, &meta.captured_at, true);
    let outcome = crate::email::smtp::send_and_record_with_attachment(
        core,
        Some(user_id),
        "intruder_alert_test",
        &email,
        &content.subject,
        &content.text,
        &content.html,
        Some((&meta.file_name, "image/jpeg", &jpeg)),
    );
    Ok((meta, outcome.sent, outcome.error))
}

/// Trigger a local webcam capture on a background thread without blocking
/// authentication UI responses. Enforces single-flight & a short cooldown.
/// When SMTP is already configured, emails the captured JPEG snapshot to the
/// registered account email address.
pub fn capture_intruder_async(
    data_dir: &Path,
    user_id: Option<i64>,
    reason: String,
    retention_limit: usize,
) {
    let now_secs = chrono::Utc::now().timestamp();
    let last = LAST_AUTO_CAPTURE_EPOCH.load(Ordering::Relaxed);
    if now_secs - last < AUTO_CAPTURE_COOLDOWN_SECS {
        return;
    }
    if CAPTURE_IN_PROGRESS
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    LAST_AUTO_CAPTURE_EPOCH.store(now_secs, Ordering::Relaxed);

    let dir = data_dir.to_path_buf();
    let _ = std::thread::Builder::new()
        .name("nexlock-intruder-capture".into())
        .spawn(move || {
            struct ResetGuard;
            impl Drop for ResetGuard {
                fn drop(&mut self) {
                    CAPTURE_IN_PROGRESS.store(false, Ordering::SeqCst);
                }
            }
            let _guard = ResetGuard;
            let Ok(core) = Core::open(&dir) else {
                return;
            };
            match capture_jpeg_frame() {
                Ok(jpeg) => match store_capture_bytes(&core, &jpeg, &reason, retention_limit) {
                    Ok(meta) => {
                        {
                            let conn = core.db.lock();
                            let _ = repo::insert_event(
                                &conn,
                                &repo::NewEvent {
                                    user_id,
                                    event_type: "intruder_captured",
                                    severity: "warning",
                                    description: &format!("Intruder webcam photo captured ({reason})."),
                                    app_id: None,
                                    metadata: Some(&format!(
                                        "{{\"captureId\":\"{}\",\"sizeBytes\":{}}}",
                                        meta.id, meta.size_bytes
                                    )),
                                },
                            );
                        }
                        maybe_email_intruder_alert(
                            &core,
                            user_id,
                            &reason,
                            &meta.captured_at,
                            Some(&jpeg),
                            Some(&meta.file_name),
                        );
                    }
                    Err(err) => {
                        let conn = core.db.lock();
                        let _ = repo::insert_event(
                            &conn,
                            &repo::NewEvent {
                                user_id,
                                event_type: "intruder_capture_failed",
                                severity: "info",
                                description: &format!("Intruder capture skipped: {err}"),
                                app_id: None,
                                metadata: None,
                            },
                        );
                        drop(conn);
                        maybe_email_intruder_alert(&core, user_id, &reason, &now_iso(), None, None);
                    }
                },
                Err(err) => {
                    let conn = core.db.lock();
                    let _ = repo::insert_event(
                        &conn,
                        &repo::NewEvent {
                            user_id,
                            event_type: "intruder_capture_failed",
                            severity: "info",
                            description: &format!("Intruder capture skipped: {err}"),
                            app_id: None,
                            metadata: None,
                        },
                    );
                    drop(conn);
                    maybe_email_intruder_alert(&core, user_id, &reason, &now_iso(), None, None);
                }
            }
        });
}

/// List stored intruder captures (newest first).
pub fn list_captures(core: &Core) -> AppResult<Vec<IntruderCapture>> {
    Ok(load_capture_metadata(&captures_dir(core)))
}

/// Decrypt a stored intruder capture and return a `data:image/jpeg;base64,...`
/// URI for viewing inside the unlocked NEXLOCK UI.
pub fn read_capture_data_url(core: &Core, id: &str) -> AppResult<String> {
    let id = validate_capture_id(id)?;
    let enc_path = captures_dir(core).join(format!("{id}.enc"));
    if !enc_path.is_file() {
        return Err(AppError::NotFound("Intruder capture not found.".into()));
    }
    let encrypted = fs::read(enc_path)?;
    let jpeg = core.vault.decrypt(&encrypted)?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(jpeg);
    Ok(format!("data:image/jpeg;base64,{b64}"))
}

/// Delete one stored intruder capture.
pub fn delete_capture(core: &Core, id: &str) -> AppResult<()> {
    let id = validate_capture_id(id)?;
    let dir = captures_dir(core);
    let _ = fs::remove_file(dir.join(format!("{id}.enc")));
    let _ = fs::remove_file(dir.join(format!("{id}.json")));
    Ok(())
}

/// Delete all stored intruder captures and return how many were removed.
pub fn clear_captures(core: &Core) -> AppResult<usize> {
    let dir = captures_dir(core);
    let items = load_capture_metadata(&dir);
    let count = items.len();
    for item in items {
        let _ = fs::remove_file(dir.join(format!("{}.enc", item.id)));
        let _ = fs::remove_file(dir.join(format!("{}.json", item.id)));
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bgrx_frame_to_jpeg_handles_top_down_and_bottom_up_strides() {
        let w = 8u32;
        let h = 6u32;
        let buf = vec![0x7fu8; (w * h * 4) as usize];
        let jpg_top = bgrx_frame_to_jpeg(&buf, w, h, (w * 4) as i32).expect("top-down jpeg");
        assert!(jpg_top.starts_with(&[0xff, 0xd8]));
        let jpg_bot = bgrx_frame_to_jpeg(&buf, w, h, -((w * 4) as i32)).expect("bottom-up jpeg");
        assert!(jpg_bot.starts_with(&[0xff, 0xd8]));
    }

    #[test]
    fn stores_decrypts_prunes_and_deletes_encrypted_captures() {
        let temp = tempfile::tempdir().unwrap();
        let core = Core::open(temp.path()).unwrap();

        let img = RgbImage::from_pixel(4, 4, Rgb([10, 120, 220]));
        let mut jpeg = Vec::new();
        JpegEncoder::new_with_quality(&mut jpeg, 80)
            .encode_image(&img)
            .unwrap();

        for i in 0..4 {
            std::thread::sleep(Duration::from_millis(5));
            let _ = store_capture_bytes(&core, &jpeg, &format!("attempt {i}"), 2).unwrap();
        }

        let listed = list_captures(&core).unwrap();
        assert_eq!(listed.len(), 2);
        assert!(listed[0].captured_at >= listed[1].captured_at);

        // Raw file must not leak JPEG header unencrypted on disk.
        let on_disk = fs::read(captures_dir(&core).join(format!("{}.enc", listed[0].id))).unwrap();
        assert!(!on_disk.starts_with(&[0xff, 0xd8]));

        let data_url = read_capture_data_url(&core, &listed[0].id).unwrap();
        assert!(data_url.starts_with("data:image/jpeg;base64,"));

        // Reject path traversal.
        assert!(read_capture_data_url(&core, "../key.bin").is_err());

        delete_capture(&core, &listed[0].id).unwrap();
        assert_eq!(list_captures(&core).unwrap().len(), 1);
        assert_eq!(clear_captures(&core).unwrap(), 1);
        assert!(list_captures(&core).unwrap().is_empty());
    }
}
