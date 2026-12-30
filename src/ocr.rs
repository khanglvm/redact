use crate::error::RedactError;
use std::path::Path;

/// Supported image extensions for opt-in OCR extraction.
pub const IMAGE_EXTENSIONS: &[&str] = &["png", "jpg", "jpeg", "webp", "tif", "tiff", "bmp", "heic"];

pub fn is_image_path(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .is_some_and(|ext| IMAGE_EXTENSIONS.contains(&ext.as_str()))
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn redact_vision_ocr_file(path_cstr: *const std::ffi::c_char) -> *mut std::ffi::c_char;
    fn redact_vision_free(ptr: *mut std::ffi::c_char);
}

/// Extracts text from an image file using Apple Vision on macOS or `tesseract` on Linux/Windows.
pub fn ocr_image_file(path: &Path) -> Result<String, RedactError> {
    if !path.exists() {
        return Err(RedactError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("image file not found: {}", path.display()),
        )));
    }

    #[cfg(target_os = "macos")]
    {
        use std::ffi::{CStr, CString};
        let path_str = path
            .to_str()
            .ok_or_else(|| RedactError::Config("image path is not valid UTF-8".into()))?;
        let cstr = CString::new(path_str)
            .map_err(|_| RedactError::Config("image path contains NUL byte".into()))?;
        let ptr = unsafe { redact_vision_ocr_file(cstr.as_ptr()) };
        if ptr.is_null() {
            return Err(RedactError::Config(format!(
                "Apple Vision OCR could not decode image: {}",
                path.display()
            )));
        }
        let text = unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { redact_vision_free(ptr) };
        Ok(text)
    }

    #[cfg(not(target_os = "macos"))]
    {
        use std::process::Command;
        let out = Command::new("tesseract")
            .arg(path)
            .arg("stdout")
            .arg("--psm")
            .arg("3")
            .output()
            .map_err(|e| {
                RedactError::Config(format!(
                    "OCR on this OS requires `tesseract` on PATH ({e})"
                ))
            })?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(RedactError::Config(format!("tesseract failed: {}", err.trim())));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}
