fn main() {
    println!("cargo:rerun-if-changed=native/macos_vision.m");
    let ocr_enabled = std::env::var_os("CARGO_FEATURE_OCR").is_some();
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if ocr_enabled && target_os == "macos" {
        cc::Build::new()
            .file("native/macos_vision.m")
            .flag("-fobjc-arc")
            .compile("redact_vision");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=Vision");
        println!("cargo:rustc-link-lib=framework=ImageIO");
        println!("cargo:rustc-link-lib=framework=CoreGraphics");
    }
}
