//! Minimal Android cdylib smoke test for the Cross86 translation core.
//! Built for aarch64-linux-android; proves the runtime and backend link on Android.

#![allow(missing_docs)]

/// Returns 1 when the runtime platform vtable can be produced on Android.
#[unsafe(no_mangle)]
pub extern "C" fn cross86_android_smoke() -> u32 {
    let _platform = runtime::platform::native_platform();
    1
}

/// Returns 1 when the AArch64 backend type is reachable from the Android build.
#[unsafe(no_mangle)]
pub extern "C" fn cross86_android_backend_present() -> u32 {
    let _ = core::mem::size_of::<backend_aarch64::Aarch64Backend>();
    1
}
