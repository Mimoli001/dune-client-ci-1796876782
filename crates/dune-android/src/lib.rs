mod engine;
mod jumpjump;
mod masterdns;
mod sockprotect;
pub use engine::AndroidSingBoxEngine;
pub use jumpjump::AndroidJumpJumpEngine;
pub use masterdns::AndroidMasterDnsVpnEngine;
pub use sockprotect::{default_socket_path, socket_path_in, FdProtectServer};

use jni::{
    objects::{GlobalRef, JObject, JValue},
    JavaVM,
};
use std::sync::OnceLock;
static JVM: OnceLock<JavaVM> = OnceLock::new();
static VPN_SERVICE_CLASS: OnceLock<GlobalRef> = OnceLock::new();

/// Initializes JNI access from the `AndroidApp` supplied to `android_main`.
///
/// NativeActivity loads this library with `dlopen`, so `JNI_OnLoad` is not
/// guaranteed to run before the engines are used. The service class is loaded
/// through the activity class loader because attached Rust threads otherwise
/// only see Android's boot class path.
///
/// # Safety
/// `vm` and `activity` must be the live pointers returned by `AndroidApp`.
pub unsafe fn initialize_jvm(
    vm: *mut std::ffi::c_void,
    activity: *mut std::ffi::c_void,
) -> Result<(), dune_domain::DuneError> {
    let vm = JavaVM::from_raw(vm.cast())
        .map_err(|error| dune_domain::DuneError::Engine(error.to_string()))?;
    let mut env = vm
        .attach_current_thread()
        .map_err(|error| dune_domain::DuneError::Engine(error.to_string()))?;
    let activity = JObject::from_raw(activity.cast());
    let loader = env
        .call_method(activity, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])
        .map_err(jni_error)?
        .l()
        .map_err(jni_error)?;
    let name = JObject::from(
        env.new_string("org.dune.client.vpn.DuneVpnService")
            .map_err(jni_error)?,
    );
    let class = env
        .call_method(
            loader,
            "loadClass",
            "(Ljava/lang/String;)Ljava/lang/Class;",
            &[JValue::Object(&name)],
        )
        .map_err(jni_error)?
        .l()
        .map_err(jni_error)?;
    let class = env.new_global_ref(class).map_err(jni_error)?;
    let _ = VPN_SERVICE_CLASS.set(class);
    drop(env);
    let _ = JVM.set(vm);
    Ok(())
}

#[no_mangle]
pub extern "system" fn JNI_OnLoad(vm: jni::JavaVM, _: *mut std::ffi::c_void) -> jni::sys::jint {
    let _ = JVM.set(vm);
    jni::sys::JNI_VERSION_1_6
}

fn jni_error(error: jni::errors::Error) -> dune_domain::DuneError {
    dune_domain::DuneError::Engine(error.to_string())
}

pub(crate) fn vpn_service_class() -> Result<&'static GlobalRef, dune_domain::DuneError> {
    VPN_SERVICE_CLASS.get().ok_or_else(|| {
        dune_domain::DuneError::Engine("Android VPN service class is not initialized".into())
    })
}

pub(crate) fn jni_env() -> Result<jni::AttachGuard<'static>, dune_domain::DuneError> {
    JVM.get()
        .ok_or_else(|| dune_domain::DuneError::Engine("Android JVM is not initialized".into()))?
        .attach_current_thread()
        .map_err(jni_error)
}
