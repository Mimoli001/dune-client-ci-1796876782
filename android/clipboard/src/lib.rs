#[cfg(not(target_os = "android"))]
pub use upstream::*;

#[cfg(target_os = "android")]
mod imp {
    use jni::{
        objects::{JObject, JValue},
        JNIEnv, JavaVM,
    };
    use std::{borrow::Cow, fmt, mem::ManuallyDrop};

    #[derive(Debug)]
    pub struct Error(String);

    impl fmt::Display for Error {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str(&self.0)
        }
    }

    impl std::error::Error for Error {}

    impl From<jni::errors::Error> for Error {
        fn from(error: jni::errors::Error) -> Self {
            Self(error.to_string())
        }
    }

    pub struct Clipboard;

    impl Clipboard {
        pub fn new() -> Result<Self, Error> {
            with_android_env(|_, _| Ok(()))?;
            Ok(Self)
        }

        pub fn set_text<'a, T: Into<Cow<'a, str>>>(&mut self, text: T) -> Result<(), Error> {
            let text = text.into().into_owned();
            with_android_env(|env, activity| {
                // android_context() owns this global reference. ManuallyDrop keeps the
                // JObject wrapper from releasing it when this clipboard call returns.
                let activity = ManuallyDrop::new(unsafe { JObject::from_raw(activity) });
                let service_name = env.new_string("clipboard")?;
                let manager = env
                    .call_method(
                        &*activity,
                        "getSystemService",
                        "(Ljava/lang/String;)Ljava/lang/Object;",
                        &[JValue::Object(&service_name)],
                    )?
                    .l()?;
                if manager.is_null() {
                    return Err(Error("Android clipboard service is unavailable".into()));
                }

                let label = env.new_string("Dune subscription")?;
                let text = env.new_string(text)?;
                let clip = env
                    .call_static_method(
                        "android/content/ClipData",
                        "newPlainText",
                        "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Landroid/content/ClipData;",
                        &[JValue::Object(&label), JValue::Object(&text)],
                    )?
                    .l()?;
                env.call_method(
                    manager,
                    "setPrimaryClip",
                    "(Landroid/content/ClipData;)V",
                    &[JValue::Object(&clip)],
                )?;
                Ok(())
            })
        }
    }

    fn with_android_env<T>(
        operation: impl FnOnce(&mut JNIEnv, jni::sys::jobject) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let context = ndk_context::android_context();
        let activity: jni::sys::jobject = context.context().cast();
        if context.vm().is_null() || activity.is_null() {
            return Err(Error("Android application context is unavailable".into()));
        }
        let vm = unsafe { JavaVM::from_raw(context.vm().cast()) }?;
        let mut env = vm.attach_current_thread()?;
        operation(&mut env, activity)
    }
}

#[cfg(target_os = "android")]
pub use imp::*;
