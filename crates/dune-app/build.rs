fn main() {
    slint_build::compile("ui/main.slint").expect("Slint UI compilation failed");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        println!("cargo:rerun-if-changed=src/android_cpp_compat.cpp");
        cc::Build::new()
            .cpp(true)
            .file("src/android_cpp_compat.cpp")
            .compile("dune_android_cpp_compat");
    }
}
