fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/stats.proto");
    println!("cargo:rerun-if-changed=proto/stats_v2ray.proto");
    println!("cargo:rerun-if-changed=proto/stats_singbox.proto");
    tonic_build::configure()
        .build_client(true)
        .build_server(false)
        .compile_protos(
            &[
                "proto/stats.proto",
                "proto/stats_v2ray.proto",
                "proto/stats_singbox.proto",
            ],
            &["proto"],
        )?;
    Ok(())
}
