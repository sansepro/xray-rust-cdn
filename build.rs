fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = tonic_prost_build::Config::new();
    cfg.protoc_executable(protoc_bin_vendored::protoc_bin_path()?);
    cfg.include_file("types.rs");
    tonic_prost_build::configure()
        .build_client(true)
        .generate_default_stubs(true)
        .compile_with_config(
            cfg,
            &[
                "proto/app/stats/command/command.proto",
                "proto/app/log/command/config.proto",
                "proto/app/proxyman/command/command.proto",
                "proto/proxy/vless/account.proto",
                "proto/proxy/vless/encoding/addons.proto",
            ],
            &["proto"],
        )?;
    Ok(())
}
