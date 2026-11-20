//! Compiles `proto/magicdns/v1/*.proto` with protox (pure Rust) and generates tonic stubs.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = "../../../proto";
    let files = [
        "magicdns/v1/sync.proto",
        "magicdns/v1/node.proto",
        "magicdns/v1/admin.proto",
        "magicdns/v1/telemetry.proto",
    ];

    let fds = protox::compile(files, [root])?;
    tonic_prost_build::configure().compile_fds(fds)?;

    println!("cargo:rerun-if-changed={root}");
    Ok(())
}
