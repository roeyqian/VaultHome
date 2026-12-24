fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        winresource::WindowsResource::new()
            .set_icon("assets/icon.ico")
            .compile()
            .expect("compile Windows application icon");
    }

    slint_build::compile_with_config(
        "gui/app.slint",
        slint_build::CompilerConfiguration::new()
            .with_style("fluent-dark".into())
            .with_debug_info(std::env::var("PROFILE").as_deref() == Ok("debug")),
    )
    .expect("compile Slint UI");
}
