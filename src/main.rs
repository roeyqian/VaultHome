#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod app;
mod i18n;
mod platforms;
slint::include_modules!();
fn main() -> Result<(), Box<dyn std::error::Error>> {
    app::run()
}
