mod app;
mod i18n;
mod platforms;
pub mod vault;

slint::include_modules!();

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    app::run()
}
