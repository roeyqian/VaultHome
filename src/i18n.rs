use std::{collections::BTreeMap, sync::OnceLock};
use vault_home::vault::VaultError;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Language {
    #[default]
    Chinese,
    English,
    Japanese,
}
impl Language {
    pub fn parse(code: &str) -> Option<Self> {
        match code {
            "zh" | "zh-CN" => Some(Self::Chinese),
            "en" => Some(Self::English),
            "ja" => Some(Self::Japanese),
            _ => None,
        }
    }
    pub fn index(self) -> i32 {
        match self {
            Self::Chinese => 0,
            Self::English => 1,
            Self::Japanese => 2,
        }
    }
    pub fn code(self) -> &'static str {
        ["zh-CN", "en", "ja"][self.index() as usize]
    }
    pub fn from_index(index: i32) -> Self {
        match index {
            1 => Self::English,
            2 => Self::Japanese,
            _ => Self::Chinese,
        }
    }
    pub fn text(self, key: &str) -> String {
        let catalogs = catalogs();
        catalogs[self.index() as usize]
            .get(key)
            .or_else(|| catalogs[0].get(key))
            .cloned()
            .unwrap_or_else(|| key.into())
    }
    pub fn format(self, key: &str, name: &str, value: impl std::fmt::Display) -> String {
        self.text(key)
            .replace(&format!("{{{name}}}"), &value.to_string())
    }
    pub fn error(self, error: &VaultError) -> String {
        let key = match error {
            VaultError::Authentication => "error.authentication",
            VaultError::Conflict => "error.conflict",
            VaultError::NotFound => "error.not_found",
            VaultError::Version => "error.version",
            VaultError::Format => "error.format",
            VaultError::Io(e) => return self.format("error.io", "detail", e),
            VaultError::Invalid(key) => key,
        };
        self.text(key)
    }
}
fn catalogs() -> &'static [BTreeMap<String, String>; 3] {
    static CATALOGS: OnceLock<[BTreeMap<String, String>; 3]> = OnceLock::new();
    CATALOGS.get_or_init(|| {
        [
            include_str!("../assets/lang/zh-CN.json"),
            include_str!("../assets/lang/en.json"),
            include_str!("../assets/lang/ja.json"),
        ]
        .map(|s| serde_json::from_str(s).expect("valid translation catalog"))
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    fn placeholders(s: &str) -> Vec<&str> {
        let mut result: Vec<_> = s
            .split('{')
            .skip(1)
            .filter_map(|s| s.split_once('}').map(|p| p.0))
            .collect();
        result.sort();
        result
    }
    #[test]
    fn catalogs_have_matching_keys_and_placeholders() {
        let c = catalogs();
        for catalog in &c[1..] {
            assert_eq!(
                c[0].keys().collect::<Vec<_>>(),
                catalog.keys().collect::<Vec<_>>()
            );
            for (key, value) in &c[0] {
                assert!(!catalog[key].is_empty(), "{key}");
                assert_eq!(placeholders(value), placeholders(&catalog[key]), "{key}");
            }
        }
    }
    #[test]
    fn ui_keys_exist_and_errors_are_translated() {
        let source = include_str!("../gui/app.slint");
        for tail in source.split("I18n.text(\"").skip(1) {
            let key = tail.split('"').next().unwrap();
            assert!(
                catalogs()[0].contains_key(key) || catalogs()[0].keys().any(|k| k.starts_with(key)),
                "{key}"
            );
        }
        assert_eq!(
            Language::English.error(&VaultError::Invalid("error.confirm")),
            "The passwords do not match."
        );
        assert_eq!(
            Language::Japanese.format("vault.count", "count", 3),
            "3 件のアカウント"
        );
    }
}
