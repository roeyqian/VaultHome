use std::{
    io,
    path::{Path, PathBuf},
};

#[derive(Clone)]
pub struct Platform {
    pub name: String,
    pub icon: slint::Image,
}

/// The configuration and its relative icon paths belong to the executable directory.
pub fn config_path() -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    Ok(exe
        .parent()
        .ok_or_else(|| io::Error::other("Executable has no directory"))?
        .join("Platforms")
        .join("Platforms.toml"))
}

pub fn load(path: &Path) -> io::Result<Vec<Platform>> {
    let source = std::fs::read_to_string(path)?;
    let table: toml::Table =
        toml::from_str(source.trim_start_matches('\u{feff}')).map_err(io::Error::other)?;
    table
        .into_iter()
        .map(|(name, value)| {
            if name.trim().is_empty() || name.len() > 150 {
                return Err(io::Error::other(
                    "Platform names must contain 1–150 UTF-8 bytes",
                ));
            }
            let icon = value.as_str().ok_or_else(|| {
                io::Error::other(format!("Platform {name:?} must have a string icon path"))
            })?;
            let icon = if icon.is_empty() {
                slint::Image::default()
            } else {
                // Decode directly so replacing an icon is not hidden by Slint's path cache.
                image::open(path.parent().unwrap_or(Path::new(".")).join(icon))
                    .map(|image| {
                        let rgba = image.to_rgba8();
                        slint::Image::from_rgba8(slint::SharedPixelBuffer::clone_from_slice(
                            rgba.as_raw(),
                            rgba.width(),
                            rgba.height(),
                        ))
                    })
                    .unwrap_or_default()
            };
            Ok(Platform { name, icon })
        })
        .collect()
}

/// Detect configuration and icon changes without rebuilding the UI while typing.
pub fn revision(path: &Path) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    match std::fs::read_to_string(path) {
        Ok(source) => {
            source.hash(&mut hash);
            if let Ok(table) = toml::from_str::<toml::Table>(source.trim_start_matches('\u{feff}'))
            {
                for value in table.values() {
                    if let Some(icon) = value.as_str() {
                        let metadata =
                            std::fs::metadata(path.parent().unwrap_or(Path::new(".")).join(icon));
                        match metadata {
                            Ok(metadata) => {
                                metadata.len().hash(&mut hash);
                                metadata.modified().ok().hash(&mut hash);
                            }
                            Err(error) => error.kind().hash(&mut hash),
                        }
                    }
                }
            }
        }
        Err(error) => error.kind().hash(&mut hash),
    }
    hash.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_preserves_spaces_in_platform_names_and_icon_paths() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Platforms.toml");
        std::fs::create_dir(dir.path().join("Icons")).unwrap();
        let icon_path = dir.path().join("Icons/Interactive Brokers.png");
        image::RgbaImage::from_pixel(2, 3, image::Rgba([255, 0, 0, 255]))
            .save(&icon_path)
            .unwrap();
        std::fs::write(
            &path,
            "\"Interactive Brokers\" = \"Icons/Interactive Brokers.png\"\n",
        )
        .unwrap();

        let platforms = load(&path).unwrap();
        assert_eq!(platforms.len(), 1);
        assert_eq!(platforms[0].name, "Interactive Brokers");
        assert_eq!(platforms[0].icon.size().width, 2);
        assert_eq!(platforms[0].icon.size().height, 3);

        let previous_revision = revision(&path);
        image::RgbaImage::from_pixel(4, 5, image::Rgba([0, 255, 0, 255]))
            .save(&icon_path)
            .unwrap();
        assert_ne!(revision(&path), previous_revision);
        let platforms = load(&path).unwrap();
        assert_eq!(platforms[0].icon.size().width, 4);
        assert_eq!(platforms[0].icon.size().height, 5);
    }

    #[test]
    fn catalog_uses_toml_order_relative_icons_and_validates_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Platforms.toml");
        std::fs::create_dir(dir.path().join("Icons")).unwrap();
        image::RgbaImage::from_pixel(2, 3, image::Rgba([255, 0, 0, 255]))
            .save(dir.path().join("Icons/icon.png"))
            .unwrap();
        std::fs::write(
            &path,
            "\u{feff}Zulu = \"Icons/icon.png\"\n\"中文 平台\" = \"missing.png\"\nAlpha = \"\"\n",
        )
        .unwrap();
        let platforms = load(&path).unwrap();
        assert_eq!(
            platforms
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            ["Zulu", "中文 平台", "Alpha"]
        );
        assert_eq!(
            (
                platforms[0].icon.size().width,
                platforms[0].icon.size().height
            ),
            (2, 3)
        );
        assert_eq!(platforms[1].icon.size().width, 0);
        assert_eq!(platforms[2].icon.size().width, 0);
        for invalid in [
            "bad = 123",
            "\"\" = \"\"",
            "[bad]",
            "bad = \"\"\nbad = \"\"",
            "bad = ",
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert!(load(&path).is_err(), "accepted: {invalid}");
        }
        std::fs::write(&path, "# empty catalog").unwrap();
        assert!(load(&path).unwrap().is_empty());
        assert_eq!(
            config_path().unwrap(),
            std::env::current_exe()
                .unwrap()
                .parent()
                .unwrap()
                .join("Platforms/Platforms.toml")
        );
    }
}
