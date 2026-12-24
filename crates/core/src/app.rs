use crate::vault::{self, Account, PasswordInput, Profile, Session, Store, VaultData};
use crate::{
    AccountRow, AppWindow, DetailRow, I18n, NavRow, PasswordRow, ProfileRow, i18n::Language,
};
use chrono::{DateTime, Local, Utc};
use slint::{ComponentHandle, ModelRc, VecModel};
use std::{cell::RefCell, rc::Rc};
use std::{
    collections::BTreeSet,
    path::PathBuf,
    sync::mpsc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

use crate::platforms::{self, Platform};

#[derive(Clone, PartialEq)]
enum Filter {
    Platform(String),
}
enum Page {
    Home,
    Create,
    Unlock(Profile),
}
enum Dialog {
    Account(Box<Account>, bool),
    Delete(String),
    DeleteProfile(String),
    Security {
        current: Vec<PasswordInput>,
        replacement: Vec<PasswordInput>,
    },
}
enum JobResponse {
    Open(vault::Result<Session>),
    Rekey(Session, vault::Result<()>),
}

enum Message {
    Key(&'static str),
    Formatted(&'static str, &'static str, String),
    Vault(vault::VaultError),
    Io(std::io::Error),
}
impl Message {
    fn render(&self, language: Language) -> String {
        match self {
            Self::Key(key) => language.text(key),
            Self::Formatted(key, argument, value) => language.format(key, argument, value),
            Self::Vault(error) => language.error(error),
            Self::Io(error) => language.format("error.io", "detail", error),
        }
    }
}
impl From<&'static str> for Message {
    fn from(key: &'static str) -> Self {
        Self::Key(key)
    }
}
impl From<vault::VaultError> for Message {
    fn from(error: vault::VaultError) -> Self {
        Self::Vault(error)
    }
}
impl From<std::io::Error> for Message {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Physical pixels, independent of the application's custom UI scaling.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct WindowState {
    size: [u32; 2],
    #[serde(default)]
    position: Option<[i32; 2]>,
    #[serde(default)]
    maximized: bool,
    #[serde(default)]
    fullscreen: bool,
}

impl WindowState {
    fn from_preferences(value: &serde_json::Value) -> Option<Self> {
        let state: Self = serde_json::from_value(value.clone()).ok()?;
        state
            .size
            .iter()
            .all(|n| (1..=32768).contains(n))
            .then_some(state)
    }

    fn capture(window: &slint::Window, previous: Option<&Self>) -> Option<Self> {
        use slint::winit_030::WinitWindowAccessor;
        window.with_winit_window(|native| {
            if native.is_minimized() == Some(true) {
                return None;
            }
            let size = native.inner_size();
            if size.width == 0 || size.height == 0 {
                return None;
            }
            let mut state = previous.cloned().unwrap_or(Self {
                size: [1280, 820],
                position: None,
                maximized: false,
                fullscreen: false,
            });
            state.fullscreen = native.fullscreen().is_some();
            state.maximized = native.is_maximized();
            if !state.fullscreen && !state.maximized {
                state.size = [size.width, size.height];
                state.position = native.outer_position().ok().map(|p| [p.x, p.y]);
            }
            Some(state)
        })?
    }

    fn restore(&self, window: &slint::Window) {
        use slint::winit_030::{WinitWindowAccessor, winit::dpi::PhysicalPosition};
        window.with_winit_window(|native| {
            if let Some(position) = self.position {
                // Keep the title bar reachable after disconnecting a monitor.
                let reachable = native.available_monitors().any(|monitor| {
                    let origin = monitor.position();
                    let size = monitor.size();
                    title_bar_visible(
                        position,
                        self.size,
                        [origin.x, origin.y],
                        [size.width, size.height],
                    )
                });
                if reachable {
                    native.set_outer_position(PhysicalPosition::new(position[0], position[1]));
                }
            }
        });
        window.set_maximized(self.maximized);
        window.set_fullscreen(self.fullscreen);
    }
}

fn title_bar_visible(
    position: [i32; 2],
    size: [u32; 2],
    origin: [i32; 2],
    monitor: [u32; 2],
) -> bool {
    let [x, y] = position.map(i64::from);
    let [mx, my] = origin.map(i64::from);
    let visible_width = (x + i64::from(size[0])).min(mx + i64::from(monitor[0])) - x.max(mx);
    visible_width >= i64::from(size[0].min(64)) && y >= my && y + 32 <= my + i64::from(monitor[1])
}

pub struct VaultApp {
    platforms: Vec<Platform>,
    platforms_path: Option<PathBuf>,
    platforms_error: Option<std::io::Error>,
    platforms_checked: Instant,
    platforms_revision: Option<u64>,
    store: Option<Store>,
    startup_error: Option<Message>,
    profiles: Vec<Profile>,
    session: Option<Session>,
    page: Page,
    profile_name: String,
    credentials: Vec<PasswordInput>,
    filter: Filter,
    search: String,
    selected: Option<String>,
    dialog: Option<Dialog>,
    job: Option<mpsc::Receiver<JobResponse>>,
    error: Option<Message>,
    notice: Option<(Message, Instant)>,
    show_auth_passwords: bool,
    copied: Option<Zeroizing<String>>,
    confirm_exit: bool,
    allow_exit: bool,
    demo: bool,
    _demo_dir: Option<tempfile::TempDir>,
    language: Language,
    settings_path: Option<PathBuf>,
    window_state: Option<WindowState>,
    window_state_changed: Option<Instant>,
    /// Per-profile (platforms, accounts) counts cached after unlock. Counts only.
    stats: std::collections::BTreeMap<String, (usize, usize)>,
}

impl VaultApp {
    pub fn new(args: &[String]) -> Self {
        let demo = args.iter().any(|a| a == "--demo");
        let demo_dir = demo.then(tempfile::tempdir).transpose();
        let mut startup_error = None;
        let demo_dir = match demo_dir {
            Ok(dir) => dir,
            Err(e) => {
                startup_error = Some(e.into());
                None
            }
        };
        let path = if let Some(dir) = &demo_dir {
            Some(dir.path().join("demo.dat"))
        } else if demo {
            None
        } else if let Some(pos) = args.iter().position(|a| a == "--data-dir") {
            args.get(pos + 1)
                .map(|p| PathBuf::from(p).join("VaultHome.dat"))
        } else {
            directories::ProjectDirs::from("com", "RoeyQian", "VaultHome")
                .map(|d| d.data_local_dir().join("VaultHome.dat"))
        };
        let store = path.and_then(|p| match Store::new(p) {
            Ok(s) => Some(s),
            Err(e) => {
                startup_error = Some(e.into());
                None
            }
        });
        if store.is_none() && startup_error.is_none() {
            startup_error = Some("error.no_path".into());
        }
        let profiles = store.as_ref().map(|s| s.profiles()).transpose();
        let profiles = match profiles {
            Ok(p) => p.unwrap_or_default(),
            Err(e) => {
                startup_error = Some(e.into());
                Vec::new()
            }
        };
        let settings_path = store
            .as_ref()
            .filter(|_| !demo)
            .map(|s| s.path.with_file_name("preferences.json"));
        let saved_prefs = settings_path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
        let window_state = saved_prefs
            .as_ref()
            .and_then(|v| WindowState::from_preferences(&v["window"]));
        let saved_language = saved_prefs
            .as_ref()
            .and_then(|v| v["language"].as_str().and_then(Language::parse));
        let stats = saved_prefs
            .as_ref()
            .and_then(|v| v["stats"].as_object())
            .map(|m| {
                m.iter()
                    .filter_map(|(id, v)| {
                        Some((
                            id.clone(),
                            (v[0].as_u64()? as usize, v[1].as_u64()? as usize),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let language = args
            .iter()
            .position(|a| a == "--lang")
            .and_then(|i| args.get(i + 1))
            .and_then(|s| Language::parse(s))
            .or(saved_language)
            .unwrap_or_default();
        let platforms_path = platforms::config_path().ok();
        let loaded = platforms_path.as_ref().map_or_else(
            || {
                Err(std::io::Error::other(
                    "Cannot locate Platforms/Platforms.toml",
                ))
            },
            |p| platforms::load(p),
        );
        let (platforms, platforms_error) = match loaded {
            Ok(platforms) => (platforms, None),
            Err(error) => (Vec::new(), Some(error)),
        };
        let filter = Filter::Platform(
            platforms
                .first()
                .map(|p| p.name.clone())
                .unwrap_or_default(),
        );
        let mut app = Self {
            platforms,
            platforms_path,
            platforms_error,
            platforms_checked: Instant::now(),
            platforms_revision: None,
            store,
            startup_error,
            profiles,
            session: None,
            page: Page::Home,
            profile_name: String::new(),
            credentials: Vec::new(),
            filter,
            search: String::new(),
            selected: None,
            dialog: None,
            job: None,
            error: None,
            notice: None,
            show_auth_passwords: false,
            copied: None,
            confirm_exit: false,
            allow_exit: false,
            demo,
            _demo_dir: demo_dir,
            language,
            settings_path,
            window_state,
            window_state_changed: None,
            stats,
        };
        if demo && app.startup_error.is_none() {
            match app.seed_demo() {
                Ok(()) => {}
                Err(e) => app.startup_error = Some(e.into()),
            }
            if let Some(view) = args
                .iter()
                .position(|a| a == "--demo-view")
                .and_then(|i| args.get(i + 1))
            {
                match view.as_str() {
                    "home" => {
                        app.session = None;
                    }
                    "create" => {
                        app.session = None;
                        app.begin_create();
                        app.profile_name = app.language.text("demo.view_profile_name");
                        app.credentials.push(PasswordInput::empty(
                            app.language.text("demo.alias_private"),
                        ));
                    }
                    "unlock" => {
                        if let Some(session) = app.session.take() {
                            app.begin_unlock(session.profile.clone());
                        }
                    }
                    "editor" => {
                        app.new_account();
                    }
                    "security" => {
                        let current = app
                            .session
                            .as_ref()
                            .map(|s| {
                                s.profile
                                    .slots
                                    .iter()
                                    .map(|slot| PasswordInput::empty(&slot.alias))
                                    .collect()
                            })
                            .unwrap_or_default();
                        app.dialog = Some(Dialog::Security {
                            current,
                            replacement: vec![PasswordInput::empty(
                                app.language.text("auth.main_alias"),
                            )],
                        });
                    }
                    _ => {}
                }
            }
        }
        app
    }

    fn seed_demo(&mut self) -> vault::Result<()> {
        let l = self.language;
        let store = self.store.as_ref().expect("initialized");
        let inputs = vec![
            PasswordInput {
                alias: l.text("demo.alias_daily"),
                password: "Demo-only-password!".into(),
                confirm: "Demo-only-password!".into(),
            },
            PasswordInput {
                alias: l.text("demo.alias_private"),
                password: "Another-demo-phrase!".into(),
                confirm: "Another-demo-phrase!".into(),
            },
        ];
        let mut session = store.create(&l.text("demo.profile_name"), &inputs)?;
        let mut data = VaultData::default();
        for (platform, title, username, email) in [
            ("Microsoft", "Roey QSY", "roey.qsy", "roey@example.com"),
            ("Microsoft", "Roey Q", "roey.work", "work@example.com"),
            ("Microsoft", "Rovan XYZ", "rovan.xyz", "rovan@example.com"),
            (
                "Microsoft",
                "Rovan X",
                "rovan.personal",
                "personal@example.com",
            ),
            (
                "Apple",
                &l.text("demo.title_apple"),
                "roey",
                "apple@example.com",
            ),
            (
                "Google",
                &l.text("demo.title_google"),
                "roey.google",
                "google@example.com",
            ),
            (
                "GitHub",
                l.text("demo.title_dev").as_str(),
                "roey-dev",
                "dev@example.com",
            ),
        ] {
            let mut a = Account::new(platform);
            a.title = title.into();
            a.username = username.into();
            a.email = email.into();
            a.password = "Only-a-demo-password!2026".into();
            a.website = match platform {
                "Microsoft" => "https://account.microsoft.com",
                "Apple" => "https://account.apple.com",
                "Google" => "https://myaccount.google.com",
                _ => "https://github.com",
            }
            .into();
            a.two_factor = "DEMO-48K2-9X7P\nDEMO-83M6-4Q2R\nDEMO-65N9-7W3T".into();
            a.notes = l.text("demo.notes");
            data.accounts.push(a);
        }
        self.selected = Some(data.accounts[0].id.clone());
        store.save(&mut session, data)?;
        self.filter = Filter::Platform("Microsoft".into());
        self.session = Some(session);
        self.profiles = store.profiles()?;
        Ok(())
    }

    fn notify(&mut self, message: impl Into<Message>) {
        self.notice = Some((message.into(), Instant::now()));
    }

    fn refresh_profiles(&mut self) {
        if let Some(store) = &self.store {
            match store.profiles() {
                Ok(p) => self.profiles = p,
                Err(e) => self.error = Some(e.into()),
            }
        }
    }

    fn begin_create(&mut self) {
        self.page = Page::Create;
        self.profile_name.clear();
        self.credentials = vec![PasswordInput::empty(self.language.text("auth.main_alias"))];
        self.error = None;
        self.show_auth_passwords = false;
    }

    fn begin_unlock(&mut self, profile: Profile) {
        self.credentials = profile
            .slots
            .iter()
            .map(|s| PasswordInput::empty(s.alias.clone()))
            .collect();
        self.page = Page::Unlock(profile);
        self.error = None;
        self.show_auth_passwords = false;
    }

    fn submit_auth(&mut self) {
        let Some(store) = self.store.clone() else {
            return;
        };
        let credentials = std::mem::take(&mut self.credentials);
        let name = self.profile_name.clone();
        let id = match &self.page {
            Page::Unlock(p) => Some(p.id.clone()),
            _ => None,
        };
        // Retain only non-secret aliases on failure; passwords are always discarded.
        self.credentials = credentials
            .iter()
            .map(|c| PasswordInput::empty(c.alias.clone()))
            .collect();
        let (tx, rx) = mpsc::channel();
        self.job = Some(rx);
        self.error = None;
        std::thread::spawn(move || {
            let result = if let Some(id) = id {
                store.unlock(&id, &credentials)
            } else {
                store.create(&name, &credentials)
            };
            let _ = tx.send(JobResponse::Open(result));
        });
    }

    fn poll_job(&mut self) {
        let Some(receiver) = &self.job else { return };
        match receiver.try_recv() {
            Ok(result) => {
                self.job = None;
                match result {
                    JobResponse::Open(Ok(session)) => {
                        self.selected = session.data.accounts.first().map(|a| a.id.clone());
                        self.filter = Filter::Platform(
                            session
                                .data
                                .accounts
                                .first()
                                .map(|a| a.platform.clone())
                                .unwrap_or_else(|| {
                                    self.platforms
                                        .first()
                                        .map(|p| p.name.clone())
                                        .unwrap_or_default()
                                }),
                        );
                        self.session = Some(session);
                        self.credentials.clear();
                        self.page = Page::Home;
                        self.search.clear();
                        self.refresh_profiles();
                    }
                    JobResponse::Open(Err(e)) => self.error = Some(e.into()),
                    JobResponse::Rekey(session, result) => {
                        self.session = Some(session);
                        match result {
                            Ok(()) => {
                                self.refresh_profiles();
                                self.notify("notice.rekey");
                            }
                            Err(e) => self.error = Some(e.into()),
                        }
                    }
                }
            }
            Err(mpsc::TryRecvError::Empty) => {}
            Err(mpsc::TryRecvError::Disconnected) => {
                self.job = None;
                self.error = Some("error.worker".into());
            }
        }
    }

    fn lock(&mut self) {
        let profile = self.session.as_ref().map(|s| s.profile.clone());
        self.session = None;
        self.dialog = None;
        self.search.clear();
        self.selected = None;
        self.error = None;
        self.clear_clipboard();
        if let Some(profile) = profile {
            self.begin_unlock(profile)
        }
        self.refresh_profiles();
    }

    fn clear_clipboard(&mut self) {
        if let Some(secret) = self.copied.take()
            && let Ok(mut clipboard) = arboard::Clipboard::new()
            && let Ok(text) = clipboard.get_text()
        {
            let text = Zeroizing::new(text);
            if text.as_str() == secret.as_str() {
                let _ = clipboard.clear();
            }
        }
    }

    fn copy(&mut self, value: &str) {
        match arboard::Clipboard::new().and_then(|mut c| c.set_text(value)) {
            Ok(()) => {
                self.copied = Some(Zeroizing::new(value.to_owned()));
                self.notify("notice.copied");
            }
            Err(_) => self.error = Some("error.clipboard".into()),
        }
    }

    fn commit(&mut self, data: VaultData) -> bool {
        let (Some(store), Some(session)) = (&self.store, &mut self.session) else {
            return false;
        };
        match store.save(session, data) {
            Ok(()) => true,
            Err(e) => {
                self.error = Some(e.into());
                false
            }
        }
    }

    fn new_account(&mut self) {
        let Filter::Platform(platform) = &self.filter;
        if !self.platforms.iter().any(|p| p.name == *platform) {
            return;
        }
        let platform = platform.as_str();
        self.dialog = Some(Dialog::Account(Box::new(Account::new(platform)), true));
        self.error = None;
    }

    fn filtered_accounts(&self) -> Vec<Account> {
        let Some(session) = &self.session else {
            return Vec::new();
        };
        let query = self.search.trim().to_lowercase();
        let mut result: Vec<_> = session
            .data
            .accounts
            .iter()
            .filter(|a| {
                let Filter::Platform(p) = &self.filter;
                a.platform == *p
                    && (query.is_empty()
                        || [
                            &a.title,
                            &a.platform,
                            &a.username,
                            &a.email,
                            &a.phone,
                            &a.website,
                        ]
                        .iter()
                        .any(|v| v.to_lowercase().contains(&query)))
            })
            .cloned()
            .collect();
        result.sort_by_key(|a| a.title.to_lowercase());
        result
    }

    fn selected_account(&self) -> Option<Account> {
        self.session
            .as_ref()?
            .data
            .accounts
            .iter()
            .find(|a| Some(&a.id) == self.selected.as_ref())
            .cloned()
    }

    fn delete_selected_account(&mut self) -> bool {
        let Some(session) = &self.session else {
            return false;
        };
        let mut data = session.data.clone();
        let before = data.accounts.len();
        data.accounts
            .retain(|a| Some(&a.id) != self.selected.as_ref());
        data.accounts.len() != before && self.commit(data)
    }

    fn begin_security(&mut self) {
        let Some(session) = &self.session else { return };
        self.dialog = Some(Dialog::Security {
            current: session
                .profile
                .slots
                .iter()
                .map(|s| PasswordInput::empty(s.alias.clone()))
                .collect(),
            replacement: vec![PasswordInput::empty(self.language.text("auth.main_alias"))],
        });
        self.error = None;
    }

    fn password_rows_mut(&mut self, group: &str) -> Option<&mut Vec<PasswordInput>> {
        match (group, &mut self.dialog) {
            ("auth", _) => Some(&mut self.credentials),
            ("current", Some(Dialog::Security { current, .. })) => Some(current),
            ("replacement", Some(Dialog::Security { replacement, .. })) => Some(replacement),
            _ => None,
        }
    }

    fn credential_edited(&mut self, group: &str, index: i32, field: &str, value: &str) {
        let editable =
            group == "replacement" || (group == "auth" && matches!(self.page, Page::Create));
        if let Some(rows) = self.password_rows_mut(group)
            && let Some(row) = usize::try_from(index).ok().and_then(|i| rows.get_mut(i))
        {
            match field {
                "alias" if editable => row.alias = value.into(),
                "password" => row.password = value.into(),
                "confirm" if editable => row.confirm = value.into(),
                _ => {}
            }
        }
    }

    fn editor_edited(&mut self, field: &str, value: &str) {
        if let Some(Dialog::Account(account, _)) = &mut self.dialog {
            match field {
                "title" => account.title = value.into(),
                "username" => account.username = value.into(),
                "email" => account.email = value.into(),
                "phone" => account.phone = value.into(),
                "password" => account.password = value.into(),
                "website" => account.website = value.into(),
                "two_factor" => account.two_factor = value.into(),
                "notes" => account.notes = value.into(),
                _ => {}
            }
        }
    }

    fn save_account(&mut self) {
        let Some(Dialog::Account(mut account, is_new)) = self.dialog.take() else {
            return;
        };
        let result = account.validate();
        if let Err(e) = result {
            self.error = Some(e.into());
            self.dialog = Some(Dialog::Account(account, is_new));
            return;
        }
        account.title = account.title.trim().into();
        account.updated_at = Utc::now().timestamp();
        if let Some(session) = &self.session {
            let mut data = session.data.clone();
            if is_new {
                data.accounts.push((*account).clone());
            } else if let Some(existing) = data.accounts.iter_mut().find(|a| a.id == account.id) {
                *existing = (*account).clone();
            }
            if self.commit(data) {
                self.filter = Filter::Platform(account.platform.clone());
                self.search.clear();
                self.selected = Some(account.id.clone());
                self.error = None;
                self.notify("notice.saved");
                return;
            }
        }
        self.dialog = Some(Dialog::Account(account, is_new));
    }

    fn submit_security(&mut self) {
        let Some(Dialog::Security {
            current,
            replacement,
        }) = self.dialog.take()
        else {
            return;
        };
        let (Some(store), Some(mut session)) = (self.store.clone(), self.session.take()) else {
            return;
        };
        let (tx, rx) = mpsc::channel();
        self.job = Some(rx);
        self.error = None;
        std::thread::spawn(move || {
            let result = store.replace_passwords(&mut session, &current, &replacement);
            let _ = tx.send(JobResponse::Rekey(session, result));
        });
    }

    fn persist_language(&self) -> std::io::Result<()> {
        self.persist_prefs()
    }

    fn persist_prefs(&self) -> std::io::Result<()> {
        use std::io::Write;
        let Some(path) = &self.settings_path else {
            return Ok(());
        };
        let mut value = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice::<serde_json::Value>(&bytes)
                .map_err(std::io::Error::other)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::json!({}),
            Err(e) => return Err(e),
        };
        let object = value
            .as_object_mut()
            .ok_or_else(|| std::io::Error::other("Invalid preferences format"))?;
        object.insert("language".into(), self.language.code().into());
        let stats: serde_json::Map<_, _> = self
            .stats
            .iter()
            .map(|(id, (p, a))| (id.clone(), serde_json::json!([p, a])))
            .collect();
        object.insert("stats".into(), stats.into());
        if let Some(window_state) = &self.window_state {
            object.insert(
                "window".into(),
                serde_json::to_value(window_state).map_err(std::io::Error::other)?,
            );
        }
        let parent = path
            .parent()
            .ok_or_else(|| std::io::Error::other("Missing preferences directory"))?;
        std::fs::create_dir_all(parent)?;
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        serde_json::to_writer_pretty(&mut file, &value).map_err(std::io::Error::other)?;
        file.flush()?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|e| e.error)?;
        Ok(())
    }

    fn action(&mut self, ui: &AppWindow, action: &str, argument: &str) {
        self.show_auth_passwords = ui.get_show_passwords();
        if self.confirm_exit && !matches!(action, "continue" | "exit") {
            return;
        }
        if self.job.is_some() && !matches!(action, "continue" | "language") {
            return;
        }
        if action.starts_with("shortcut-") && (self.dialog.is_some() || self.session.is_none()) {
            return;
        }
        if let Some(dialog) = &self.dialog {
            let allowed = matches!(
                action,
                "cancel" | "escape" | "language" | "visibility" | "continue" | "exit"
            ) || match dialog {
                Dialog::Account(..) => action == "save",
                Dialog::Delete(_) => action == "confirm-delete",
                Dialog::DeleteProfile(_) => action == "confirm-delete-profile",
                Dialog::Security { .. } => matches!(
                    action,
                    "submit-security" | "add-password" | "remove-replacement"
                ),
            };
            if !allowed {
                return;
            }
        }
        match action {
            "language" => {
                if let Some(language) = Language::parse(argument) {
                    self.language = language;
                    if let Err(e) = self.persist_language() {
                        self.error = Some(Message::Formatted(
                            "error.settings",
                            "detail",
                            e.to_string(),
                        ));
                    }
                }
            }
            "create" if self.session.is_none() => self.begin_create(),
            "home" if self.session.is_none() => {
                self.page = Page::Home;
                self.credentials.clear();
                self.error = None;
                self.show_auth_passwords = false;
            }
            "unlock" if self.session.is_none() => {
                if let Some(profile) = self.profiles.iter().find(|p| p.id == argument).cloned() {
                    self.begin_unlock(profile);
                }
            }
            "delete-profile" if self.session.is_none() => {
                if let Page::Unlock(profile) = &self.page {
                    self.dialog = Some(Dialog::DeleteProfile(profile.id.clone()));
                    self.error = None;
                }
            }
            "confirm-delete-profile" if self.session.is_none() => {
                if let Some(Dialog::DeleteProfile(id)) = &self.dialog
                    && matches!(&self.page, Page::Unlock(p) if &p.id == id)
                    && let Some(store) = &self.store
                {
                    match store.delete(id) {
                        Ok(()) => {
                            self.stats.remove(id);
                            let _ = self.persist_prefs();
                            self.dialog = None;
                            self.page = Page::Home;
                            self.credentials.clear();
                            self.show_auth_passwords = false;
                            self.refresh_profiles();
                            self.notify("notice.profile_deleted");
                        }
                        Err(e) => self.error = Some(e.into()),
                    }
                }
            }
            "submit-auth" if self.session.is_none() && !matches!(self.page, Page::Home) => {
                self.submit_auth()
            }
            "lock" | "shortcut-lock" if self.session.is_some() => self.lock(),
            "new" | "shortcut-new" if self.session.is_some() => self.new_account(),
            "security" => self.begin_security(),
            "filter" if self.session.is_some() => {
                let platform = argument.strip_prefix("platform:").unwrap_or(argument);
                if !self.platform_names().iter().any(|p| p == platform) {
                    return;
                }
                self.filter = Filter::Platform(platform.into());
                self.selected = None;
            }
            "select" if self.filtered_accounts().iter().any(|a| a.id == argument) => {
                self.selected = Some(argument.into());
            }
            "edit" => {
                if let Some(account) = self.selected_account() {
                    self.dialog = Some(Dialog::Account(Box::new(account), false));
                    self.error = None;
                }
            }
            "delete" => {
                if let Some(a) = self.selected_account() {
                    self.dialog = Some(Dialog::Delete(a.id.clone()));
                    self.error = None;
                }
            }
            "confirm-delete" => {
                if let Some(Dialog::Delete(id)) = &self.dialog
                    && Some(id) == self.selected.as_ref()
                    && self.delete_selected_account()
                {
                    self.dialog = None;
                    self.selected = None;
                    self.notify("notice.deleted");
                }
            }
            "save" => self.save_account(),
            "submit-security" => self.submit_security(),
            "cancel" => {
                self.dialog = None;
                self.error = None;
            }
            "escape" => {
                // Keep account edits until an explicit cancel, save or close decision.
                if matches!(
                    self.dialog,
                    Some(Dialog::Delete(_) | Dialog::DeleteProfile(_) | Dialog::Security { .. })
                ) {
                    self.dialog = None;
                    self.error = None;
                }
            }
            "dismiss-error" => {
                self.error = None;
                self.platforms_error = None;
            }
            "continue" => self.confirm_exit = false,
            "exit" if self.job.is_none() => {
                self.clear_clipboard();
                self.allow_exit = true;
                let _ = slint::quit_event_loop();
            }
            "add-password" => {
                let allowed = argument == "replacement"
                    || (argument == "auth" && matches!(self.page, Page::Create));
                let language = self.language;
                if allowed
                    && let Some(rows) = self.password_rows_mut(argument)
                    && rows.len() < vault::MAX_PASSWORDS
                {
                    rows.push(PasswordInput::empty(language.format(
                        "common.password_number",
                        "count",
                        rows.len() + 1,
                    )));
                }
            }
            "remove-auth" | "remove-replacement" => {
                let group = if action == "remove-auth" {
                    "auth"
                } else {
                    "replacement"
                };
                if (group != "auth" || matches!(self.page, Page::Create))
                    && let Some(rows) = self.password_rows_mut(group)
                    && let Ok(index) = argument.parse::<usize>()
                    && rows.len() > 1
                    && index < rows.len()
                {
                    rows.remove(index);
                }
            }
            "copy" => {
                if let Some(account) = self.selected_account() {
                    let value = match argument {
                        "username" => &account.username,
                        "email" => &account.email,
                        "phone" => &account.phone,
                        "password" => &account.password,
                        "website" => &account.website,
                        "two_factor" => &account.two_factor,
                        "notes" => &account.notes,
                        _ => "",
                    };
                    if !value.is_empty() {
                        self.copy(value);
                    }
                }
            }
            _ => {}
        }
        self.sync(ui);
    }

    /// Cache platform/account counts (nothing else) for the unlocked profile.
    fn refresh_stats(&mut self) {
        let Some(session) = &self.session else {
            return;
        };
        let live = || session.data.accounts.iter();
        let platforms: BTreeSet<&str> = live().map(|a| a.platform.as_str()).collect();
        let counts = (platforms.len(), live().count());
        let id = session.profile.id.clone();
        if self.stats.get(&id) != Some(&counts) {
            self.stats.insert(id, counts);
            let known: BTreeSet<_> = self.profiles.iter().map(|p| p.id.clone()).collect();
            self.stats.retain(|id, _| {
                known.contains(id) || self.session.as_ref().is_some_and(|s| &s.profile.id == id)
            });
            let _ = self.persist_prefs();
        }
    }

    // Saved accounts remain reachable after removing their platform configuration.
    fn platform_names(&self) -> Vec<String> {
        let mut names: Vec<_> = self.platforms.iter().map(|p| p.name.clone()).collect();
        if let Some(session) = &self.session {
            for account in &session.data.accounts {
                if !names.contains(&account.platform) {
                    names.push(account.platform.clone());
                }
            }
        }
        names
    }

    fn platform_icon(&self, name: &str) -> slint::Image {
        self.platforms
            .iter()
            .find(|p| p.name == name)
            .map(|p| p.icon.clone())
            .unwrap_or_default()
    }

    fn reload_platforms(&mut self) {
        if let Some(path) = &self.platforms_path {
            self.platforms_revision = Some(platforms::revision(path));
            match platforms::load(path) {
                Ok(platforms) => {
                    self.platforms = platforms;
                    self.platforms_error = None;
                }
                // Keep the last valid configuration during incomplete editor writes.
                Err(error) => self.platforms_error = Some(error),
            }
        }
        self.platforms_checked = Instant::now();
    }

    fn sync(&mut self, ui: &AppWindow) {
        let names = self.platform_names();
        let Filter::Platform(current) = &self.filter;
        if !names.contains(current) {
            self.filter = Filter::Platform(names.first().cloned().unwrap_or_default());
            self.selected = None;
        }
        let Filter::Platform(current) = &self.filter;
        ui.set_can_add_account(
            self.session.is_some() && self.platforms.iter().any(|p| &p.name == current),
        );
        self.refresh_stats();
        let l = self.language;
        ui.global::<I18n>().set_language(l.index());
        ui.set_busy(self.job.is_some());
        ui.set_confirm_exit(self.confirm_exit);
        ui.set_demo(self.demo);
        ui.set_show_passwords(self.show_auth_passwords);
        ui.set_profile_name(self.profile_name.as_str().into());
        ui.set_search(self.search.as_str().into());
        ui.set_notice(
            self.notice
                .as_ref()
                .map(|(s, _)| s.render(l))
                .unwrap_or_default()
                .into(),
        );
        ui.set_error(
            self.startup_error
                .as_ref()
                .or(self.error.as_ref())
                .map(|s| s.render(l))
                .or_else(|| {
                    self.platforms_error
                        .as_ref()
                        .map(|e| l.format("error.io", "detail", e))
                })
                .unwrap_or_default()
                .into(),
        );
        ui.set_page(if self.startup_error.is_some() {
            4
        } else if self.session.is_some() {
            3
        } else {
            match &self.page {
                Page::Home => 0,
                Page::Create => 1,
                Page::Unlock(_) => 2,
            }
        });
        ui.set_profile_title(
            self.session
                .as_ref()
                .map(|s| s.profile.name.as_str())
                .or({
                    if let Page::Unlock(p) = &self.page {
                        Some(p.name.as_str())
                    } else {
                        None
                    }
                })
                .unwrap_or_default()
                .into(),
        );
        ui.set_data_path(
            self.store
                .as_ref()
                .map(|s| l.format("home.path", "path", s.path.display()))
                .unwrap_or_default()
                .into(),
        );
        ui.set_profiles(model(
            self.profiles
                .iter()
                .map(|p| ProfileRow {
                    id: p.id.as_str().into(),
                    name: p.name.as_str().into(),
                    glyph: initial(&p.name).into(),
                    keys: p.slots.len() as i32,
                    caption: match self.stats.get(&p.id) {
                        Some((platforms, accounts)) => l
                            .format("home.profile_stats", "platforms", platforms)
                            .replace("{accounts}", &accounts.to_string()),
                        None => l.text("home.profile_unknown"),
                    }
                    .into(),
                })
                .collect(),
        ));
        ui.set_auth_caption(
            l.format(
                if matches!(self.page, Page::Create) {
                    "auth.combination"
                } else {
                    "auth.unlock_hint"
                },
                "count",
                self.credentials.len(),
            )
            .into(),
        );
        ui.set_can_add_password(self.credentials.len() < vault::MAX_PASSWORDS);
        ui.set_credentials(password_model(
            if self.job.is_none() && self.session.is_none() {
                &self.credentials
            } else {
                &[]
            },
        ));
        ui.set_current_passwords(password_model(&[]));
        ui.set_replacement_passwords(password_model(&[]));
        ui.set_can_add_replacement(false);
        ui.set_new_editor(false);
        // Clear every presentation copy of private data when locking or starting a job.
        ui.set_accounts(model(vec![]));
        ui.set_details(model(vec![]));
        ui.set_has_account(false);
        ui.set_detail_title("".into());
        ui.set_detail_platform("".into());
        ui.set_detail_glyph("".into());
        ui.set_detail_icon(slint::Image::default());
        ui.set_detail_notes("".into());
        ui.set_detail_updated("".into());
        ui.set_edit_title("".into());
        ui.set_edit_username("".into());
        ui.set_edit_email("".into());
        ui.set_edit_phone("".into());
        ui.set_edit_password("".into());
        ui.set_edit_website("".into());
        ui.set_edit_two_factor("".into());
        ui.set_edit_notes("".into());
        ui.set_dialog(match &self.dialog {
            Some(Dialog::Account(..)) => 1,
            Some(Dialog::Delete(_)) => 2,
            Some(Dialog::DeleteProfile(_)) => 4,
            Some(Dialog::Security { .. }) => 3,
            None => 0,
        });
        if let Some(Dialog::Account(a, is_new)) = &self.dialog {
            ui.set_new_editor(*is_new);
            ui.set_edit_title(a.title.as_str().into());
            ui.set_edit_username(a.username.as_str().into());
            ui.set_edit_email(a.email.as_str().into());
            ui.set_edit_phone(a.phone.as_str().into());
            ui.set_edit_password(a.password.as_str().into());
            ui.set_edit_website(a.website.as_str().into());
            ui.set_edit_two_factor(a.two_factor.as_str().into());
            ui.set_edit_notes(a.notes.as_str().into());
        } else if let Some(Dialog::Security {
            current,
            replacement,
        }) = &self.dialog
        {
            ui.set_current_passwords(password_model(current));
            ui.set_replacement_passwords(password_model(replacement));
            ui.set_can_add_replacement(replacement.len() < vault::MAX_PASSWORDS);
        }
        let accounts = self.filtered_accounts();
        if !accounts
            .iter()
            .any(|a| Some(&a.id) == self.selected.as_ref())
        {
            self.selected = accounts.first().map(|a| a.id.clone());
        }
        let Some(session) = &self.session else {
            ui.set_platforms(model(vec![]));
            ui.set_account_count("".into());
            ui.set_password_count("".into());
            return;
        };
        let all = session.data.accounts.len();
        let nav = |id: &str, title: String, glyph: &str, count: usize, active: bool| NavRow {
            id: id.into(),
            title: title.clone().into(),
            glyph: glyph.into(),
            count: count.to_string().into(),
            active,
            icon: self.platform_icon(title.as_str()),
        };
        let platforms = self.platform_names();
        ui.set_platforms(model(
            platforms
                .iter()
                .map(|p| {
                    let count = session
                        .data
                        .accounts
                        .iter()
                        .filter(|a| a.platform == *p)
                        .count();
                    let glyph = initial(p);
                    nav(
                        &format!("platform:{p}"),
                        p.clone(),
                        &glyph,
                        count,
                        self.filter == Filter::Platform(p.clone()),
                    )
                })
                .collect(),
        ));
        ui.set_account_count(l.format("vault.count", "count", all).into());
        ui.set_password_count(
            l.format("vault.password_count", "count", session.profile.slots.len())
                .into(),
        );
        ui.set_filter_title(
            match &self.filter {
                Filter::Platform(p) => p.clone(),
            }
            .into(),
        );
        ui.set_item_count(l.format("vault.items", "count", accounts.len()).into());
        ui.set_list_empty(l.text("vault.no_match").into());
        ui.set_accounts(model(
            accounts
                .iter()
                .map(|a| AccountRow {
                    id: a.id.as_str().into(),
                    title: a.title.as_str().into(),
                    subtitle: if a.username.is_empty() {
                        a.platform.as_str()
                    } else {
                        a.username.as_str()
                    }
                    .into(),
                    glyph: initial(&a.title).into(),
                    selected: Some(&a.id) == self.selected.as_ref(),
                })
                .collect(),
        ));
        if let Some(account) = self.selected_account() {
            ui.set_has_account(true);
            ui.set_detail_title(account.title.as_str().into());
            ui.set_detail_platform(account.platform.as_str().into());
            ui.set_detail_glyph(initial(&account.platform).into());
            ui.set_detail_icon(self.platform_icon(&account.platform));
            ui.set_detail_notes(account.notes.as_str().into());
            ui.set_detail_notes_lines(split_lines(&account.notes));
            let time = DateTime::from_timestamp(account.updated_at, 0)
                .map(|d| {
                    d.with_timezone(&Local)
                        .format("%Y.%m.%d  %H:%M")
                        .to_string()
                })
                .unwrap_or_default();
            ui.set_detail_updated(l.format("detail.updated", "time", time).into());
            ui.set_details(model(
                [
                    ("username", "field.username", &account.username),
                    ("email", "field.email", &account.email),
                    ("phone", "field.phone", &account.phone),
                    ("password", "field.password", &account.password),
                    ("website", "field.website", &account.website),
                    ("two_factor", "field.two_factor", &account.two_factor),
                ]
                .into_iter()
                .filter(|(_, _, value)| !value.is_empty())
                .map(|(id, key, value)| DetailRow {
                    id: id.into(),
                    label: l.text(key).into(),
                    filled: true,
                    value: value.as_str().into(),
                    lines: split_lines(value),
                })
                .collect(),
            ));
        }
    }

    fn remember_window(&mut self, ui: &AppWindow, flush: bool) {
        if self.settings_path.is_none() {
            return;
        }
        if let Some(current) = WindowState::capture(ui.window(), self.window_state.as_ref())
            && self.window_state.as_ref() != Some(&current)
        {
            self.window_state = Some(current);
            self.window_state_changed = Some(Instant::now());
        }
        if let Some(changed) = self.window_state_changed
            && (flush || changed.elapsed() >= Duration::from_secs(1))
        {
            match self.persist_prefs() {
                Ok(()) => self.window_state_changed = None,
                Err(error) => {
                    eprintln!("Cannot save window preferences: {error}");
                    self.window_state_changed = Some(Instant::now());
                }
            }
        }
    }

    fn tick(&mut self, ui: &AppWindow) {
        self.remember_window(ui, false);
        let was_busy = self.job.is_some();
        self.poll_job();
        let mut changed = was_busy && self.job.is_none();
        if self
            .notice
            .as_ref()
            .is_some_and(|(_, t)| t.elapsed() >= Duration::from_secs(5))
        {
            self.notice = None;
            changed = true;
        }
        if self.platforms_checked.elapsed() >= Duration::from_secs(1) {
            self.platforms_checked = Instant::now();
            if self
                .platforms_path
                .as_ref()
                .is_some_and(|path| Some(platforms::revision(path)) != self.platforms_revision)
            {
                self.reload_platforms();
                changed = true;
            }
        }
        if changed {
            self.sync(ui);
        }
    }
}

impl Drop for VaultApp {
    fn drop(&mut self) {
        self.clear_clipboard();
    }
}

fn initial(text: &str) -> String {
    text.chars()
        .next()
        .map(|c| c.to_uppercase().to_string())
        .unwrap_or_else(|| "#".into())
}
fn split_lines(text: &str) -> ModelRc<slint::SharedString> {
    model(
        text.split('\n')
            .map(|l| l.trim_end_matches('\r').into())
            .collect(),
    )
}

fn model<T: Clone + 'static>(items: Vec<T>) -> ModelRc<T> {
    Rc::new(VecModel::from(items)).into()
}
fn password_model(rows: &[PasswordInput]) -> ModelRc<PasswordRow> {
    model(
        rows.iter()
            .map(|p| PasswordRow {
                alias: p.alias.as_str().into(),
                password: p.password.as_str().into(),
                confirm: p.confirm.as_str().into(),
            })
            .collect(),
    )
}

fn bind(ui: &AppWindow, state: &Rc<RefCell<VaultApp>>) {
    ui.global::<I18n>()
        .on_text(|key, language| Language::from_index(language).text(&key).into());
    ui.global::<I18n>().on_format(|key, language, name, value| {
        Language::from_index(language)
            .format(&key, &name, value.as_str())
            .into()
    });
    let s = state.clone();
    let weak = ui.as_weak();
    ui.on_action(move |action, argument| {
        if let Some(ui) = weak.upgrade() {
            s.borrow_mut().action(&ui, &action, &argument);
        }
    });
    let s = state.clone();
    ui.on_credential_edited(move |group, index, field, value| {
        s.borrow_mut()
            .credential_edited(&group, index, &field, &value)
    });
    let s = state.clone();
    ui.on_editor_edited(move |field, value| s.borrow_mut().editor_edited(&field, &value));
    let s = state.clone();
    ui.on_name_edited(move |value| {
        let mut s = s.borrow_mut();
        s.profile_name = value.into();
    });
    let s = state.clone();
    let weak = ui.as_weak();
    ui.on_search_edited(move |value| {
        if let Some(ui) = weak.upgrade() {
            let mut s = s.borrow_mut();
            s.search = value.into();
            s.sync(&ui);
        }
    });
    let s = state.clone();
    let weak = ui.as_weak();
    ui.window().on_close_requested(move || {
        let mut s = s.borrow_mut();
        if !s.allow_exit && (matches!(s.dialog, Some(Dialog::Account(..))) || s.job.is_some()) {
            s.confirm_exit = true;
            if let Some(ui) = weak.upgrade() {
                s.sync(&ui);
            }
            slint::CloseRequestResponse::KeepWindowShown
        } else {
            if let Some(ui) = weak.upgrade() {
                s.remember_window(&ui, true);
            }
            s.clear_clipboard();
            slint::CloseRequestResponse::HideWindow
        }
    });
}

fn scale_interface(window: &slint::Window, size: slint::PhysicalSize) {
    if size.width == 0 || size.height == 0 {
        return;
    }
    let scale_factor = (size.width as f32 / 1280.0).min(size.height as f32 / 820.0);
    window.dispatch_event(slint::platform::WindowEvent::ScaleFactorChanged { scale_factor });
    window.dispatch_event(slint::platform::WindowEvent::Resized {
        size: size.to_logical(scale_factor),
    });
}

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let capture = args
        .iter()
        .position(|a| a == "--capture")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from);
    if capture.is_some() && !args.iter().any(|a| a == "--demo") {
        return Err("--capture requires --demo".into());
    }
    if let Some(index) = args.iter().position(|a| a == "--lang")
        && args
            .get(index + 1)
            .and_then(|s| Language::parse(s))
            .is_none()
    {
        return Err("--lang expects zh-CN, en or ja".into());
    }
    let ui = AppWindow::new()?;
    let state = Rc::new(RefCell::new(VaultApp::new(&args)));
    bind(&ui, &state);
    use slint::winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent};
    let flip_weak = ui.as_weak();
    let mut was_hidden = false;
    ui.window().on_winit_window_event(move |window, event| {
        // 软件渲染器在最小化/遮挡恢复后会丢失窗口缓冲区内容，
        // 而脏区域跟踪认为界面未变化，导致只有局部重绘。翻转背景色强制整窗重绘。
        let mut force_repaint = false;
        match event {
            WindowEvent::Occluded(occluded) => {
                if *occluded {
                    was_hidden = true;
                } else {
                    force_repaint = true;
                    was_hidden = false;
                }
            }
            WindowEvent::Resized(size) if size.width == 0 || size.height == 0 => {
                was_hidden = true;
            }
            WindowEvent::Resized(size) => {
                if was_hidden {
                    force_repaint = true;
                    was_hidden = false;
                }
                scale_interface(window, slint::PhysicalSize::new(size.width, size.height));
            }
            WindowEvent::ScaleFactorChanged { .. } => {
                scale_interface(window, window.size());
                return EventResult::PreventDefault;
            }
            _ => {}
        }
        if force_repaint && let Some(ui) = flip_weak.upgrade() {
            ui.set_repaint_flip(!ui.get_repaint_flip());
            window.request_redraw();
        }
        EventResult::Propagate
    });
    state.borrow_mut().sync(&ui);
    let weak = ui.as_weak();
    let s = state.clone();
    let timer = slint::Timer::default();
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(250),
        move || {
            if let Some(ui) = weak.upgrade() {
                s.borrow_mut().tick(&ui);
            }
        },
    );
    let capture_timer = slint::Timer::default();
    let capture_error = Rc::new(RefCell::new(None));
    if let Some(path) = capture {
        let error_result = capture_error.clone();
        let weak = ui.as_weak();
        capture_timer.start(
            slint::TimerMode::SingleShot,
            Duration::from_millis(800),
            move || {
                let result = (|| -> Result<(), Box<dyn std::error::Error>> {
                    let ui = weak.upgrade().ok_or("Window closed")?;
                    let pixels = ui.window().take_snapshot()?;
                    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                        std::fs::create_dir_all(parent)?;
                    }
                    let file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)?;
                    image::write_buffer_with_format(
                        &mut std::io::BufWriter::new(file),
                        pixels.as_bytes(),
                        pixels.width(),
                        pixels.height(),
                        image::ColorType::Rgba8,
                        image::ImageFormat::Png,
                    )?;
                    Ok(())
                })();
                if let Err(e) = result {
                    *error_result.borrow_mut() = Some(e.to_string());
                }
                let _ = slint::quit_event_loop();
            },
        );
    }
    let saved_window = state.borrow().window_state.clone();
    if let Some(saved) = &saved_window {
        ui.window()
            .set_size(slint::PhysicalSize::new(saved.size[0], saved.size[1]));
    }
    ui.show()?;
    if let Some(saved) = &saved_window {
        saved.restore(ui.window());
    }
    scale_interface(ui.window(), ui.window().size());
    ui.run()?;
    state.borrow_mut().remember_window(&ui, true);
    state.borrow_mut().clear_clipboard();
    if let Some(error) = capture_error.borrow_mut().take() {
        return Err(error.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use slint::Model;
    const PLATFORMS: [&str; 5] = ["Microsoft", "Apple", "Google", "GitHub", "Steam"];
    #[test]
    fn window_preferences_round_trip_and_preserve_existing_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("preferences.json");
        std::fs::write(&path, r#"{"language":"en","custom":42}"#).unwrap();
        let args = vec![
            "VaultHome".into(),
            "--data-dir".into(),
            dir.path().to_string_lossy().into_owned(),
        ];
        let mut app = VaultApp::new(&args);
        assert!(app.window_state.is_none());
        let saved = WindowState {
            size: [1440, 900],
            position: Some([-1500, 120]),
            maximized: true,
            fullscreen: true,
        };
        app.window_state = Some(saved.clone());
        app.persist_prefs().unwrap();
        let restored = VaultApp::new(&args);
        assert_eq!(restored.window_state, Some(saved));
        assert_eq!(restored.language.code(), "en");
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(value["custom"], 42);
        for invalid in [
            serde_json::json!({}),
            serde_json::json!({"size":[0,900]}),
            serde_json::json!({"size":[1440,4294967295u32]}),
        ] {
            assert!(WindowState::from_preferences(&invalid).is_none());
        }
        let legacy = WindowState::from_preferences(&serde_json::json!({"size":[800,600]})).unwrap();
        assert!(!legacy.fullscreen && !legacy.maximized);
        assert_eq!(legacy.position, None);
    }

    #[test]
    fn saved_position_requires_a_reachable_title_bar() {
        assert!(title_bar_visible(
            [-1500, 100],
            [1280, 820],
            [-1920, 0],
            [1920, 1080]
        ));
        assert!(!title_bar_visible(
            [-1500, 100],
            [1280, 820],
            [0, 0],
            [1920, 1080]
        ));
        assert!(!title_bar_visible(
            [100, -100],
            [1280, 820],
            [0, 0],
            [1920, 1080]
        ));
        assert!(!title_bar_visible(
            [1919, 100],
            [1280, 820],
            [0, 0],
            [1920, 1080]
        ));
        assert!(!title_bar_visible(
            [i32::MAX, i32::MAX],
            [1280, 820],
            [0, 0],
            [1920, 1080]
        ));
    }

    fn test_app(args: &[String]) -> VaultApp {
        let mut app = VaultApp::new(args);
        app.platforms = PLATFORMS
            .iter()
            .map(|name| Platform {
                name: (*name).into(),
                icon: slint::Image::default(),
            })
            .collect();
        app.platforms_path = None;
        app.platforms_error = None;
        app
    }
    fn invoke(ui: &AppWindow, action: &str, argument: &str) {
        ui.invoke_action(action.into(), argument.into());
    }

    fn click_button(ui: &AppWindow, label: &str, index: usize) {
        use i_slint_backend_testing::{AccessibleRole, ElementHandle};
        use slint::platform::{PointerEventButton, WindowEvent};
        // Update layout before querying the actual button bounds. Dispatching a click
        // through the window exercises hit testing and focus, unlike invoke_action.
        ui.window().dispatch_event(WindowEvent::PointerMoved {
            position: slint::LogicalPosition::new(0.0, 0.0),
        });
        let button = ElementHandle::find_by_accessible_label(ui, label)
            .filter(|e| e.accessible_role() == Some(AccessibleRole::Button))
            .nth(index)
            .unwrap_or_else(|| panic!("Button not found: {label} [{index}]"));
        assert!(button.size().width > 0.0 && button.size().height > 0.0);
        button.mock_single_click(PointerEventButton::Left);
    }

    #[test]
    fn platform_add_remove_reload_preserves_accounts_and_handles_empty_catalog() {
        i_slint_backend_testing::init_no_event_loop();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Platforms.toml");
        let ui = AppWindow::new().unwrap();
        let mut app = test_app(&["VaultHome".into(), "--demo".into()]);
        app.platforms_path = Some(path.clone());
        let original_accounts = app.session.as_ref().unwrap().data.accounts.len();
        std::fs::write(&path, "\"新增 平台\" = \"missing.png\"\nApple = \"\"").unwrap();
        app.reload_platforms();
        app.sync(&ui);
        assert!(app.platforms_error.is_none());
        assert_eq!(ui.get_platforms().row_data(0).unwrap().title, "新增 平台");
        assert!(app.platform_names().contains(&"Microsoft".into()));
        app.action(&ui, "filter", "platform:新增 平台");
        assert!(ui.get_can_add_account());
        app.new_account();
        assert!(matches!(&app.dialog, Some(Dialog::Account(a, true)) if a.platform == "新增 平台"));
        app.dialog = None;
        app.action(&ui, "filter", "platform:Microsoft");
        assert!(!ui.get_can_add_account());
        assert!(ui.get_has_account());
        assert_eq!(ui.get_detail_icon().size().width, 0);
        app.new_account();
        assert!(app.dialog.is_none());
        std::fs::write(&path, "broken = ").unwrap();
        app.reload_platforms();
        assert!(app.platforms_error.is_some());
        assert_eq!(app.platforms.len(), 2);
        app.sync(&ui);
        assert!(!ui.get_error().is_empty());
        app.action(&ui, "dismiss-error", "");
        assert!(ui.get_error().is_empty());
        std::fs::remove_file(&path).unwrap();
        app.reload_platforms();
        assert!(app.platforms_error.is_some());
        assert_eq!(app.platforms.len(), 2);
        std::fs::write(&path, "").unwrap();
        app.reload_platforms();
        app.sync(&ui);
        assert!(app.platforms.is_empty());
        assert!(app.platforms_error.is_none());
        assert_eq!(
            app.session.as_ref().unwrap().data.accounts.len(),
            original_accounts
        );
        // Removing an empty active platform selects a valid remaining entry.
        app.filter = Filter::Platform("新增 平台".into());
        app.sync(&ui);
        assert_eq!(ui.get_filter_title(), "Microsoft");
        app.session.as_mut().unwrap().data.accounts.clear();
        app.sync(&ui);
        assert_eq!(ui.get_platforms().row_count(), 0);
        assert!(!ui.get_can_add_account());
        assert!(!ui.get_has_account());
        app.action(&ui, "shortcut-new", "");
        assert!(app.dialog.is_none());
        std::fs::write(&path, "Only = \"\"").unwrap();
        app.platforms_checked = Instant::now() - Duration::from_secs(2);
        app.tick(&ui);
        assert_eq!(ui.get_filter_title(), "Only");
        assert!(ui.get_can_add_account());
        app.new_account();
        assert!(matches!(&app.dialog, Some(Dialog::Account(a, true)) if a.platform == "Only"));
    }

    #[test]
    fn buttons_activate_on_the_first_pointer_click() {
        i_slint_backend_testing::init_no_event_loop();
        let ui = AppWindow::new().unwrap();
        let state = Rc::new(RefCell::new(test_app(&[
            "VaultHome".into(),
            "--demo".into(),
        ])));
        bind(&ui, &state);
        state.borrow_mut().sync(&ui);
        ui.window().set_size(slint::PhysicalSize::new(800, 520));
        scale_interface(ui.window(), slint::PhysicalSize::new(800, 520));
        ui.show().unwrap();

        click_button(&ui, &Language::Chinese.text("detail.edit"), 0);
        assert_eq!(
            ui.get_dialog(),
            1,
            "First click must open the account editor"
        );
        click_button(&ui, &Language::Chinese.text("common.cancel"), 0);
        assert_eq!(ui.get_dialog(), 0);
        state.borrow_mut().language = Language::English;
        state.borrow_mut().sync(&ui);
        click_button(&ui, &Language::English.text("vault.new"), 0);
        assert_eq!(ui.get_dialog(), 1);
        click_button(&ui, &Language::English.text("common.cancel"), 0);
        assert_eq!(ui.get_dialog(), 0);
        click_button(&ui, "Roey Q", 0);
        assert_eq!(state.borrow().selected_account().unwrap().title, "Roey Q");
        click_button(&ui, "Apple", 0);
        assert!(state.borrow().filter == Filter::Platform("Apple".into()));
        assert_eq!(ui.get_filter_title(), "Apple");
        click_button(&ui, "Microsoft", 0);
        assert!(state.borrow().filter == Filter::Platform("Microsoft".into()));
        click_button(&ui, &Language::English.text("vault.security"), 0);
        assert_eq!(ui.get_dialog(), 3);
        click_button(&ui, &Language::English.text("common.cancel"), 0);
        assert_eq!(ui.get_dialog(), 0);
        click_button(&ui, &Language::English.text("vault.lock"), 0);
        assert_eq!(ui.get_page(), 2);
        click_button(&ui, &Language::English.text("common.back"), 0);
        assert_eq!(ui.get_page(), 0);
        click_button(&ui, &Language::English.text("home.create"), 0);
        assert_eq!(ui.get_page(), 1);
        ui.set_can_add_password(false);
        click_button(&ui, &Language::English.text("common.add_password"), 0);
        assert_eq!(
            state.borrow().credentials.len(),
            1,
            "Disabled buttons must not activate"
        );
        ui.set_can_add_password(true);
        click_button(&ui, &Language::English.text("common.add_password"), 0);
        assert_eq!(state.borrow().credentials.len(), 2);
        click_button(&ui, &Language::English.text("common.remove"), 0);
        assert_eq!(state.borrow().credentials.len(), 1);
        ui.hide().unwrap();
    }

    fn wait_job(state: &Rc<RefCell<VaultApp>>, ui: &AppWindow) {
        let deadline = Instant::now() + Duration::from_secs(120);
        while state.borrow().job.is_some() {
            assert!(Instant::now() < deadline, "background operation timed out");
            std::thread::sleep(Duration::from_millis(5));
            state.borrow_mut().tick(ui);
        }
    }
    #[test]
    fn slint_controller_preserves_workflows_and_clears_private_views() {
        i_slint_backend_testing::init_no_event_loop();
        let dir = tempfile::tempdir().unwrap();
        let args = vec![
            "VaultHome".into(),
            "--data-dir".into(),
            dir.path().to_string_lossy().into(),
            "--lang".into(),
            "en".into(),
        ];
        let ui = AppWindow::new().unwrap();
        let state = Rc::new(RefCell::new(test_app(&args)));
        bind(&ui, &state);
        state.borrow_mut().sync(&ui);
        invoke(&ui, "create", "");
        assert_eq!(ui.get_page(), 1);
        assert_eq!(state.borrow().credentials[0].alias, "Main password");
        ui.invoke_name_edited("Test profile".into());
        for field in ["password", "confirm"] {
            ui.invoke_credential_edited("auth".into(), 0, field.into(), "test-password-123".into());
        }
        invoke(&ui, "language", "ja");
        assert_eq!(state.borrow().credentials[0].password, "test-password-123");
        assert_eq!(
            ui.get_credentials().row_data(0).unwrap().password,
            "test-password-123"
        );
        assert_eq!(
            ui.global::<I18n>().invoke_text("common.save".into(), 2),
            "アカウントを保存"
        );
        invoke(&ui, "add-password", "auth");
        assert_eq!(ui.get_credentials().row_count(), 2);
        invoke(&ui, "remove-auth", "1");
        invoke(&ui, "submit-auth", "");
        assert!(ui.get_busy());
        assert_eq!(ui.get_credentials().row_count(), 0);
        wait_job(&state, &ui);
        assert_eq!(ui.get_page(), 3);
        assert!(state.borrow().session.is_some());
        assert_eq!(ui.get_platforms().row_count(), PLATFORMS.len());
        for (index, platform) in PLATFORMS.iter().enumerate() {
            let id = format!("platform:{platform}");
            assert_eq!(ui.get_platforms().row_data(index).unwrap().id, id);
            invoke(&ui, "filter", &id);
            invoke(&ui, "new", "");
            ui.invoke_editor_edited("platform".into(), "Custom platform".into());
            let state = state.borrow();
            let Some(Dialog::Account(account, true)) = &state.dialog else {
                panic!("new account editor must be open");
            };
            assert_eq!(account.platform, *platform);
            drop(state);
            invoke(&ui, "cancel", "");
        }
        invoke(&ui, "filter", "platform:Microsoft");
        invoke(&ui, "filter", "platform:Custom platform");
        assert!(state.borrow().filter == Filter::Platform("Microsoft".into()));
        invoke(&ui, "new", "");
        invoke(&ui, "save", "");
        assert_eq!(
            ui.get_error(),
            Language::Japanese.text("error.account_required")
        );
        for (field, value) in [
            ("platform", "Custom platform"),
            ("title", "Account one"),
            ("username", "test-user"),
            ("email", "test@example.com"),
            ("password", "account-secret-value"),
            ("website", "https://example.com"),
            ("two_factor", "DEMO-RECOVERY-CODE"),
            ("notes", "Test note"),
        ] {
            ui.invoke_editor_edited(field.into(), value.into());
        }
        invoke(&ui, "language", "en");
        assert_eq!(ui.get_edit_password(), "account-secret-value");
        invoke(&ui, "save", "");
        assert_eq!(ui.get_dialog(), 0);
        assert_eq!(ui.get_accounts().row_count(), 1);
        assert_eq!(ui.get_detail_platform(), "Microsoft");
        assert_eq!(ui.get_platforms().row_count(), PLATFORMS.len());
        assert_eq!(
            ui.get_details().row_data(2).unwrap().value,
            "account-secret-value"
        );
        for (index, expected) in [
            "test-user",
            "test@example.com",
            "account-secret-value",
            "https://example.com",
            "DEMO-RECOVERY-CODE",
        ]
        .into_iter()
        .enumerate()
        {
            let row = ui.get_details().row_data(index).unwrap();
            assert!(row.filled);
            assert_eq!(row.value, expected);
        }
        assert_eq!(ui.get_detail_notes(), "Test note");
        assert!(ui.get_edit_password().is_empty());
        assert_eq!(
            ui.get_details().row_data(2).unwrap().value,
            "account-secret-value"
        );
        let selected_id = state.borrow().selected.clone().unwrap();
        invoke(&ui, "select", &selected_id);
        assert_eq!(
            ui.get_details().row_data(2).unwrap().value,
            "account-secret-value"
        );
        invoke(&ui, "edit", "");
        ui.invoke_editor_edited("platform".into(), "Google".into());
        assert!(
            matches!(&state.borrow().dialog, Some(Dialog::Account(account, false)) if account.platform == "Microsoft")
        );
        ui.invoke_editor_edited("title".into(), "Unsaved edit".into());
        ui.window()
            .dispatch_event(slint::platform::WindowEvent::CloseRequested);
        assert!(ui.get_confirm_exit());
        invoke(&ui, "continue", "");
        assert_eq!(ui.get_edit_title(), "Unsaved edit");
        invoke(&ui, "cancel", "");
        assert_eq!(ui.get_detail_title(), "Account one");
        invoke(&ui, "delete", "");
        invoke(&ui, "confirm-delete", "");
        assert_eq!(ui.get_accounts().row_count(), 0);
        assert_eq!(
            state.borrow().session.as_ref().unwrap().data.accounts.len(),
            0
        );
        invoke(&ui, "new", "");
        for (field, value) in [
            ("platform", "Custom platform"),
            ("title", "Account one"),
            ("username", "test-user"),
            ("email", "test@example.com"),
            ("password", "account-secret-value"),
        ] {
            ui.invoke_editor_edited(field.into(), value.into());
        }
        invoke(&ui, "save", "");
        assert_eq!(ui.get_accounts().row_count(), 1);
        ui.invoke_search_edited("missing record".into());
        assert!(!ui.get_has_account());
        ui.invoke_search_edited("test@example".into());
        assert!(ui.get_has_account());
        ui.invoke_search_edited("".into());
        invoke(&ui, "security", "");
        ui.invoke_credential_edited(
            "current".into(),
            0,
            "password".into(),
            "test-password-123".into(),
        );
        for field in ["password", "confirm"] {
            ui.invoke_credential_edited(
                "replacement".into(),
                0,
                field.into(),
                "replacement-password-123".into(),
            );
        }
        invoke(&ui, "submit-security", "");
        assert!(ui.get_busy());
        assert!(ui.get_edit_password().is_empty());
        assert_eq!(ui.get_current_passwords().row_count(), 0);
        wait_job(&state, &ui);
        assert!(ui.get_error().is_empty());
        invoke(&ui, "edit", "");
        state.borrow_mut().lock();
        state.borrow_mut().sync(&ui);
        assert_eq!(ui.get_page(), 2);
        assert_eq!(ui.get_dialog(), 0);
        assert_eq!(ui.get_accounts().row_count(), 0);
        assert_eq!(ui.get_details().row_count(), 0);
        assert!(ui.get_detail_notes().is_empty());
        assert!(ui.get_edit_password().is_empty());
        assert!(ui.get_edit_two_factor().is_empty());
        assert!(
            ui.get_credentials()
                .row_data(0)
                .unwrap()
                .password
                .is_empty()
        );
        ui.invoke_credential_edited(
            "auth".into(),
            0,
            "password".into(),
            "test-password-123".into(),
        );
        invoke(&ui, "submit-auth", "");
        wait_job(&state, &ui);
        assert_eq!(
            ui.get_error(),
            Language::English.text("error.authentication")
        );
        invoke(&ui, "language", "ja");
        assert_eq!(
            ui.get_error(),
            Language::Japanese.text("error.authentication")
        );
        ui.invoke_credential_edited(
            "auth".into(),
            0,
            "password".into(),
            "replacement-password-123".into(),
        );
        invoke(&ui, "submit-auth", "");
        wait_job(&state, &ui);
        assert_eq!(ui.get_page(), 3);
        assert_eq!(ui.get_accounts().row_count(), 1);
        let loaded = VaultApp::new(&args[..3]);
        assert_eq!(loaded.language, Language::Japanese);
    }
}
