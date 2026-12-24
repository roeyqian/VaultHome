//! VaultHome DAT: a bounded binary container, with encrypted per-profile payloads.
use super::*;
use std::{
    fs::{File, OpenOptions},
    io::{Cursor, Read, Write},
};

const MAGIC: &[u8; 16] = b"VAULTHOME\0DAT\0\0\0";
const FILE_VERSION: u32 = 1;
const MAX_PROFILES: usize = 1024;
const MAX_FILE: u64 = 256 * 1024 * 1024;

impl Store {
    pub fn new(path: impl AsRef<Path>) -> Result<Self> {
        let store = Self {
            path: path.as_ref().to_path_buf(),
        };
        check_extension(&store.path)?;
        std::fs::create_dir_all(parent(&store.path))?;
        let _lock = store.lock()?;
        if store.path.exists() {
            store.read()?;
        } else {
            write_atomic(&store.path, &encode(&[])?, false)?;
        }
        Ok(store)
    }

    /// The sidecar stays at a stable path while the DAT itself is atomically replaced.
    fn lock(&self) -> Result<File> {
        let mut path = self.path.as_os_str().to_os_string();
        path.push(".lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        file.lock()?;
        Ok(file)
    }

    fn read(&self) -> Result<Vec<Stored>> {
        let file = File::open(&self.path)?;
        if file.metadata()?.len() > MAX_FILE {
            return Err(VaultError::Format);
        }
        let mut bytes = Vec::new();
        file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_FILE {
            return Err(VaultError::Format);
        }
        decode(&bytes)
    }

    pub fn profiles(&self) -> Result<Vec<Profile>> {
        let _lock = self.lock()?;
        let mut profiles: Vec<_> = self.read()?.into_iter().map(|s| s.profile).collect();
        profiles.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.name.cmp(&b.name)));
        Ok(profiles)
    }

    fn stored(&self, id: &str) -> Result<Stored> {
        let _lock = self.lock()?;
        self.read()?
            .into_iter()
            .find(|s| s.profile.id == id)
            .ok_or(VaultError::NotFound)
    }

    pub fn create(&self, name: &str, inputs: &[PasswordInput]) -> Result<Session> {
        let name = name.trim();
        if name.is_empty() || name.len() > 120 {
            return Err(invalid("error.profile_name"));
        }
        validate_passwords(inputs)?;
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let profile = Profile {
            id: Uuid::new_v4().to_string(),
            name: name.into(),
            slots: make_slots(inputs),
            salt,
            created_at: Utc::now().timestamp(),
        };
        let wrapping_key = combined_key(&profile.id, &profile.salt, &profile.slots, inputs)?;
        let mut master_key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *master_key);
        let wrapped_key = seal(&wrapping_key, &*master_key, &aad(&profile.id, "key"))?;
        let data = VaultData::default();
        let plaintext = Zeroizing::new(serde_json::to_vec(&data).map_err(|_| VaultError::Format)?);
        let payload = seal(&master_key, &plaintext, &aad(&profile.id, "data"))?;
        let _lock = self.lock()?;
        let mut records = self.read()?;
        if records.len() >= MAX_PROFILES {
            return Err(invalid("error.profile_limit"));
        }
        if records
            .iter()
            .any(|s| s.profile.name.to_lowercase() == name.to_lowercase())
        {
            return Err(invalid("error.profile_duplicate"));
        }
        records.push(Stored {
            profile: profile.clone(),
            wrapped_key,
            payload,
            revision: 0,
        });
        write_atomic(&self.path, &encode(&records)?, true)?;
        Ok(Session {
            profile,
            data,
            master_key,
            revision: 0,
        })
    }

    pub fn unlock(&self, id: &str, inputs: &[PasswordInput]) -> Result<Session> {
        let stored = self.stored(id)?;
        let wrapping_key = combined_key(id, &stored.profile.salt, &stored.profile.slots, inputs)?;
        let raw_key = open(&wrapping_key, &stored.wrapped_key, &aad(id, "key"))?;
        if raw_key.len() != 32 {
            return Err(VaultError::Authentication);
        }
        let mut master_key = Zeroizing::new([0u8; 32]);
        master_key.copy_from_slice(&raw_key);
        let plaintext = open(&master_key, &stored.payload, &aad(id, "data"))?;
        let mut data: VaultData =
            serde_json::from_slice(&plaintext).map_err(|_| VaultError::Format)?;
        data.accounts.retain(|a| !a.legacy_deleted);
        Ok(Session {
            profile: stored.profile,
            data,
            master_key,
            revision: stored.revision,
        })
    }

    /// Persist first, then replace the in-memory data. Failures preserve the session.
    pub fn save(&self, session: &mut Session, data: VaultData) -> Result<()> {
        for account in &data.accounts {
            account.validate()?;
        }
        let plaintext = Zeroizing::new(serde_json::to_vec(&data).map_err(|_| VaultError::Format)?);
        if plaintext.len() > MAX_PAYLOAD {
            return Err(invalid("error.payload_limit"));
        }
        let payload = seal(
            &session.master_key,
            &plaintext,
            &aad(&session.profile.id, "data"),
        )?;
        let _lock = self.lock()?;
        let mut records = self.read()?;
        let record = current_record(&mut records, session)?;
        record.payload = payload;
        record.revision = record.revision.checked_add(1).ok_or(VaultError::Format)?;
        let revision = record.revision;
        write_atomic(&self.path, &encode(&records)?, true)?;
        session.data = data;
        session.revision = revision;
        Ok(())
    }

    pub fn replace_passwords(
        &self,
        session: &mut Session,
        current: &[PasswordInput],
        replacement: &[PasswordInput],
    ) -> Result<()> {
        validate_passwords(replacement)?;
        let verified = self.unlock(&session.profile.id, current)?;
        if verified.revision != session.revision {
            return Err(VaultError::Conflict);
        }
        let slots = make_slots(replacement);
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let wrapping_key = combined_key(&session.profile.id, &salt, &slots, replacement)?;
        let mut master_key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *master_key);
        let wrapped_key = seal(
            &wrapping_key,
            &*master_key,
            &aad(&session.profile.id, "key"),
        )?;
        let plaintext =
            Zeroizing::new(serde_json::to_vec(&session.data).map_err(|_| VaultError::Format)?);
        let payload = seal(&master_key, &plaintext, &aad(&session.profile.id, "data"))?;
        let _lock = self.lock()?;
        let mut records = self.read()?;
        let record = current_record(&mut records, session)?;
        record.profile.slots = slots.clone();
        record.profile.salt = salt;
        record.wrapped_key = wrapped_key;
        record.payload = payload;
        record.revision = record.revision.checked_add(1).ok_or(VaultError::Format)?;
        let revision = record.revision;
        write_atomic(&self.path, &encode(&records)?, true)?;
        session.profile.slots = slots;
        session.profile.salt = salt;
        session.master_key = master_key;
        session.revision = revision;
        Ok(())
    }

    pub fn delete(&self, id: &str) -> Result<()> {
        let _lock = self.lock()?;
        let mut records = self.read()?;
        let before = records.len();
        records.retain(|s| s.profile.id != id);
        if records.len() == before {
            return Err(VaultError::NotFound);
        }
        write_atomic(&self.path, &encode(&records)?, true)
    }

    pub fn backup(&self, destination: &Path) -> Result<()> {
        check_extension(destination)?;
        if destination.exists() {
            return Err(invalid("error.backup_exists"));
        }
        let _lock = self.lock()?;
        write_atomic(destination, &encode(&self.read()?)?, false)
    }
}

fn current_record<'a>(records: &'a mut [Stored], session: &Session) -> Result<&'a mut Stored> {
    let record = records
        .iter_mut()
        .find(|s| s.profile.id == session.profile.id)
        .ok_or(VaultError::Conflict)?;
    if record.revision != session.revision {
        return Err(VaultError::Conflict);
    }
    Ok(record)
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn check_extension(path: &Path) -> Result<()> {
    if !path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("dat"))
    {
        return Err(invalid("error.extension"));
    }
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    let mut file = tempfile::Builder::new()
        .prefix(".VaultHome-")
        .suffix(".tmp")
        .tempfile_in(parent(path))?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    if replace {
        file.persist(path)
    } else {
        file.persist_noclobber(path)
    }
    .map_err(|e| VaultError::Io(e.error))?;
    Ok(())
}

fn encode(records: &[Stored]) -> Result<Vec<u8>> {
    if records.len() > MAX_PROFILES {
        return Err(VaultError::Format);
    }
    let mut bytes = MAGIC.to_vec();
    bytes.extend_from_slice(&FILE_VERSION.to_le_bytes());
    bytes.extend_from_slice(&(records.len() as u32).to_le_bytes());
    for record in records {
        let metadata = serde_json::to_vec(&record.profile).map_err(|_| VaultError::Format)?;
        put_blob(&mut bytes, &metadata);
        bytes.extend_from_slice(&record.revision.to_le_bytes());
        put_blob(&mut bytes, &record.wrapped_key);
        put_blob(&mut bytes, &record.payload);
        if bytes.len() as u64 > MAX_FILE {
            return Err(invalid("error.file_limit"));
        }
    }
    Ok(bytes)
}

fn put_blob(bytes: &mut Vec<u8>, value: &[u8]) {
    bytes.extend_from_slice(&(value.len() as u32).to_le_bytes());
    bytes.extend_from_slice(value);
}

fn read_array<const N: usize>(reader: &mut Cursor<&[u8]>) -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| VaultError::Format)?;
    Ok(bytes)
}

fn read_blob<'a>(reader: &mut Cursor<&'a [u8]>, max: usize) -> Result<&'a [u8]> {
    let size = u32::from_le_bytes(read_array(reader)?) as usize;
    let start = reader.position() as usize;
    let end = start.checked_add(size).ok_or(VaultError::Format)?;
    if size > max {
        return Err(VaultError::Format);
    }
    let bytes = reader.get_ref().get(start..end).ok_or(VaultError::Format)?;
    reader.set_position(end as u64);
    Ok(bytes)
}

fn decode(bytes: &[u8]) -> Result<Vec<Stored>> {
    let mut reader = Cursor::new(bytes);
    if read_array::<16>(&mut reader)? != *MAGIC {
        return Err(VaultError::Format);
    }
    if u32::from_le_bytes(read_array(&mut reader)?) != FILE_VERSION {
        return Err(VaultError::Version);
    }
    let count = u32::from_le_bytes(read_array(&mut reader)?) as usize;
    if count > MAX_PROFILES {
        return Err(VaultError::Format);
    }
    let mut records = Vec::with_capacity(count);
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    for _ in 0..count {
        let profile: Profile = serde_json::from_slice(read_blob(&mut reader, 16_384)?)
            .map_err(|_| VaultError::Format)?;
        validate_profile(&profile)?;
        if !ids.insert(profile.id.clone()) || !names.insert(profile.name.to_lowercase()) {
            return Err(VaultError::Format);
        }
        let revision = i64::from_le_bytes(read_array(&mut reader)?);
        let wrapped_key = read_blob(&mut reader, 72)?.to_vec();
        let payload = read_blob(&mut reader, MAX_PAYLOAD + 40)?.to_vec();
        if revision < 0 || wrapped_key.len() != 72 || payload.len() < 40 {
            return Err(VaultError::Format);
        }
        records.push(Stored {
            profile,
            revision,
            wrapped_key,
            payload,
        });
    }
    if reader.position() != bytes.len() as u64 {
        return Err(VaultError::Format);
    }
    Ok(records)
}

fn validate_profile(profile: &Profile) -> Result<()> {
    if profile.id.len() != 36
        || Uuid::parse_str(&profile.id).is_err()
        || profile.name.trim().is_empty()
        || profile.name.len() > 120
        || profile.slots.is_empty()
        || profile.slots.len() > MAX_PASSWORDS
    {
        return Err(VaultError::Format);
    }
    let mut ids = HashSet::new();
    let mut aliases = HashSet::new();
    for slot in &profile.slots {
        if slot.id.len() != 36
            || Uuid::parse_str(&slot.id).is_err()
            || slot.alias.is_empty()
            || slot.alias.len() > 100
            || !ids.insert(&slot.id)
            || !aliases.insert(slot.alias.to_lowercase())
        {
            return Err(VaultError::Format);
        }
    }
    Ok(())
}
