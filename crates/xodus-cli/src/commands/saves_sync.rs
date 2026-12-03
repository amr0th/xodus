//! Cloud saves, the upload half: send a title's local save folder to its
//! Xbox connected storage without ever losing what is already there.
//!
//! The write protocol follows xodus-gaming/xodus#192 (GPL-3.0), and the
//! safety rules Tux-Force/xTux#26 (GPL-3.0) settled on:
//!
//!   PUT  lock?friendlyName=...        x-xbl-lock-ver: 1, x-xbl-lock-ext: 301
//!   POST atoms/<GUID>                 {"size"}            -> {"blobUri"}
//!   PUT  <blobUri>&comp=block&blockid=...                 (Azure, no token)
//!   POST atoms/<GUID>?commit=true     {"blockIds", "size"}
//!   PUT  savedgames/<name>?clientFileTime&displayName     {"atoms": [...]}
//!   DELETE lock
//!
//! with `x-xbl-contract-version: 2` and, while locked, `x-xbl-lock-ext: 300`.
//!
//! What keeps it safe:
//!
//!   - Nothing in the cloud is ever deleted. A container only here is
//!     uploaded; one only in the cloud is left alone.
//!   - A state file beside the save folder, `<wgs>-sync/<folder>.json`,
//!     records per container the cloud etag and a hash of the contents as of
//!     the last restore or upload. A container is uploaded when only the
//!     local copy changed since; one that changed in the cloud is not
//!     touched, and one that changed on both sides is a conflict that stays
//!     put until the user prefers the local copy.
//!   - Without a record, the cloud copy is downloaded and compared.
//!   - An empty listing is not believed: the service lists no containers for
//!     minutes at a time while they exist. Only its 404 means "nothing".
//!   - Every cloud container is downloaded into `<wgs>-backups/<stamp>-cloud`
//!     before it is replaced.
//!   - The lock is always given back, also when an upload fails.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use base64::Engine;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::saves::{
    BLOB_NAME_CHARS, Container, Entry, INDEX_VERSION, Layout, MANIFEST_VERSION, Request, Storage,
    TICKS_1601_TO_1970, component, guid_name, matching_folders, urlencode, with_pfn,
};

const STATE_VERSION: u32 = 1;
const WRITE_CONTRACT: &str = "2";
/// What other devices show as holding the lock.
const FRIENDLY_NAME: &str = "Ferestre";
/// Azure block size. Old storage service versions refuse blocks over 4 MiB,
/// and the SAS decides which version applies.
const BLOCK_SIZE: usize = 4 << 20;

/// One container as it is on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Local {
    pub name: String,
    pub display_name: Option<String>,
    /// RFC 3339, for the container's `clientFileTime`.
    pub modified: Option<String>,
    pub blobs: Vec<(String, Vec<u8>)>,
}

impl Local {
    fn size(&self) -> u64 {
        self.blobs.iter().map(|(_, d)| d.len() as u64).sum()
    }
}

/// Which account a state file belongs to, without writing its XUID down.
pub fn account_id(xuid: &str) -> String {
    hex(&Sha256::digest(format!("xodus-saves\0{xuid}").as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A container's contents, independent of how they are laid out: blob names
/// (case folded, as the runtime compares them) and bytes, in name order.
pub fn content_hash(blobs: &[(String, Vec<u8>)]) -> String {
    let mut sorted: Vec<(String, &[u8])> = blobs
        .iter()
        .map(|(name, data)| (name.to_lowercase(), data.as_slice()))
        .collect();
    sorted.sort();
    let mut digest = Sha256::new();
    for (name, data) in sorted {
        digest.update((name.len() as u64).to_le_bytes());
        digest.update(name.as_bytes());
        digest.update((data.len() as u64).to_le_bytes());
        digest.update(data);
    }
    hex(&digest.finalize())
}

// ---- reading the local folder ----------------------------------------------

/// The layout of an existing save folder.
pub fn detect_layout(folder: &Path) -> Result<Layout, String> {
    let index = folder.join("containers.index").is_file();
    let files = folder.join("files").is_dir();
    match (index, files) {
        (true, false) => Ok(Layout::Containers),
        (false, true) => Ok(Layout::Files),
        (true, true) => Err(format!(
            "{} has both containers.index and files; say which with --layout",
            folder.display()
        )),
        (false, false) => Err(format!("{} holds no saves", folder.display())),
    }
}

fn rfc3339_from_filetime(ticks: u64) -> Option<String> {
    let since_1970 = ticks.checked_sub(TICKS_1601_TO_1970)?;
    let secs = i64::try_from(since_1970 / 10_000_000).ok()?;
    let nanos = (since_1970 % 10_000_000) as u32 * 100;
    let time = chrono::DateTime::from_timestamp(secs, nanos)?;
    Some(format!(
        "{}.{:07}Z",
        time.format("%Y-%m-%dT%H:%M:%S"),
        nanos / 100
    ))
}

fn rfc3339_from_system(time: std::time::SystemTime) -> Option<String> {
    let since = time.duration_since(std::time::UNIX_EPOCH).ok()?;
    let ticks = since.as_secs() * 10_000_000 + u64::from(since.subsec_nanos() / 100);
    rfc3339_from_filetime(ticks + TICKS_1601_TO_1970)
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))
}

/// The containers in a save folder.
pub fn read_folder(folder: &Path, layout: Layout) -> Result<Vec<Local>, String> {
    let mut containers = match layout {
        Layout::Files => read_files(&folder.join("files"))?,
        Layout::Containers => read_containers(folder)?,
    };
    containers.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(containers)
}

/// XGameSaveFiles: every directory under `files` that holds files is a
/// container named by its path, and those files are its blobs.
fn read_files(files: &Path) -> Result<Vec<Local>, String> {
    let mut found = Vec::new();
    let mut stack = vec![(files.to_path_buf(), String::new())];
    while let Some((dir, name)) = stack.pop() {
        let entries =
            std::fs::read_dir(&dir).map_err(|e| format!("reading {}: {e}", dir.display()))?;
        let mut blobs = Vec::new();
        let mut newest = None;
        for entry in entries {
            let entry = entry.map_err(|e| format!("reading {}: {e}", dir.display()))?;
            let file_name = entry.file_name();
            let Some(leaf) = file_name.to_str() else {
                return Err(format!(
                    "{} is not UTF-8 and cannot be a save name",
                    entry.path().display()
                ));
            };
            let meta = std::fs::metadata(entry.path())
                .map_err(|e| format!("reading {}: {e}", entry.path().display()))?;
            if meta.is_dir() {
                let child = if name.is_empty() {
                    leaf.to_string()
                } else {
                    format!("{name}/{leaf}")
                };
                stack.push((entry.path(), child));
            } else if meta.is_file() {
                if name.is_empty() {
                    return Err(format!(
                        "{} sits directly in files/, outside any container",
                        entry.path().display()
                    ));
                }
                newest = newest.max(meta.modified().ok());
                blobs.push((component(leaf)?.to_string(), read(&entry.path())?));
            }
        }
        if !blobs.is_empty() {
            blobs.sort();
            found.push(Local {
                name,
                display_name: None,
                modified: newest.and_then(rfc3339_from_system),
                blobs,
            });
        }
    }
    Ok(found)
}

struct Reader<'a> {
    data: &'a [u8],
    what: &'a Path,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        if self.data.len() < n {
            return Err(format!("{} is truncated", self.what.display()));
        }
        let (head, tail) = self.data.split_at(n);
        self.data = tail;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn guid(&mut self) -> Result<Uuid, String> {
        Ok(Uuid::from_bytes_le(self.take(16)?.try_into().unwrap()))
    }
    fn units(&self, bytes: &[u8]) -> Result<String, String> {
        let units: Vec<u16> = bytes
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|u| *u != 0)
            .collect();
        String::from_utf16(&units).map_err(|_| format!("{} holds a bad name", self.what.display()))
    }
    fn wstr(&mut self) -> Result<String, String> {
        let n = self.u32()? as usize;
        let bytes = self.take(n.checked_mul(2).ok_or("string too long")?)?;
        let bytes = bytes.to_vec();
        self.units(&bytes)
    }
}

/// XGameSave: `containers.index` and the manifests it points at, in the
/// format the runtime writes (xgameruntime, xgamesave.c).
fn read_containers(folder: &Path) -> Result<Vec<Local>, String> {
    let index_path = folder.join("containers.index");
    let index = read(&index_path)?;
    let mut r = Reader {
        data: &index,
        what: &index_path,
    };
    let version = r.u32()?;
    if version != INDEX_VERSION {
        return Err(format!(
            "{} is version {version}; only {INDEX_VERSION} is understood",
            index_path.display()
        ));
    }
    let count = r.u32()?;
    r.u32()?;
    r.wstr()?; // AUMID
    r.u64()?; // written
    r.u32()?;
    r.wstr()?; // id
    r.u64()?; // quota
    let mut found = Vec::new();
    for _ in 0..count {
        let name = r.wstr()?;
        let display = r.wstr()?;
        r.wstr()?; // etag: the runtime makes up a new one on every write
        let number = r.u8()?;
        r.u32()?; // flags
        let dir = folder.join(guid_name(&r.guid()?));
        let mtime = r.u64()?;
        r.u64()?;
        let size = r.u64()?;

        let manifest_path = dir.join(format!("container.{number}"));
        let mut blobs = Vec::new();
        match std::fs::read(&manifest_path) {
            Ok(manifest) => {
                let mut m = Reader {
                    data: &manifest,
                    what: &manifest_path,
                };
                let version = m.u32()?;
                if version != MANIFEST_VERSION {
                    return Err(format!(
                        "{} is version {version}; only {MANIFEST_VERSION} is understood",
                        manifest_path.display()
                    ));
                }
                for _ in 0..m.u32()? {
                    let raw = m.take(BLOB_NAME_CHARS * 2)?.to_vec();
                    let blob = m.units(&raw)?;
                    let file = m.guid()?;
                    m.guid()?;
                    blobs.push((blob, read(&dir.join(guid_name(&file)))?));
                }
            }
            // The runtime's own reading: no manifest is an empty container.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("reading {}: {e}", manifest_path.display())),
        }
        let local = Local {
            name,
            display_name: Some(display).filter(|d| !d.is_empty()),
            modified: rfc3339_from_filetime(mtime),
            blobs,
        };
        if local.size() != size {
            return Err(format!(
                "container {} holds {} bytes, its index says {size}; is the game still running?",
                local.name,
                local.size()
            ));
        }
        found.push(local);
    }
    Ok(found)
}

/// The save folder to upload for this SCID: the configured user's, or the
/// only one there is. Guessing between several could send the wrong
/// profile's saves.
pub fn source_folder(root: &Path, suffix: &str, local_xuid: &str) -> Result<PathBuf, String> {
    let folders = matching_folders(root, suffix)?;
    let own = root.join(format!("{local_xuid}_{suffix}"));
    if let Some(folder) = folders.iter().find(|f| {
        f.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case(&format!("{local_xuid}_{suffix}")))
    }) {
        return Ok(folder.clone());
    }
    match folders.as_slice() {
        [] => Err(format!("no saves for this title in {}", root.display())),
        [only] => Ok(only.clone()),
        _ => Err(format!(
            "{} save folders for this title in {}; say which with --local-xuid (looked for {})",
            folders.len(),
            root.display(),
            own.display()
        )),
    }
}

// ---- state ------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Synced {
    pub etag: String,
    pub hash: String,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct State {
    pub version: u32,
    pub account: String,
    pub containers: BTreeMap<String, Synced>,
}

pub fn state_path(root: &Path, folder_name: &str) -> PathBuf {
    let name = root.file_name().and_then(|n| n.to_str()).unwrap_or("wgs");
    root.with_file_name(format!("{name}-sync"))
        .join(format!("{folder_name}.json"))
}

/// The state for this account; empty when there is none, it is unreadable,
/// or it belongs to another account. Empty only ever costs a download.
pub fn load_state(path: &Path, account: &str) -> State {
    let state: Option<State> = std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok());
    match state {
        Some(state) if state.version == STATE_VERSION && state.account == account => state,
        _ => State {
            version: STATE_VERSION,
            account: account.to_string(),
            containers: BTreeMap::new(),
        },
    }
}

pub fn save_state(path: &Path, state: &State) -> Result<(), String> {
    let dir = path.parent().ok_or("state path has no folder")?;
    std::fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    let mut file = tempfile::NamedTempFile::new_in(dir)
        .map_err(|e| format!("creating a file in {}: {e}", dir.display()))?;
    let bytes = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    std::io::Write::write_all(&mut file, &bytes)
        .and_then(|()| file.as_file().sync_all())
        .map_err(|e| format!("writing {}: {e}", path.display()))?;
    file.persist(path)
        .map_err(|e| format!("writing {}: {e}", path.display()))?;
    Ok(())
}

/// After a restore, every container on disk is what the cloud holds.
pub fn record_restore(
    root: &Path,
    folder_name: &str,
    account: &str,
    containers: &[Container],
) -> Result<(), String> {
    let state = State {
        version: STATE_VERSION,
        account: account.to_string(),
        containers: containers
            .iter()
            .map(|c| {
                (
                    c.entry.name.clone(),
                    Synced {
                        etag: c.entry.etag.clone(),
                        hash: content_hash(&c.blobs),
                    },
                )
            })
            .collect(),
    };
    save_state(&state_path(root, folder_name), &state)
}

// ---- deciding -----------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Not in the cloud yet.
    New,
    /// Changed here since the last sync; the cloud has not.
    Changed,
    /// The same on both sides.
    InSync,
    /// Changed in the cloud; nothing here since. Restore to take it.
    CloudNewer,
    /// Changed on both sides since the last sync, or never synced and
    /// different.
    Conflict,
    /// Synced before, and now missing from the cloud.
    GoneFromCloud,
}

impl Decision {
    fn name(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Changed => "changed",
            Self::InSync => "in-sync",
            Self::CloudNewer => "cloud-newer",
            Self::Conflict => "conflict",
            Self::GoneFromCloud => "gone-from-cloud",
        }
    }

    /// Whether to upload, given whether the user prefers the local copy.
    pub fn uploads(self, prefer_local: bool) -> bool {
        match self {
            Self::New | Self::Changed => true,
            Self::Conflict | Self::GoneFromCloud => prefer_local,
            Self::InSync | Self::CloudNewer => false,
        }
    }
}

/// Whether deciding needs the cloud copy's contents.
pub fn needs_cloud_content(local: &str, cloud_etag: Option<&str>, synced: Option<&Synced>) -> bool {
    match (cloud_etag, synced) {
        (Some(etag), Some(s)) => s.etag != etag && s.hash != local,
        (Some(_), None) => true,
        (None, _) => false,
    }
}

pub fn decide(
    local: &str,
    cloud_etag: Option<&str>,
    synced: Option<&Synced>,
    cloud_hash: Option<&str>,
) -> Decision {
    if cloud_etag.is_some() && cloud_hash == Some(local) {
        return Decision::InSync;
    }
    match (cloud_etag, synced) {
        (None, None) => Decision::New,
        (None, Some(_)) => Decision::GoneFromCloud,
        (Some(etag), Some(s)) if s.etag == etag => {
            if s.hash == local {
                Decision::InSync
            } else {
                Decision::Changed
            }
        }
        (Some(_), Some(s)) if s.hash == local => Decision::CloudNewer,
        (Some(_), _) => Decision::Conflict,
    }
}

// ---- writing --------------------------------------------------------------------

#[derive(serde::Serialize)]
struct Atom {
    atom: String,
    name: String,
    size: u64,
}

fn block_id(index: usize) -> String {
    // Every id of a blob must be as long as the others; twelve bytes encode
    // to sixteen characters with no padding to escape.
    base64::engine::general_purpose::STANDARD.encode(format!("block-{index:06}"))
}

fn ms_cv() -> String {
    format!("{}.0", Uuid::new_v4().simple())
}

async fn failure(what: &str, response: reqwest::Response) -> String {
    let status = response.status();
    let body: serde_json::Value = response.json().await.unwrap_or_default();
    let code = body["code"]
        .as_i64()
        .map(|c| format!(", code {c}"))
        .unwrap_or_default();
    format!("{what}: HTTP {status}{code}")
}

/// Container names as a URL path: each segment escaped, `/` kept.
fn container_path(name: &str) -> String {
    name.split('/').map(urlencode).collect::<Vec<_>>().join("/")
}

impl Storage<'_> {
    fn write(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(method, format!("{}/{path}", self.base))
            .header("Authorization", &self.auth)
            .header("x-xbl-contract-version", WRITE_CONTRACT)
            .header("x-xbl-pfn", &self.pfn)
            .header("MS-CV", ms_cv())
    }

    async fn lock(&self) -> Result<(), String> {
        let response = self
            .write(
                reqwest::Method::PUT,
                &format!("lock?friendlyName={}", urlencode(FRIENDLY_NAME)),
            )
            .header("x-xbl-lock-ver", "1")
            .header("x-xbl-lock-ext", "301")
            .send()
            .await
            .map_err(|e| format!("taking the save lock: {e}"))?;
        if response.status().is_success() {
            return Ok(());
        }
        let message = failure("taking the save lock", response).await;
        Err(format!("{message}; is the game running on another device?"))
    }

    async fn unlock(&self) -> Result<(), String> {
        let response = self
            .write(reqwest::Method::DELETE, "lock")
            .header("x-xbl-lock-ver", "1")
            .header("x-xbl-lock-ext", "300")
            .send()
            .await
            .map_err(|e| format!("giving the save lock back: {e}"))?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(failure("giving the save lock back", response).await)
        }
    }

    async fn upload_atom(&self, data: &[u8]) -> Result<String, String> {
        let atom = Uuid::new_v4().hyphenated().to_string().to_ascii_uppercase();
        let response = self
            .write(reqwest::Method::POST, &format!("atoms/{atom}"))
            .header("x-xbl-lock-ext", "300")
            .json(&serde_json::json!({ "size": data.len() }))
            .send()
            .await
            .map_err(|e| format!("creating an atom: {e}"))?;
        if !response.status().is_success() {
            return Err(failure("creating an atom", response).await);
        }
        let created: serde_json::Value = response
            .json()
            .await
            .map_err(|e| format!("reading the new atom: {e}"))?;
        let uri = created["blobUri"]
            .as_str()
            .ok_or("the new atom came without a blobUri")?;
        let uri = reqwest::Url::parse(uri).map_err(|e| format!("the atom's blobUri: {e}"))?;
        if uri.scheme() != "https" {
            return Err("the atom's blobUri is not https; not sending saves over it".into());
        }

        let mut ids = Vec::new();
        for (index, chunk) in data.chunks(BLOCK_SIZE).enumerate() {
            let id = block_id(index);
            let mut put = uri.clone();
            put.query_pairs_mut()
                .append_pair("comp", "block")
                .append_pair("blockid", &id);
            // A pre-signed URL: no Xbox token goes to Azure.
            let response = self
                .client
                .put(put)
                .header("x-ms-blob-type", "BlockBlob")
                .header("MS-CV", ms_cv())
                .body(chunk.to_vec())
                .send()
                .await
                .map_err(|e| format!("uploading a block: {e}"))?;
            if !response.status().is_success() {
                return Err(format!("uploading a block: HTTP {}", response.status()));
            }
            ids.push(id);
        }

        let response = self
            .write(reqwest::Method::POST, &format!("atoms/{atom}?commit=true"))
            .header("x-xbl-lock-ext", "300")
            .json(&serde_json::json!({ "blockIds": ids, "size": data.len() }))
            .send()
            .await
            .map_err(|e| format!("committing an atom: {e}"))?;
        if !response.status().is_success() {
            return Err(failure("committing an atom", response).await);
        }
        Ok(atom)
    }

    async fn upload_container(&self, local: &Local) -> Result<(), String> {
        let mut atoms = Vec::new();
        for (name, data) in &local.blobs {
            atoms.push(Atom {
                atom: self.upload_atom(data).await?,
                name: name.clone(),
                size: data.len() as u64,
            });
        }
        let mut query = Vec::new();
        if let Some(time) = &local.modified {
            query.push(format!("clientFileTime={}", urlencode(time)));
        }
        if let Some(display) = &local.display_name {
            query.push(format!("displayName={}", urlencode(display)));
        }
        let mut path = format!("savedgames/{}", container_path(&local.name));
        if !query.is_empty() {
            path = format!("{path}?{}", query.join("&"));
        }
        let response = self
            .write(reqwest::Method::PUT, &path)
            .header("x-xbl-lock-ext", "300")
            .json(&serde_json::json!({ "atoms": atoms }))
            .send()
            .await
            .map_err(|e| format!("writing container {}: {e}", local.name))?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(failure(&format!("writing container {}", local.name), response).await)
        }
    }
}

/// Keep cloud containers on disk before anything replaces them: one folder
/// per container with its blobs and what the service said about it.
fn back_up(dir: &Path, containers: &[Container]) -> Result<(), String> {
    for (i, container) in containers.iter().enumerate() {
        let folder = dir.join(format!("{i:04}"));
        std::fs::create_dir_all(&folder)
            .map_err(|e| format!("creating {}: {e}", folder.display()))?;
        let mut blobs = Vec::new();
        for (j, (name, data)) in container.blobs.iter().enumerate() {
            let file = format!("blob-{j:04}");
            std::fs::write(folder.join(&file), data)
                .map_err(|e| format!("writing {}: {e}", folder.join(&file).display()))?;
            blobs.push(serde_json::json!({ "name": name, "file": file }));
        }
        let entry = &container.entry;
        let about = serde_json::json!({
            "name": entry.name,
            "displayName": entry.display_name,
            "etag": entry.etag,
            "clientFileTime": entry.client_file_time,
            "size": entry.size,
            "blobs": blobs,
        });
        std::fs::write(
            folder.join("container.json"),
            serde_json::to_vec_pretty(&about).map_err(|e| e.to_string())?,
        )
        .map_err(|e| format!("writing {}: {e}", folder.display()))?;
    }
    Ok(())
}

// ---- the command -----------------------------------------------------------------

struct Row {
    local: Local,
    hash: String,
    decision: Decision,
    cloud: Option<Container>,
}

pub async fn push(
    client: &reqwest::Client,
    tokens: &xodus::tokens::TokenManager,
    request: Request,
) -> Result<(), String> {
    let target = super::saves::target(client, tokens, &request).await?;
    let root = with_pfn(
        request.from.as_deref().ok_or("--from is required")?,
        &target.pfn,
    )?;
    let folder = source_folder(&root, &target.suffix, &target.local_xuid)?;
    let folder_name = folder
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("save folder name is not UTF-8")?
        .to_string();
    let layout = match request.layout {
        Some(layout) => layout,
        None => detect_layout(&folder)?,
    };
    let mut locals = read_folder(&folder, layout)?;
    if !request.only.is_empty() {
        for name in &request.only {
            if !locals.iter().any(|l| &l.name == name) {
                return Err(format!("no container {name:?} in {}", folder.display()));
            }
        }
        locals.retain(|l| request.only.contains(&l.name));
    }
    let state_file = state_path(&root, &folder_name);
    let mut state = load_state(&state_file, &target.account);

    // Plan without the lock for a dry run; under it otherwise, so nothing
    // changes in the cloud between deciding and writing.
    let locked = !request.dry_run;
    if locked {
        target.storage.lock().await?;
    }
    let result = sync(&target.storage, &request, &root, locals, &mut state).await;
    let unlocked = if locked {
        target.storage.unlock().await
    } else {
        Ok(())
    };
    // Whatever was uploaded is recorded, even when a later step failed.
    if !request.dry_run {
        save_state(&state_file, &state)?;
    }
    let (report, backup) = result?;
    unlocked?;
    if request.json {
        println!(
            "{}",
            serde_json::json!({
                "layout": layout.name(),
                "dryRun": request.dry_run,
                "backup": backup,
                "containers": report,
            })
        );
    }
    Ok(())
}

async fn sync(
    storage: &Storage<'_>,
    request: &Request,
    root: &Path,
    locals: Vec<Local>,
    state: &mut State,
) -> Result<(Vec<serde_json::Value>, Option<PathBuf>), String> {
    let listing = storage.list().await?;
    if listing.entries.is_empty() && !(listing.never_saved && state.containers.is_empty()) {
        return Err(if listing.never_saved {
            "the cloud says nothing was ever saved, but these saves were synced before; \
             not uploading. Try again in a few minutes."
                .into()
        } else {
            "the cloud listed no containers, which it also does for a while when they \
             are there; not uploading. Try again in a few minutes."
                .into()
        });
    }
    let cloud: HashMap<&str, &Entry> = listing
        .entries
        .iter()
        .map(|e| (e.name.as_str(), e))
        .collect();

    let mut rows = Vec::new();
    for local in locals {
        let hash = content_hash(&local.blobs);
        let entry = cloud.get(local.name.as_str()).copied();
        let synced = state.containers.get(&local.name);
        let etag = entry.map(|e| e.etag.as_str());
        let mut downloaded = None;
        if let Some(entry) = entry.filter(|_| needs_cloud_content(&hash, etag, synced)) {
            downloaded = Some(storage.download(entry).await?);
        }
        let decision = decide(
            &hash,
            etag,
            synced,
            downloaded
                .as_ref()
                .map(|c| content_hash(&c.blobs))
                .as_deref(),
        );
        // Anything about to be replaced is backed up, so fetch it if the
        // decision did not need it.
        if let Some(entry) = entry
            && decision.uploads(request.prefer_local)
            && downloaded.is_none()
        {
            downloaded = Some(storage.download(entry).await?);
        }
        if let Some(entry) = entry
            && decision == Decision::InSync
        {
            state.containers.insert(
                local.name.clone(),
                Synced {
                    etag: entry.etag.clone(),
                    hash: hash.clone(),
                },
            );
        }
        rows.push(Row {
            local,
            hash,
            decision,
            cloud: downloaded,
        });
    }

    if !request.json {
        println!(
            "{} local containers, {} in the cloud{}",
            rows.len(),
            listing.entries.len(),
            if request.dry_run { " (dry run)" } else { "" }
        );
    }
    let mut report = Vec::new();
    for row in &rows {
        let upload = row.decision.uploads(request.prefer_local);
        if !request.json {
            println!(
                "  {:<15} {:<6} {:>10}  {}",
                row.decision.name(),
                if upload { "upload" } else { "keep" },
                row.local.size(),
                row.local.name
            );
        }
        report.push(serde_json::json!({
            "name": row.local.name,
            "decision": row.decision.name(),
            "upload": upload,
            "bytes": row.local.size(),
            "uploaded": false,
        }));
    }
    if !request.json {
        for entry in &listing.entries {
            if !rows.iter().any(|r| r.local.name == entry.name)
                && (request.only.is_empty() || request.only.contains(&entry.name))
            {
                println!(
                    "  {:<15} {:<6} {:>10}  {}",
                    "cloud-only", "keep", entry.size, entry.name
                );
            }
        }
        if rows.iter().any(|r| {
            matches!(r.decision, Decision::Conflict | Decision::GoneFromCloud)
                && !request.prefer_local
        }) {
            println!(
                "conflicts are kept as they are; --prefer-local uploads them, after a backup of the cloud copy"
            );
        }
    }
    if request.dry_run {
        return Ok((report, None));
    }

    let to_upload: Vec<usize> = (0..rows.len())
        .filter(|i| rows[*i].decision.uploads(request.prefer_local))
        .collect();
    if to_upload.is_empty() {
        if !request.json {
            println!("nothing to upload");
        }
        return Ok((report, None));
    }

    let replaced: Vec<Container> = to_upload
        .iter()
        .filter_map(|i| rows[*i].cloud.clone())
        .collect();
    let mut backup = None;
    if !replaced.is_empty() {
        let name = root.file_name().and_then(|n| n.to_str()).unwrap_or("wgs");
        let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
        let dir = root
            .with_file_name(format!("{name}-backups"))
            .join(format!("{stamp}-cloud"));
        back_up(&dir, &replaced)?;
        if !request.json {
            println!(
                "the cloud copies being replaced are kept in {}",
                dir.display()
            );
        }
        backup = Some(dir);
    }

    let mut uploaded = Vec::new();
    for i in to_upload {
        let row = &rows[i];
        storage.upload_container(&row.local).await?;
        report[i]["uploaded"] = true.into();
        uploaded.push(i);
        if !request.json {
            println!("uploaded {}", row.local.name);
        }
    }

    // The new etags, for the record. A container that does not show up yet is
    // simply not recorded: the next run compares contents instead.
    let after = storage.list().await?;
    for i in uploaded {
        let row = &rows[i];
        match after.entries.iter().find(|e| e.name == row.local.name) {
            Some(entry) => {
                state.containers.insert(
                    row.local.name.clone(),
                    Synced {
                        etag: entry.etag.clone(),
                        hash: row.hash.clone(),
                    },
                );
            }
            None => {
                state.containers.remove(&row.local.name);
                if !request.json {
                    println!(
                        "{} is not listed yet; the next run will check it",
                        row.local.name
                    );
                }
            }
        }
    }
    Ok((report, backup))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::saves::write_folder;

    fn entry(name: &str, display: Option<&str>, size: u64) -> Entry {
        Entry {
            name: name.into(),
            display_name: display.map(str::to_string),
            etag: "\"0x1\"".into(),
            client_file_time: Some("2026-10-25T00:52:03.2370000Z".into()),
            size,
        }
    }

    fn containers() -> Vec<Container> {
        vec![
            Container {
                entry: entry("slot1", Some("Slot 1"), 5),
                blobs: vec![("data".into(), vec![7, 8, 9]), ("meta".into(), vec![1, 2])],
            },
            Container {
                entry: entry("u/SOLO", Some("Solo"), 1),
                blobs: vec![("y.data".into(), vec![3])],
            },
        ]
    }

    #[test]
    fn a_restored_folder_reads_back_in_both_layouts() {
        for layout in [Layout::Files, Layout::Containers] {
            let dir = tempfile::tempdir().unwrap();
            let folder = dir.path().join("F");
            write_folder(&folder, layout, "P!Game", &containers()).unwrap();
            assert_eq!(detect_layout(&folder).unwrap(), layout);
            let locals = read_folder(&folder, layout).unwrap();
            assert_eq!(locals.len(), 2, "{layout:?}");
            for (local, cloud) in locals.iter().zip(containers()) {
                assert_eq!(local.name, cloud.entry.name);
                assert_eq!(local.blobs, cloud.blobs);
                assert_eq!(content_hash(&local.blobs), content_hash(&cloud.blobs));
            }
            if layout == Layout::Containers {
                assert_eq!(locals[0].display_name.as_deref(), Some("Slot 1"));
                assert_eq!(
                    locals[0].modified.as_deref(),
                    Some("2026-10-25T00:52:03.2370000Z")
                );
            } else {
                assert_eq!(locals[0].display_name, None);
                assert!(locals[0].modified.is_some());
            }
        }
    }

    #[test]
    fn a_truncated_index_is_an_error_not_an_empty_folder() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("F");
        write_folder(&folder, Layout::Containers, "P!Game", &containers()).unwrap();
        let index = folder.join("containers.index");
        let bytes = std::fs::read(&index).unwrap();
        std::fs::write(&index, &bytes[..bytes.len() - 3]).unwrap();
        assert!(read_folder(&folder, Layout::Containers).is_err());
    }

    #[test]
    fn a_file_outside_any_container_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("files")).unwrap();
        std::fs::write(dir.path().join("files/loose"), b"x").unwrap();
        assert!(read_folder(dir.path(), Layout::Files).is_err());
    }

    #[test]
    fn the_hash_ignores_order_and_name_case_but_not_contents() {
        let a = content_hash(&[("A".into(), vec![1]), ("b".into(), vec![2])]);
        let b = content_hash(&[("b".into(), vec![2]), ("a".into(), vec![1])]);
        assert_eq!(a, b);
        assert_ne!(
            a,
            content_hash(&[("a".into(), vec![1]), ("b".into(), vec![3])])
        );
        assert_ne!(
            content_hash(&[("ab".into(), vec![])]),
            content_hash(&[("a".into(), b"b".to_vec())])
        );
    }

    fn synced(etag: &str, hash: &str) -> Synced {
        Synced {
            etag: etag.into(),
            hash: hash.into(),
        }
    }

    #[test]
    fn decisions() {
        use Decision::*;
        let s = synced("e1", "h1");
        // never seen in the cloud
        assert_eq!(decide("h1", None, None, None), New);
        assert_eq!(decide("h1", None, Some(&s), None), GoneFromCloud);
        // cloud unchanged since the last sync
        assert_eq!(decide("h1", Some("e1"), Some(&s), None), InSync);
        assert_eq!(decide("h2", Some("e1"), Some(&s), None), Changed);
        // cloud changed
        assert_eq!(decide("h1", Some("e2"), Some(&s), None), CloudNewer);
        assert_eq!(decide("h2", Some("e2"), Some(&s), Some("h3")), Conflict);
        assert_eq!(decide("h2", Some("e2"), Some(&s), Some("h2")), InSync);
        // no record
        assert_eq!(decide("h2", Some("e2"), None, Some("h3")), Conflict);
        assert_eq!(decide("h2", Some("e2"), None, Some("h2")), InSync);
    }

    #[test]
    fn the_cloud_copy_is_read_only_when_it_decides_something() {
        let s = synced("e1", "h1");
        assert!(!needs_cloud_content("h2", None, Some(&s)));
        assert!(!needs_cloud_content("h2", Some("e1"), Some(&s)));
        assert!(!needs_cloud_content("h1", Some("e2"), Some(&s)));
        assert!(needs_cloud_content("h2", Some("e2"), Some(&s)));
        assert!(needs_cloud_content("h1", Some("e1"), None));
    }

    #[test]
    fn only_changes_upload_unless_the_local_copy_is_preferred() {
        use Decision::*;
        for d in [New, Changed] {
            assert!(d.uploads(false));
        }
        for d in [InSync, CloudNewer, Conflict, GoneFromCloud] {
            assert!(!d.uploads(false), "{d:?}");
        }
        assert!(Conflict.uploads(true));
        assert!(GoneFromCloud.uploads(true));
        assert!(!CloudNewer.uploads(true));
        assert!(!InSync.uploads(true));
    }

    #[test]
    fn state_belongs_to_one_account() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("wgs");
        let path = state_path(&root, "F");
        assert_eq!(path, dir.path().join("wgs-sync/F.json"));
        record_restore(&root, "F", "me", &containers()).unwrap();
        let mine = load_state(&path, "me");
        assert_eq!(mine.containers.len(), 2);
        assert_eq!(mine.containers["slot1"].etag, "\"0x1\"");
        assert_eq!(
            mine.containers["slot1"].hash,
            content_hash(&containers()[0].blobs)
        );
        assert!(load_state(&path, "someone else").containers.is_empty());
        assert!(
            load_state(&dir.path().join("none.json"), "me")
                .containers
                .is_empty()
        );
        assert_ne!(account_id("1"), account_id("2"));
        assert_eq!(account_id("1").len(), 64);
    }

    #[test]
    fn the_folder_to_upload_is_never_a_guess() {
        let dir = tempfile::tempdir().unwrap();
        let suffix = "0000000000000000000000006A24AB5C";
        let a = dir.path().join(format!("0000000000000000_{suffix}"));
        std::fs::create_dir_all(&a).unwrap();
        assert_eq!(
            source_folder(dir.path(), suffix, "0000000000000000").unwrap(),
            a
        );
        assert_eq!(
            source_folder(dir.path(), suffix, "0000000000000001").unwrap(),
            a
        );
        let b = dir.path().join(format!("0009ABCD12345678_{suffix}"));
        std::fs::create_dir_all(&b).unwrap();
        assert_eq!(
            source_folder(dir.path(), suffix, "0009ABCD12345678").unwrap(),
            b
        );
        assert!(source_folder(dir.path(), suffix, "0000000000000001").is_err());
        assert!(source_folder(&dir.path().join("x"), suffix, "0000000000000000").is_err());
    }

    #[test]
    fn filetimes_become_what_the_service_lists() {
        assert_eq!(
            rfc3339_from_filetime(crate::commands::saves::filetime(Some(
                "2026-10-25T00:52:03.2370000Z"
            )))
            .as_deref(),
            Some("2026-10-25T00:52:03.2370000Z")
        );
        assert_eq!(rfc3339_from_filetime(0), None);
    }

    #[test]
    fn block_ids_are_equal_length_base64() {
        assert_eq!(block_id(0), "YmxvY2stMDAwMDAw");
        assert_eq!(block_id(0).len(), block_id(999_999).len());
        assert_ne!(block_id(1), block_id(2));
    }

    #[test]
    fn container_names_keep_their_slashes_in_the_path() {
        assert_eq!(container_path("u/SOLO save"), "u/SOLO%20save");
    }

    #[test]
    fn cloud_copies_are_backed_up_with_their_names() {
        let dir = tempfile::tempdir().unwrap();
        back_up(dir.path(), &containers()).unwrap();
        let about: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("0001/container.json")).unwrap())
                .unwrap();
        assert_eq!(about["name"], "u/SOLO");
        assert_eq!(about["blobs"][0]["name"], "y.data");
        assert_eq!(
            std::fs::read(dir.path().join("0001/blob-0000")).unwrap(),
            [3]
        );
    }
}
