//! Cloud saves: read a title's Xbox connected storage and lay it out the way
//! the runtime reads saves, so a fresh install picks up where Windows left off.
//!
//! A restore is read-only towards the service. Every request it makes is a
//! GET: listing the containers, reading a container's atom map and reading an
//! atom, so a pull can never damage what is in the cloud. Uploading lives in
//! `saves_sync`, which records what it last saw beside the save folder; a
//! restore records the same, so the next upload knows where it starts from.
//!
//! Endpoints (see docs/xbox/titlestorage.md):
//!
//!   GET connectedstorage/users/xuid(X)/scids/S                 the containers
//!   GET connectedstorage/users/xuid(X)/scids/S/<name>,savedgame  its atoms
//!   GET connectedstorage/users/xuid(X)/scids/S/<atom>,binary   one blob
//!
//! with `x-xbl-contract-version: 107` and `x-xbl-pfn`, under an ordinary
//! `http://xboxlive.com` token. A token with a title claim is refused (2019).
//!
//! On disk, under the package's `SystemAppData\wgs`, one folder per user and
//! service configuration, `<XUID>_<SCID>`, holds either
//!
//!   - XGameSave containers: `containers.index`, and per container a GUID
//!     folder with a `container.<N>` manifest and one GUID file per blob; or
//!   - XGameSaveFiles: a plain `files` tree, a container `a/b` being the
//!     directory `files/a/b` and each blob a file in it.
//!
//! The service does not say which API wrote a container. XGameSaveFiles
//! uploads without a display name and XGameSave always sets one, so a title
//! whose containers carry none is laid out as files; `--layout` overrides.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use uuid::Uuid;

use super::collections::{auth_header, xsts_for};

const RELYING_PARTY: &str = "http://xboxlive.com";
const STORAGE: &str = "https://titlestorage.xboxlive.com/connectedstorage";
const TITLEHUB: &str = "https://titlehub.xboxlive.com";
pub(super) const SAVED_GAME: &str = ",savedgame";

/// What the runtime writes for a new index and manifest. Anything else it
/// refuses to read (xgameruntime, xgamesave.c).
pub(super) const INDEX_VERSION: u32 = 14;
pub(super) const MANIFEST_VERSION: u32 = 4;
pub(super) const BLOB_NAME_CHARS: usize = 64;
const DEFAULT_QUOTA: u64 = 256 << 20;
pub(super) const TICKS_1601_TO_1970: u64 = 116_444_736_000_000_000;

/// Which save API the folder is laid out for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    Files,
    Containers,
}

impl Layout {
    pub fn parse(value: &str) -> Result<Option<Self>, String> {
        match value {
            "auto" => Ok(None),
            "files" => Ok(Some(Self::Files)),
            "containers" => Ok(Some(Self::Containers)),
            other => Err(format!(
                "--layout wants auto, files or containers, not {other:?}"
            )),
        }
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Files => "files",
            Self::Containers => "containers",
        }
    }
}

/// One container as the service lists it.
#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub display_name: Option<String>,
    pub etag: String,
    pub client_file_time: Option<String>,
    pub size: u64,
}

/// One container and its blobs, downloaded.
#[derive(Debug, Clone)]
pub struct Container {
    pub entry: Entry,
    pub blobs: Vec<(String, Vec<u8>)>,
}

/// The containers in a listing page, and the token for the next page.
pub fn parse_listing(json: &serde_json::Value) -> (Vec<Entry>, Option<String>) {
    let mut entries = Vec::new();
    for blob in json["blobs"].as_array().into_iter().flatten() {
        let Some(file_name) = blob["fileName"].as_str() else {
            continue;
        };
        // Only saved-game containers; anything else in the listing is not
        // something the save APIs read.
        let Some(name) = file_name
            .len()
            .checked_sub(SAVED_GAME.len())
            .filter(|at| file_name[*at..].eq_ignore_ascii_case(SAVED_GAME))
            .map(|at| &file_name[..at])
        else {
            continue;
        };
        entries.push(Entry {
            name: name.to_string(),
            display_name: blob["displayName"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            etag: blob["etag"].as_str().unwrap_or_default().to_string(),
            client_file_time: blob["clientFileTime"].as_str().map(str::to_string),
            size: blob["size"].as_u64().unwrap_or(0),
        });
    }
    let next = json["pagingInfo"]["continuationToken"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    (entries, next)
}

/// A container's blobs: name and atom id (`<GUID>,binary`).
pub fn parse_atoms(json: &serde_json::Value) -> Vec<(String, String)> {
    let mut atoms: Vec<(String, String)> = json["atoms"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(name, atom)| Some((name.clone(), atom.as_str()?.to_string())))
        .collect();
    atoms.sort();
    atoms
}

/// The layout a title's containers were written with, when not given.
pub fn guess_layout(entries: &[Entry]) -> Layout {
    if !entries.is_empty() && entries.iter().all(|e| e.display_name.is_none()) {
        Layout::Files
    } else {
        Layout::Containers
    }
}

/// The SCID as the folder suffix: 32 uppercase hex digits.
pub fn scid_suffix(scid: &str) -> Result<String, String> {
    let digits: String = scid.chars().filter(|c| *c != '-').collect();
    if digits.len() != 32 || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("{scid:?} is not a service configuration id"));
    }
    Ok(digits.to_ascii_uppercase())
}

/// The 16 hex digits a save folder starts with.
pub fn folder_xuid(value: &str) -> Result<String, String> {
    if value.is_empty() || value.len() > 16 || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("--local-xuid wants up to 16 hexadecimal digits".into());
    }
    Ok(format!("{:0>16}", value.to_ascii_uppercase()))
}

/// A path component from the service, or an error. Names come from the cloud
/// and become paths here, so nothing may climb out of the folder.
pub(super) fn component(name: &str) -> Result<&str, String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', '\0'])
        || name.chars().any(char::is_control)
    {
        return Err(format!("unsafe name in cloud save: {name:?}"));
    }
    Ok(name)
}

fn container_dir(files: &Path, name: &str) -> Result<PathBuf, String> {
    let mut dir = files.to_path_buf();
    for part in name.split('/') {
        dir.push(component(part)?);
    }
    Ok(dir)
}

/// RFC 3339 to a FILETIME; now, when absent or unreadable.
pub(super) fn filetime(value: Option<&str>) -> u64 {
    let parsed = value.and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok());
    let utc = parsed.map_or_else(chrono::Utc::now, |t| t.with_timezone(&chrono::Utc));
    let ticks =
        utc.timestamp() as i128 * 10_000_000 + i128::from(utc.timestamp_subsec_nanos() / 100);
    u64::try_from(ticks + i128::from(TICKS_1601_TO_1970)).unwrap_or(0)
}

/// A GUID as the runtime names files: 32 uppercase hex digits.
pub(super) fn guid_name(guid: &Uuid) -> String {
    guid.simple().to_string().to_ascii_uppercase()
}

fn put_wstr(out: &mut Vec<u8>, value: &str) {
    let units: Vec<u16> = value.encode_utf16().collect();
    out.extend_from_slice(&(units.len() as u32).to_le_bytes());
    for unit in units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
}

fn write_file(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("creating {}: {e}", parent.display()))?;
    }
    std::fs::write(path, data).map_err(|e| format!("writing {}: {e}", path.display()))
}

/// Write the containers into an empty save folder.
pub fn write_folder(
    folder: &Path,
    layout: Layout,
    aumid: &str,
    containers: &[Container],
) -> Result<(), String> {
    match layout {
        Layout::Files => {
            let files = folder.join("files");
            std::fs::create_dir_all(&files)
                .map_err(|e| format!("creating {}: {e}", files.display()))?;
            for container in containers {
                let dir = container_dir(&files, &container.entry.name)?;
                std::fs::create_dir_all(&dir)
                    .map_err(|e| format!("creating {}: {e}", dir.display()))?;
                for (name, data) in &container.blobs {
                    write_file(&dir.join(component(name)?), data)?;
                }
            }
        }
        Layout::Containers => {
            let mut index = Vec::new();
            index.extend_from_slice(&INDEX_VERSION.to_le_bytes());
            index.extend_from_slice(&(containers.len() as u32).to_le_bytes());
            index.extend_from_slice(&0u32.to_le_bytes());
            put_wstr(&mut index, aumid);
            index.extend_from_slice(&filetime(None).to_le_bytes());
            index.extend_from_slice(&3u32.to_le_bytes());
            put_wstr(&mut index, &Uuid::new_v4().hyphenated().to_string());
            index.extend_from_slice(&DEFAULT_QUOTA.to_le_bytes());
            for container in containers {
                let entry = &container.entry;
                let folder_guid = Uuid::new_v4();
                let dir = folder.join(guid_name(&folder_guid));
                let mut manifest = Vec::new();
                manifest.extend_from_slice(&MANIFEST_VERSION.to_le_bytes());
                manifest.extend_from_slice(&(container.blobs.len() as u32).to_le_bytes());
                let mut size = 0u64;
                for (name, data) in &container.blobs {
                    let units: Vec<u16> = component(name)?.encode_utf16().collect();
                    if units.len() >= BLOB_NAME_CHARS {
                        return Err(format!("blob name too long for a manifest: {name:?}"));
                    }
                    let file = Uuid::new_v4();
                    write_file(&dir.join(guid_name(&file)), data)?;
                    let mut fixed = [0u8; BLOB_NAME_CHARS * 2];
                    for (i, unit) in units.iter().enumerate() {
                        fixed[i * 2..i * 2 + 2].copy_from_slice(&unit.to_le_bytes());
                    }
                    manifest.extend_from_slice(&fixed);
                    manifest.extend_from_slice(&file.to_bytes_le());
                    manifest.extend_from_slice(&file.to_bytes_le());
                    size += data.len() as u64;
                }
                write_file(&dir.join("container.1"), &manifest)?;
                put_wstr(&mut index, &entry.name);
                put_wstr(
                    &mut index,
                    entry.display_name.as_deref().unwrap_or(&entry.name),
                );
                put_wstr(&mut index, &entry.etag);
                index.push(1);
                index.extend_from_slice(&1u32.to_le_bytes());
                index.extend_from_slice(&folder_guid.to_bytes_le());
                index.extend_from_slice(&filetime(entry.client_file_time.as_deref()).to_le_bytes());
                index.extend_from_slice(&0u64.to_le_bytes());
                index.extend_from_slice(&size.to_le_bytes());
            }
            write_file(&folder.join("containers.index"), &index)?;
        }
    }
    Ok(())
}

/// Folders in `root` the runtime would consider for this SCID: `<16 hex>_<suffix>`.
pub(super) fn matching_folders(root: &Path, suffix: &str) -> Result<Vec<PathBuf>, String> {
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("reading {}: {e}", root.display())),
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.len() == 16 + 1 + 32
            && name.as_bytes()[16] == b'_'
            && name[17..].eq_ignore_ascii_case(suffix)
            && entry.path().is_dir()
        {
            found.push(entry.path());
        }
    }
    found.sort();
    Ok(found)
}

/// Put a staged folder in place as the only save folder for its SCID.
///
/// Every folder the runtime could otherwise choose is moved, whole, under
/// `<root>-backups/<stamp>/`; nothing is deleted. Returns that backup
/// directory when anything was moved.
pub fn install(
    root: &Path,
    staged: &Path,
    folder_name: &str,
    suffix: &str,
    stamp: &str,
) -> Result<Option<PathBuf>, String> {
    let existing = matching_folders(root, suffix)?;
    let mut backup = None;
    if !existing.is_empty() {
        let name = root.file_name().and_then(|n| n.to_str()).unwrap_or("wgs");
        let dir = root.with_file_name(format!("{name}-backups")).join(stamp);
        std::fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
        for folder in existing {
            let target = dir.join(folder.file_name().unwrap_or_default());
            std::fs::rename(&folder, &target)
                .map_err(|e| format!("moving {} aside: {e}", folder.display()))?;
        }
        backup = Some(dir);
    }
    std::fs::create_dir_all(root).map_err(|e| format!("creating {}: {e}", root.display()))?;
    let target = root.join(folder_name);
    std::fs::rename(staged, &target).map_err(|e| format!("placing {}: {e}", target.display()))?;
    Ok(backup)
}

/// `--to` with `{PFN}` replaced, so a caller can name the package's folder
/// without knowing the package family name; Xbox says what it is.
pub fn with_pfn(to: &Path, pfn: &str) -> Result<PathBuf, String> {
    component(pfn)?;
    let text = to
        .to_str()
        .ok_or_else(|| format!("{} is not UTF-8", to.display()))?;
    Ok(PathBuf::from(text.replace("{PFN}", pfn)))
}

/// An authorised reader of one user's storage for one SCID. Writing is in
/// `saves_sync`.
pub(super) struct Storage<'a> {
    pub(super) client: &'a reqwest::Client,
    pub(super) auth: String,
    pub(super) pfn: String,
    pub(super) base: String,
}

/// What the service listed. `never_saved` is its 404 (code 2005): nothing was
/// ever stored for the SCID. An empty listing without it is not the same
/// thing: the service has been seen to list no containers for minutes at a
/// time while they were there.
pub(super) struct Listing {
    pub(super) entries: Vec<Entry>,
    pub(super) never_saved: bool,
}

impl Storage<'_> {
    pub(super) async fn get(&self, url: &str) -> Result<(reqwest::StatusCode, Vec<u8>), String> {
        let response = self
            .client
            .get(url)
            .header("Authorization", &self.auth)
            .header("x-xbl-contract-version", "107")
            .header("x-xbl-pfn", &self.pfn)
            .header("MS-CV", format!("{}.0", Uuid::new_v4().simple()))
            .send()
            .await
            .map_err(|e| format!("request failed: {e}"))?;
        let status = response.status();
        let body = response
            .bytes()
            .await
            .map_err(|e| format!("reading the response: {e}"))?;
        Ok((status, body.to_vec()))
    }

    async fn get_json(&self, url: &str) -> Result<Option<serde_json::Value>, String> {
        let (status, body) = self.get(url).await?;
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        // 404 with code 2005: nothing was ever saved for this SCID.
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            let code = json["code"]
                .as_i64()
                .map(|c| format!(", code {c}"))
                .unwrap_or_default();
            return Err(format!("cloud storage answered HTTP {status}{code}"));
        }
        Ok(Some(json))
    }

    pub(super) async fn list(&self) -> Result<Listing, String> {
        let mut entries = Vec::new();
        let mut url = self.base.clone();
        loop {
            let Some(page) = self.get_json(&url).await? else {
                let never_saved = entries.is_empty();
                return Ok(Listing {
                    entries,
                    never_saved,
                });
            };
            let (mut found, next) = parse_listing(&page);
            entries.append(&mut found);
            match next {
                Some(token) => {
                    url = format!("{}?continuationToken={}", self.base, urlencode(&token));
                }
                None => {
                    return Ok(Listing {
                        entries,
                        never_saved: false,
                    });
                }
            }
        }
    }

    pub(super) async fn download(&self, entry: &Entry) -> Result<Container, String> {
        let map = self
            .get_json(&format!("{}/{}{}", self.base, entry.name, SAVED_GAME))
            .await?
            .ok_or_else(|| format!("container {} vanished while reading", entry.name))?;
        let mut blobs = Vec::new();
        for (name, atom) in parse_atoms(&map) {
            let (status, data) = self.get(&format!("{}/{}", self.base, atom)).await?;
            if !status.is_success() {
                return Err(format!("{}/{name}: HTTP {status}", entry.name));
            }
            blobs.push((name, data));
        }
        let total: u64 = blobs.iter().map(|(_, d)| d.len() as u64).sum();
        if total != entry.size {
            return Err(format!(
                "{}: downloaded {total} bytes, the cloud lists {}",
                entry.name, entry.size
            ));
        }
        Ok(Container {
            entry: entry.clone(),
            blobs,
        })
    }
}

pub(super) fn urlencode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// The title's package family name and SCID, from TitleHub.
async fn title_identity(
    client: &reqwest::Client,
    auth: &str,
    xuid: &str,
    title_id: i64,
) -> Result<(String, String), String> {
    let url =
        format!("{TITLEHUB}/users/xuid({xuid})/titles/titleid({title_id})/decoration/scid,detail");
    let response = client
        .get(&url)
        .header("Authorization", auth)
        .header("x-xbl-contract-version", "2")
        .header("Accept-Language", "en-GB")
        .header("MS-CV", format!("{}.0", Uuid::new_v4().simple()))
        .send()
        .await
        .map_err(|e| format!("title lookup failed: {e}"))?;
    let status = response.status();
    let json: serde_json::Value = response.json().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("title lookup answered HTTP {status}"));
    }
    let title = &json["titles"][0];
    let pfn = title["pfn"].as_str().filter(|s| !s.is_empty());
    let scid = title["serviceConfigId"].as_str().filter(|s| !s.is_empty());
    match (pfn, scid) {
        (Some(pfn), Some(scid)) => Ok((pfn.to_string(), scid.to_string())),
        _ => Err(format!(
            "title {title_id} has no package family name or service configuration on Xbox"
        )),
    }
}

pub struct Request {
    pub title_id: i64,
    pub pfn: Option<String>,
    pub scid: Option<String>,
    /// The `wgs` directory to restore into; None only lists.
    pub to: Option<PathBuf>,
    /// The `wgs` directory to upload from; see `saves_sync`.
    pub from: Option<PathBuf>,
    /// Upload a container that changed both here and in the cloud.
    pub prefer_local: bool,
    /// Only these containers; all when empty.
    pub only: Vec<String>,
    pub local_xuid: String,
    pub layout: Option<Layout>,
    pub dry_run: bool,
    pub json: bool,
}

/// The title's storage for the signed-in user, and where its saves live here.
pub(super) struct Target<'a> {
    pub(super) storage: Storage<'a>,
    /// Identifies the account in the sync state without storing its XUID.
    pub(super) account: String,
    pub(super) pfn: String,
    pub(super) suffix: String,
    pub(super) local_xuid: String,
}

pub(super) async fn target<'a>(
    client: &'a reqwest::Client,
    tokens: &xodus::tokens::TokenManager,
    request: &Request,
) -> Result<Target<'a>, String> {
    let xsts = xsts_for(client, tokens, RELYING_PARTY).await?;
    let xuid = xsts
        .xuid()
        .ok_or("the Xbox token carries no user id")?
        .to_string();
    let auth = auth_header(xsts)?;
    let (pfn, scid) = match (request.pfn.clone(), request.scid.clone()) {
        (Some(pfn), Some(scid)) => (pfn, scid),
        (pfn, scid) => {
            let (found_pfn, found_scid) =
                title_identity(client, &auth, &xuid, request.title_id).await?;
            (pfn.unwrap_or(found_pfn), scid.unwrap_or(found_scid))
        }
    };
    let suffix = scid_suffix(&scid)?;
    let local_xuid = folder_xuid(&request.local_xuid)?;
    Ok(Target {
        storage: Storage {
            client,
            auth,
            pfn: pfn.clone(),
            base: format!(
                "{STORAGE}/users/xuid({xuid})/scids/{}",
                scid.to_ascii_lowercase()
            ),
        },
        account: super::saves_sync::account_id(&xuid),
        pfn,
        suffix,
        local_xuid,
    })
}

pub async fn run(
    client: &reqwest::Client,
    tokens: &xodus::tokens::TokenManager,
    request: Request,
) -> ExitCode {
    let result = if request.from.is_some() {
        super::saves_sync::push(client, tokens, request).await
    } else {
        pull(client, tokens, request).await
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

async fn pull(
    client: &reqwest::Client,
    tokens: &xodus::tokens::TokenManager,
    request: Request,
) -> Result<(), String> {
    let Target {
        storage,
        account,
        pfn,
        suffix,
        local_xuid,
    } = target(client, tokens, &request).await?;
    let to = match &request.to {
        Some(to) => Some(with_pfn(to, &pfn)?),
        None => None,
    };
    let entries = storage.list().await?.entries;
    let layout = request.layout.unwrap_or_else(|| guess_layout(&entries));
    let bytes: u64 = entries.iter().map(|e| e.size).sum();
    let latest = entries
        .iter()
        .filter_map(|e| e.client_file_time.clone())
        .max();

    let mut report = serde_json::json!({
        "containers": entries.len(),
        "bytes": bytes,
        "latest": latest,
        "layout": layout.name(),
        "restored": false,
        "backup": null,
    });
    if !request.json {
        println!(
            "{} cloud containers, {bytes} bytes, laid out as {}",
            entries.len(),
            layout.name()
        );
        for entry in &entries {
            println!(
                "  {:>10}  {}  {}",
                entry.size,
                entry.client_file_time.as_deref().unwrap_or("-"),
                entry.name
            );
        }
    }

    if let (Some(root), false) = (&to, request.dry_run) {
        if entries.is_empty() {
            if !request.json {
                println!("nothing to restore");
            }
        } else {
            let mut containers = Vec::new();
            for entry in &entries {
                containers.push(storage.download(entry).await?);
            }
            std::fs::create_dir_all(root)
                .map_err(|e| format!("creating {}: {e}", root.display()))?;
            let staging = tempfile::Builder::new()
                .prefix(".cloud-restore-")
                .tempdir_in(root.parent().unwrap_or(root))
                .map_err(|e| format!("creating a staging folder: {e}"))?;
            let folder_name = format!("{local_xuid}_{suffix}");
            let staged = staging.path().join(&folder_name);
            write_folder(&staged, layout, &format!("{pfn}!Game"), &containers)?;
            let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
            let backup = install(root, &staged, &folder_name, &suffix, &stamp)?;
            // What is on disk now is what the cloud holds: the starting point
            // of the next upload.
            super::saves_sync::record_restore(root, &folder_name, &account, &containers)?;
            report["restored"] = true.into();
            report["backup"] = backup
                .as_ref()
                .map(|p| serde_json::Value::String(p.display().to_string()))
                .unwrap_or_default();
            if !request.json {
                println!("restored into {}", root.display());
                if let Some(backup) = &backup {
                    println!("earlier local saves kept in {}", backup.display());
                }
            }
        }
    }
    if request.json {
        println!("{report}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entry(name: &str, display: Option<&str>, size: u64) -> Entry {
        Entry {
            name: name.into(),
            display_name: display.map(str::to_string),
            etag: "\"0x1\"".into(),
            client_file_time: Some("2026-10-25T00:52:03.2370000Z".into()),
            size,
        }
    }

    #[test]
    fn a_listing_yields_saved_game_containers_and_the_next_page() {
        let page = json!({
            "blobs": [
                {"fileName": "a/b,savedgame", "etag": "\"0x1\"", "size": 3},
                {"fileName": "c,savedGame", "displayName": "Slot", "size": 1},
                {"fileName": "other,binary", "size": 9}
            ],
            "pagingInfo": {"continuationToken": "next", "totalItems": 3}
        });
        let (entries, next) = parse_listing(&page);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "a/b");
        assert_eq!(entries[0].display_name, None);
        assert_eq!(entries[1].name, "c");
        assert_eq!(entries[1].display_name.as_deref(), Some("Slot"));
        assert_eq!(next.as_deref(), Some("next"));
        assert_eq!(
            parse_listing(&json!({"pagingInfo": {"continuationToken": null}})).1,
            None
        );
    }

    #[test]
    fn atoms_are_read_from_the_map() {
        let map = json!({"atoms": {"b.data": "G2,binary", "a.data": "G1,binary"}});
        assert_eq!(
            parse_atoms(&map),
            [
                ("a.data".into(), "G1,binary".into()),
                ("b.data".into(), "G2,binary".into())
            ]
        );
    }

    #[test]
    fn containers_without_display_names_are_files() {
        assert_eq!(guess_layout(&[entry("a", None, 1)]), Layout::Files);
        assert_eq!(
            guess_layout(&[entry("a", None, 1), entry("b", Some("B"), 1)]),
            Layout::Containers
        );
        assert_eq!(guess_layout(&[]), Layout::Containers);
    }

    #[test]
    fn identifiers_become_folder_names() {
        assert_eq!(
            scid_suffix("00000000-0000-0000-0000-00006a24ab5c").unwrap(),
            "0000000000000000000000006A24AB5C"
        );
        assert!(scid_suffix("nope").is_err());
        assert_eq!(folder_xuid("0").unwrap(), "0000000000000000");
        assert_eq!(folder_xuid("9abcd12345678").unwrap(), "0009ABCD12345678");
        assert!(folder_xuid("xyz").is_err());
        assert!(folder_xuid("12345678901234567").is_err());
    }

    #[test]
    fn names_cannot_leave_the_folder() {
        let files = Path::new("/x/files");
        assert_eq!(
            container_dir(files, "a/b").unwrap(),
            Path::new("/x/files/a/b")
        );
        for bad in ["../a", "a/../b", "a//b", "/a", "a\\b", "a/\u{1}"] {
            assert!(container_dir(files, bad).is_err(), "{bad:?}");
        }
        assert!(component("..").is_err());
    }

    #[test]
    fn files_layout_mirrors_the_container_tree() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("F");
        let containers = [
            Container {
                entry: entry("u", None, 2),
                blobs: vec![("x.data".into(), vec![1, 2])],
            },
            Container {
                entry: entry("u/SOLO", None, 1),
                blobs: vec![("y.data".into(), vec![3])],
            },
        ];
        write_folder(&folder, Layout::Files, "P!Game", &containers).unwrap();
        assert_eq!(
            std::fs::read(folder.join("files/u/x.data")).unwrap(),
            [1, 2]
        );
        assert_eq!(
            std::fs::read(folder.join("files/u/SOLO/y.data")).unwrap(),
            [3]
        );
        assert!(!folder.join("containers.index").exists());
    }

    struct Reader<'a>(&'a [u8]);
    impl Reader<'_> {
        fn take(&mut self, n: usize) -> &[u8] {
            let (head, tail) = self.0.split_at(n);
            self.0 = tail;
            head
        }
        fn u32(&mut self) -> u32 {
            u32::from_le_bytes(self.take(4).try_into().unwrap())
        }
        fn u64(&mut self) -> u64 {
            u64::from_le_bytes(self.take(8).try_into().unwrap())
        }
        fn wstr(&mut self) -> String {
            let n = self.u32() as usize;
            let units: Vec<u16> = self
                .take(n * 2)
                .chunks(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16(&units).unwrap()
        }
    }

    #[test]
    fn containers_layout_is_what_the_runtime_reads() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("F");
        let containers = [Container {
            entry: entry("slot1", Some("Slot 1"), 3),
            blobs: vec![("data".into(), vec![7, 8, 9])],
        }];
        write_folder(&folder, Layout::Containers, "P!Game", &containers).unwrap();

        let index = std::fs::read(folder.join("containers.index")).unwrap();
        let mut r = Reader(&index);
        assert_eq!(r.u32(), INDEX_VERSION);
        assert_eq!(r.u32(), 1);
        assert_eq!(r.u32(), 0);
        assert_eq!(r.wstr(), "P!Game");
        r.u64();
        assert_eq!(r.u32(), 3);
        assert_eq!(r.wstr().len(), 36);
        assert_eq!(r.u64(), DEFAULT_QUOTA);
        assert_eq!(r.wstr(), "slot1");
        assert_eq!(r.wstr(), "Slot 1");
        assert_eq!(r.wstr(), "\"0x1\"");
        assert_eq!(r.take(1), [1]);
        assert_eq!(r.u32(), 1);
        let folder_guid = Uuid::from_bytes_le(r.take(16).try_into().unwrap());
        assert_eq!(r.u64(), filetime(Some("2026-10-25T00:52:03.2370000Z")));
        assert_eq!(r.u64(), 0);
        assert_eq!(r.u64(), 3);
        assert!(r.0.is_empty());

        let cdir = folder.join(guid_name(&folder_guid));
        let manifest = std::fs::read(cdir.join("container.1")).unwrap();
        let mut m = Reader(&manifest);
        assert_eq!(m.u32(), MANIFEST_VERSION);
        assert_eq!(m.u32(), 1);
        let name = m.take(BLOB_NAME_CHARS * 2);
        assert_eq!(&name[..8], b"d\0a\0t\0a\0");
        assert!(name[8..].iter().all(|b| *b == 0));
        let file = Uuid::from_bytes_le(m.take(16).try_into().unwrap());
        assert_eq!(Uuid::from_bytes_le(m.take(16).try_into().unwrap()), file);
        assert!(m.0.is_empty());
        assert_eq!(
            std::fs::read(cdir.join(guid_name(&file))).unwrap(),
            [7, 8, 9]
        );
    }

    #[test]
    fn the_package_family_fills_in_the_destination() {
        assert_eq!(
            with_pfn(Path::new("/p/Packages/{PFN}/SystemAppData/wgs"), "A.B_x1").unwrap(),
            Path::new("/p/Packages/A.B_x1/SystemAppData/wgs")
        );
        assert_eq!(with_pfn(Path::new("/w"), "A_b").unwrap(), Path::new("/w"));
        assert!(with_pfn(Path::new("/p/{PFN}"), "../x").is_err());
    }

    #[test]
    fn a_filetime_counts_from_1601() {
        assert_eq!(filetime(Some("1970-01-01T00:00:00Z")), TICKS_1601_TO_1970);
        assert_eq!(
            filetime(Some("1970-01-01T00:00:01.5Z")),
            TICKS_1601_TO_1970 + 15_000_000
        );
    }

    #[test]
    fn installing_moves_every_candidate_aside_and_keeps_it() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("wgs");
        let suffix = "0000000000000000000000006A24AB5C";
        for leaf in [
            format!("0000000000000000_{suffix}"),
            format!("0009ABCD12345678_{suffix}"),
        ] {
            std::fs::create_dir_all(root.join(&leaf).join("files")).unwrap();
            std::fs::write(root.join(&leaf).join("files/old"), b"old").unwrap();
        }
        let other = format!("0000000000000000_{}", "1".repeat(32));
        std::fs::create_dir_all(root.join(&other)).unwrap();
        let staged = dir.path().join("stage");
        std::fs::create_dir_all(staged.join("files")).unwrap();
        std::fs::write(staged.join("files/new"), b"new").unwrap();

        let name = format!("0000000000000000_{suffix}");
        let backup = install(&root, &staged, &name, suffix, "T")
            .unwrap()
            .unwrap();
        assert_eq!(backup, dir.path().join("wgs-backups/T"));
        assert_eq!(
            std::fs::read(root.join(&name).join("files/new")).unwrap(),
            b"new"
        );
        assert!(!root.join(&name).join("files/old").exists());
        assert!(!root.join(format!("0009ABCD12345678_{suffix}")).exists());
        assert!(root.join(&other).exists());
        assert_eq!(
            std::fs::read(backup.join(&name).join("files/old")).unwrap(),
            b"old"
        );
        assert!(
            backup
                .join(format!("0009ABCD12345678_{suffix}/files/old"))
                .exists()
        );
    }

    #[test]
    fn installing_into_an_empty_root_needs_no_backup() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("stage");
        std::fs::create_dir_all(&staged).unwrap();
        let root = dir.path().join("wgs");
        assert_eq!(install(&root, &staged, "N", "S", "T").unwrap(), None);
        assert!(root.join("N").is_dir());
    }
}
