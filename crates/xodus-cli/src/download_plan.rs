// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Ferestre contributors.
//! Rebuild files in bounded windows, committing only complete verified output.
use crate::{
    download_session::{Session, diagnostic},
    download_state,
};
use futures_util::{
    FutureExt, StreamExt,
    future::{LocalBoxFuture, ready},
    stream::FuturesOrdered,
};
use msixvc::{
    layout::PAGE_SIZE,
    xvd::{SegmentFile, XvdFile},
};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    collections::{BTreeSet, HashMap, VecDeque},
    fs::{self, File, OpenOptions},
    io,
    ops::Range,
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use tokio::{sync::Semaphore, task::JoinSet};

const WINDOW: usize = 8 * 1024 * 1024;
const REQUEST_PAGES: usize = 512;
const INDEX_LIMIT: usize = 262144;
/// Concurrent range requests: the default, and the most `--parallel` takes.
pub(crate) const MAX_PARALLEL: usize = 16;
/// Pieces planned ahead of the oldest unwritten one, per request slot. With
/// 2 MiB requests and sixteen slots this holds at most 128 MiB in memory.
const LOOKAHEAD_PER_REQUEST: usize = 4;
/// Staged output is synced this often while a file is written. A checkpoint
/// is never trusted: resume re-verifies every saved page, so syncing more
/// often would only leave the network idle.
const SYNC_BYTES: u64 = 256 * 1024 * 1024;
/// Finished files being synced and renamed in the background at once.
const MAX_COMMITS: usize = 32;
pub struct Entry {
    pub name: String,
    pub content: SegmentFile,
}

pub fn stored_size(file: &SegmentFile) -> io::Result<u64> {
    if file.keep_encrypted {
        file.length
            .checked_add(PAGE_SIZE as u64 - 1)
            .map(|n| n / PAGE_SIZE as u64 * PAGE_SIZE as u64)
            .ok_or_else(|| io::Error::other("File size exceeds the supported range"))
    } else {
        Ok(file.length)
    }
}
fn fingerprint(package: [u8; 32], file: &SegmentFile) -> Vec<u8> {
    let mut hash = Sha256::new();
    hash.update(package);
    hash.update(file.offset.to_le_bytes());
    hash.update(file.length.to_le_bytes());
    hash.update([u8::from(file.keep_encrypted)]);
    for value in &file.data_hashs {
        hash.update(value);
    }
    hash.finalize().to_vec()
}
fn read_only(path: &Path) -> io::Result<Option<File>> {
    match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) if file.metadata()?.is_file() => Ok(Some(file)),
        Ok(_) => Err(io::Error::other("Local reuse source is not a regular file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
/// Recheck every complete stored page; a checkpoint is never an assertion that
/// bytes are authentic. A partial final plaintext page is fetched again.
fn verified_prefix(
    file: &File,
    limit: u64,
    mut accepts: impl FnMut(u64, &[u8]) -> bool,
) -> io::Result<u64> {
    let limit = limit / PAGE_SIZE as u64 * PAGE_SIZE as u64;
    let mut offset = 0;
    let mut buffer = vec![0u8; WINDOW];
    while offset < limit {
        let bytes = (limit - offset).min(WINDOW as u64) as usize;
        file.read_exact_at(&mut buffer[..bytes], offset)?;
        for page in buffer[..bytes].chunks_exact(PAGE_SIZE) {
            if !accepts(offset / PAGE_SIZE as u64, page) {
                return Ok(offset);
            }
            offset += PAGE_SIZE as u64;
        }
    }
    Ok(offset)
}
/// Short unchanged islands are cheaper to fetch inside one request. Long
/// unchanged spans stay local; every range remains within a fixed window.
fn gaps(valid: &[bool]) -> Vec<Range<usize>> {
    let mut spans: Vec<Range<usize>> = vec![];
    let mut page = 0;
    while page < valid.len() {
        if valid[page] {
            page += 1;
            continue;
        }
        let start = page;
        while page < valid.len() && !valid[page] {
            page += 1;
        }
        if let Some(previous) = spans.last_mut().filter(|r| start - r.end <= 8) {
            previous.end = page;
        } else {
            spans.push(start..page);
        }
    }
    spans
        .into_iter()
        .flat_map(|r| {
            (r.start..r.end)
                .step_by(REQUEST_PAGES)
                .map(move |start| start..(start + REQUEST_PAGES).min(r.end))
        })
        .collect()
}
fn old_positions(old: Option<&SegmentFile>) -> HashMap<[u8; 20], u64> {
    let Some(old) = old.filter(|old| old.data_hashs.len() <= INDEX_LIMIT) else {
        return HashMap::new();
    };
    let mut positions = HashMap::new();
    for (index, digest) in old.data_hashs.iter().enumerate() {
        positions
            .entry(*digest)
            .or_insert(index as u64 * PAGE_SIZE as u64);
    }
    positions
}
fn fill_local(
    buffer: &mut [u8],
    offset: u64,
    source: Option<&File>,
    current: &SegmentFile,
    positions: &HashMap<[u8; 20], u64>,
    mut accepts: impl FnMut(u64, &[u8]) -> bool,
) -> Vec<bool> {
    let mut valid = vec![false; buffer.len().div_ceil(PAGE_SIZE)];
    let Some(source) = source else { return valid };
    for (local, page) in buffer.chunks_exact_mut(PAGE_SIZE).enumerate() {
        let absolute = offset / PAGE_SIZE as u64 + local as u64;
        let at_same_position = absolute * PAGE_SIZE as u64;
        let relocated = current
            .data_hashs
            .get(absolute as usize)
            .and_then(|digest| positions.get(digest))
            .copied();
        for position in [Some(at_same_position), relocated].into_iter().flatten() {
            if source.read_exact_at(page, position).is_ok() && accepts(absolute, page) {
                valid[local] = true;
                break;
            }
        }
    }
    valid
}

/// A file the planner has staged: its verified prefix is already on disk.
struct Staged {
    target: PathBuf,
    temporary: PathBuf,
    output: File,
    verified: u64,
}

/// What the writer receives, strictly in plan order. `Data` and `End` belong
/// to the file of the last `Begin`.
enum Piece {
    Begin(Staged),
    Data {
        offset: u64,
        bytes: Vec<u8>,
        network: u64,
    },
    End,
}

type Pending<'a> = LocalBoxFuture<'a, Result<Piece, String>>;

/// Everything a request needs, borrowed for the length of the transfer.
struct Shared<'a> {
    client: &'a reqwest::Client,
    xvd: &'a XvdFile,
    root: &'a Path,
    url: &'a str,
    key: [u8; 32],
    session: &'a Session,
    /// Bounds the HTTP requests in flight, whichever files they belong to.
    requests: Semaphore,
    /// Bytes planned for files that are not yet written, so a file planned
    /// ahead of the writer is checked against the space still to be used.
    outstanding: Cell<u64>,
}

/// The file being planned, one window at a time.
struct Cursor<'a> {
    entry: &'a Entry,
    offset: u64,
    length: u64,
    source: Option<File>,
    positions: HashMap<[u8; 20], u64>,
}

/// Turns the job list into an ordered sequence of pieces. Local candidates
/// are read and verified one window at a time, only as the lookahead allows,
/// so memory stays bounded however large the files are.
struct Planner<'a> {
    shared: &'a Shared<'a>,
    jobs: std::vec::IntoIter<&'a Entry>,
    old: &'a HashMap<String, SegmentFile>,
    current: Option<Cursor<'a>>,
    queued: VecDeque<Pending<'a>>,
}

impl<'a> Planner<'a> {
    fn next(&mut self) -> Result<Option<Pending<'a>>, String> {
        loop {
            if let Some(piece) = self.queued.pop_front() {
                return Ok(Some(piece));
            }
            match &mut self.current {
                Some(cursor) if cursor.offset < cursor.length => {
                    let pieces = plan_window(self.shared, cursor);
                    self.queued.extend(pieces);
                }
                Some(_) => {
                    self.current = None;
                    return Ok(Some(ready(Ok(Piece::End)).boxed_local()));
                }
                None => {
                    let Some(entry) = self.jobs.next() else {
                        return Ok(None);
                    };
                    let (staged, cursor) = stage(self.shared, entry, self.old.get(&entry.name))?;
                    self.current = Some(cursor);
                    return Ok(Some(ready(Ok(Piece::Begin(staged))).boxed_local()));
                }
            }
        }
    }
}

/// Open (or resume) a file's staging output and keep only its verified prefix.
fn stage<'a>(
    shared: &Shared<'a>,
    entry: &'a Entry,
    old: Option<&SegmentFile>,
) -> Result<(Staged, Cursor<'a>), String> {
    let content = &entry.content;
    let xvd = shared.xvd;
    let key = shared.key;
    let target =
        download_state::destination(shared.root, &entry.name).map_err(|e| e.to_string())?;
    let (temporary, output) = download_state::partial(
        shared.root,
        &entry.name,
        &fingerprint(xvd.transfer_stamp(), content),
    )
    .map_err(|e| e.to_string())?;
    let length = stored_size(content).map_err(|e| e.to_string())?;
    let saved = output
        .metadata()
        .map_err(|e| e.to_string())?
        .len()
        .min(length);
    let offset = tokio::task::block_in_place(|| {
        verified_prefix(&output, saved, |index, page| {
            xvd.accepts_installed_page(content, index, key, page)
        })
    })
    .map_err(|e| e.to_string())?;
    output.set_len(offset).map_err(|e| e.to_string())?;
    let free = fs2::available_space(shared.root).map_err(|e| e.to_string())?;
    let needed = shared.outstanding.get() + (length - offset);
    if free < needed {
        diagnostic("disk-space", 0);
        return Err(format!(
            "Not enough free space to rebuild {}: need {needed} bytes, have {free}",
            entry.name,
        ));
    }
    shared.outstanding.set(needed);
    let source = read_only(&target).map_err(|e| e.to_string())?;
    let cursor = Cursor {
        entry,
        offset,
        length,
        source,
        positions: old_positions(old),
    };
    let staged = Staged {
        target,
        temporary,
        output,
        verified: offset,
    };
    Ok((staged, cursor))
}

/// Split the next window of a file into local pieces (authentic pages already
/// on disk) and remote pieces (at most one request each).
fn plan_window<'a>(shared: &'a Shared<'a>, cursor: &mut Cursor<'a>) -> Vec<Pending<'a>> {
    let offset = cursor.offset;
    let end = offset.saturating_add(WINDOW as u64).min(cursor.length);
    cursor.offset = end;
    let pages = (end - offset).div_ceil(PAGE_SIZE as u64) as usize;
    let content = &cursor.entry.content;
    let (data, valid) = match &cursor.source {
        Some(source) => {
            let mut data = vec![0u8; (end - offset) as usize];
            let valid = tokio::task::block_in_place(|| {
                fill_local(
                    &mut data,
                    offset,
                    Some(source),
                    content,
                    &cursor.positions,
                    |index, page| {
                        shared
                            .xvd
                            .accepts_installed_page(content, index, shared.key, page)
                    },
                )
            });
            (data, valid)
        }
        None => (vec![], vec![false; pages]),
    };
    let mut pieces = vec![];
    // Local spans are cut like requests, so every piece holds at most one
    // request's worth of memory.
    let local = |from: usize, to: usize, pieces: &mut Vec<Pending<'a>>| {
        for first in (from..to).step_by(REQUEST_PAGES) {
            let a = first * PAGE_SIZE;
            let b = ((first + REQUEST_PAGES).min(to) * PAGE_SIZE).min(data.len());
            if a < b {
                pieces.push(
                    ready(Ok(Piece::Data {
                        offset: offset + a as u64,
                        bytes: data[a..b].to_vec(),
                        network: 0,
                    }))
                    .boxed_local(),
                );
            }
        }
    };
    let mut page = 0;
    for range in gaps(&valid) {
        local(page, range.start, &mut pieces);
        page = range.end;
        let start = offset + range.start as u64 * PAGE_SIZE as u64;
        let request_end = (offset + range.end as u64 * PAGE_SIZE as u64).min(cursor.length);
        pieces.push(fetch(shared, cursor.entry, start, request_end).boxed_local());
    }
    local(page, pages, &mut pieces);
    pieces
}

/// One ranged request for `start..request_end` of a file's stored bytes.
async fn fetch<'a>(
    shared: &'a Shared<'a>,
    entry: &'a Entry,
    start: u64,
    request_end: u64,
) -> Result<Piece, String> {
    let content = &entry.content;
    let file = SegmentFile {
        offset: content.offset + start,
        length: (request_end - start).min(content.length - start.min(content.length)),
        data_hashs: vec![],
        keep_encrypted: content.keep_encrypted,
    };
    let _permit = shared.requests.acquire().await.map_err(|e| e.to_string())?;
    let (xvd, url, key) = (shared.xvd, shared.url, shared.key);
    let downloaded = shared
        .session
        .request(|| async {
            let mut bytes = Vec::with_capacity((request_end - start) as usize);
            if let Some(local) = url.strip_prefix("file://") {
                let mut source = tokio::fs::File::open(local)
                    .await
                    .map_err(|e| e.to_string())?;
                xvd.extract_file(&mut source, &mut bytes, &file, key, |_, _| {})
                    .await
                    .map_err(|e| {
                        format!(
                            "{}: {e}; this container does not contain this file",
                            entry.name
                        )
                    })?;
            } else {
                xvd.download_file_http(shared.client, url, &mut bytes, &file, key, |_, _| {})
                    .await
                    .map_err(|e| format!("{}: {e}", entry.name))?;
            }
            Ok(bytes)
        })
        .await?;
    if downloaded.len() as u64 != request_end - start {
        return Err("Package returned an unexpected amount of output".to_string());
    }
    let network = downloaded.len() as u64;
    Ok(Piece::Data {
        offset: start,
        bytes: downloaded,
        network,
    })
}

/// Writes pieces in order and commits each finished file in the background,
/// so the network is not left idle while a file is synced and renamed.
struct Writer<'s, F> {
    session: &'s Session,
    outstanding: &'s Cell<u64>,
    advanced: F,
    current: Option<Staged>,
    unsynced: u64,
    commits: JoinSet<io::Result<()>>,
    directories: BTreeSet<PathBuf>,
}

impl<F: FnMut(u64)> Writer<'_, F> {
    async fn apply(&mut self, piece: Piece) -> Result<(), String> {
        match piece {
            Piece::Begin(staged) => {
                self.session.advance(staged.verified, 0, staged.verified);
                (self.advanced)(staged.verified);
                self.current = Some(staged);
                self.unsynced = 0;
            }
            Piece::Data {
                offset,
                bytes,
                network,
            } => {
                // A piece that finished before a pause is written; requests
                // still open are the ones a pause closes.
                self.session.check()?;
                let staged = self
                    .current
                    .as_ref()
                    .ok_or("Transfer data without a file")?;
                let length = bytes.len() as u64;
                let sync = self.unsynced + length >= SYNC_BYTES;
                tokio::task::block_in_place(|| {
                    staged.output.write_all_at(&bytes, offset)?;
                    if sync {
                        staged.output.sync_data()?;
                    }
                    Ok(())
                })
                .map_err(|e: io::Error| e.to_string())?;
                self.unsynced = if sync { 0 } else { self.unsynced + length };
                self.outstanding
                    .set(self.outstanding.get().saturating_sub(length));
                self.session.advance(length, network, length - network);
                (self.advanced)(length);
            }
            Piece::End => {
                let staged = self.current.take().ok_or("Transfer end without a file")?;
                for path in [&staged.target, &staged.temporary] {
                    if let Some(parent) = path.parent() {
                        self.directories.insert(parent.to_path_buf());
                    }
                }
                while self.commits.len() >= MAX_COMMITS {
                    self.settle_one().await?;
                }
                self.commits.spawn_blocking(move || {
                    let Staged {
                        target,
                        temporary,
                        output,
                        ..
                    } = staged;
                    output.sync_all()?;
                    drop(output);
                    fs::rename(&temporary, &target)
                });
            }
        }
        Ok(())
    }

    async fn settle_one(&mut self) -> Result<(), String> {
        match self.commits.join_next().await {
            Some(result) => result
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string()),
            None => Ok(()),
        }
    }

    /// Every committed file is renamed and the renames are durable.
    async fn finish(&mut self) -> Result<(), String> {
        while !self.commits.is_empty() {
            self.settle_one().await?;
        }
        let directories = std::mem::take(&mut self.directories);
        tokio::task::block_in_place(|| {
            for directory in directories {
                File::open(directory)?.sync_all()?;
            }
            Ok(())
        })
        .map_err(|e: io::Error| e.to_string())
    }

    /// Wait for commits already started, whatever happens, so that no
    /// background task touches the installation after this returns.
    async fn drain(&mut self) {
        while self.commits.join_next().await.is_some() {}
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn execute(
    client: &reqwest::Client,
    xvd: &XvdFile,
    jobs: Vec<Entry>,
    old: &HashMap<String, SegmentFile>,
    root: &Path,
    url: &str,
    key: [u8; 32],
    parallel: usize,
    advanced: impl FnMut(u64),
) -> Result<Session, String> {
    fs::create_dir_all(root).map_err(|e| e.to_string())?;
    // Validate the entire plan before replacing the first file.
    for entry in &jobs {
        download_state::destination(root, &entry.name)
            .map_err(|e| format!("refusing to install this package: {e}"))?;
    }
    let total = jobs
        .iter()
        .try_fold(0u64, |sum, e| -> Result<u64, String> {
            let size = stored_size(&e.content).map_err(|e| e.to_string())?;
            e.content
                .offset
                .checked_add(size)
                .ok_or("Package file range overflows")?;
            sum.checked_add(size)
                .ok_or_else(|| "Download plan is too large".into())
        })?;
    let session = Session::new(total);
    if !jobs.is_empty() {
        download_state::begin(root).map_err(|e| e.to_string())?;
    }
    let parallel = parallel.clamp(1, MAX_PARALLEL);
    let shared = Shared {
        client,
        xvd,
        root,
        url,
        key,
        session: &session,
        requests: Semaphore::new(parallel),
        outstanding: Cell::new(0),
    };
    // Package order: neighbouring files are neighbouring ranges on the CDN.
    let mut ordered: Vec<&Entry> = jobs.iter().collect();
    ordered.sort_by_key(|entry| entry.content.offset);
    let mut planner = Planner {
        shared: &shared,
        jobs: ordered.into_iter(),
        old,
        current: None,
        queued: VecDeque::new(),
    };
    let mut writer = Writer {
        session: &session,
        outstanding: &shared.outstanding,
        advanced,
        current: None,
        unsynced: 0,
        commits: JoinSet::new(),
        directories: BTreeSet::new(),
    };
    let result = transfer(&mut planner, &mut writer, parallel * LOOKAHEAD_PER_REQUEST).await;
    // Dropping the planner cancels the requests still in flight; no request
    // future owns installation output.
    drop(planner);
    if let Err(error) = result {
        writer.drain().await;
        drop(writer);
        session.finish(false);
        diagnostic("transfer-io", 0);
        return Err(error);
    }
    drop(writer);
    session.finalizing();
    Ok(session)
}

/// Keep up to `lookahead` pieces in flight (at most `parallel` of them doing
/// HTTP), and write them in order as the oldest completes. The next request
/// starts as soon as any finishes, across window and file boundaries.
async fn transfer<F: FnMut(u64)>(
    planner: &mut Planner<'_>,
    writer: &mut Writer<'_, F>,
    lookahead: usize,
) -> Result<(), String> {
    let mut inflight = FuturesOrdered::new();
    let mut planned = true;
    loop {
        while planned && inflight.len() < lookahead {
            match planner.next()? {
                Some(piece) => inflight.push_back(piece),
                None => planned = false,
            }
        }
        let Some(piece) = inflight.next().await else {
            break;
        };
        writer.apply(piece?).await?;
    }
    writer.finish().await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resume_verifies_all_pages_and_discards_a_corrupt_suffix() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("saved");
        fs::write(&path, vec![7; 3 * PAGE_SIZE + 13]).unwrap();
        let f = File::open(path).unwrap();
        let mut checked = vec![];
        assert_eq!(
            verified_prefix(&f, 3 * PAGE_SIZE as u64 + 13, |index, bytes| {
                checked.push(index);
                bytes[0] == 7 && index < 1
            })
            .unwrap(),
            PAGE_SIZE as u64
        );
        assert_eq!(checked, vec![0, 1]);
        assert_eq!(
            verified_prefix(&f, 3 * PAGE_SIZE as u64 + 13, |_, _| true).unwrap(),
            3 * PAGE_SIZE as u64
        );
    }
    #[test]
    fn missing_ranges_are_coalesced_and_capped_without_leaving_the_window() {
        let mut valid = vec![true; 3000];
        valid[2] = false;
        valid[8] = false;
        valid[1000..2999].fill(false);
        let missing = gaps(&valid);
        assert_eq!(missing[0], 2..9);
        assert!(
            missing
                .iter()
                .all(|r| r.len() <= REQUEST_PAGES && r.end <= valid.len())
        );
        for (index, present) in valid.iter().enumerate() {
            if !present {
                assert!(missing.iter().any(|r| r.contains(&index)));
            }
        }
    }
    #[test]
    fn local_reuse_checks_candidates_in_the_new_target_position() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("old");
        let mut bytes = vec![1; PAGE_SIZE];
        bytes.extend(vec![2; PAGE_SIZE]);
        fs::write(&path, bytes).unwrap();
        let current = SegmentFile {
            offset: 0,
            length: PAGE_SIZE as u64,
            data_hashs: vec![[9; 20]],
            keep_encrypted: true,
        };
        let mut map = HashMap::new();
        map.insert([9; 20], PAGE_SIZE as u64);
        let mut output = vec![0; PAGE_SIZE];
        let source = File::open(path).unwrap();
        assert_eq!(
            fill_local(
                &mut output,
                0,
                Some(&source),
                &current,
                &map,
                |index, p| index == 0 && p[0] == 2
            ),
            vec![true]
        );
        assert!(output.iter().all(|b| *b == 2));
        assert_eq!(
            fill_local(&mut output, 0, Some(&source), &current, &map, |_, _| false),
            vec![false]
        );
    }
    #[test]
    fn stage_fingerprints_change_with_package_layout_and_ciphertext() {
        let mut f = SegmentFile {
            offset: 0,
            length: 5000,
            data_hashs: vec![[1; 20]],
            keep_encrypted: false,
        };
        let original = fingerprint([0; 32], &f);
        f.offset = 4096;
        assert_ne!(original, fingerprint([0; 32], &f));
        f.offset = 0;
        f.keep_encrypted = true;
        assert_ne!(original, fingerprint([0; 32], &f));
        assert_eq!(stored_size(&f).unwrap(), 8192);
        f.keep_encrypted = false;
        f.data_hashs[0] = [2; 20];
        assert_ne!(original, fingerprint([0; 32], &f));
        assert_ne!(original, fingerprint([1; 32], &f));
    }
}

#[cfg(test)]
#[path = "download_plan_tests.rs"]
mod transfer_tests;
