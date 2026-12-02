// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Ferestre contributors.
//! Credential-free tests of real package hashes, HTTP ranges and durable output.
use super::*;
use std::{
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
struct Server {
    url: String,
    ranges: Arc<Mutex<Vec<(usize, usize)>>>,
    /// The most requests that were being answered at the same time.
    busiest: Arc<Mutex<(usize, usize)>>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Server {
    fn new(bytes: Vec<u8>, status: u16) -> Self {
        Self::with_delay(bytes, status, None)
    }
    /// Answer each connection on its own thread, `delay` after reading it.
    fn with_delay(bytes: Vec<u8>, status: u16, delay: Option<Duration>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let ranges = Arc::new(Mutex::new(vec![]));
        let busiest = Arc::new(Mutex::new((0, 0)));
        let stop = Arc::new(AtomicBool::new(false));
        let (worker_ranges, worker_stop) = (ranges.clone(), stop.clone());
        let worker_busiest = busiest.clone();
        let bytes = Arc::new(bytes);
        let worker = thread::spawn(move || {
            let mut answering = vec![];
            for stream in listener.incoming() {
                if worker_stop.load(Ordering::SeqCst) {
                    break;
                }
                let stream = stream.unwrap();
                let (bytes, ranges, busiest) =
                    (bytes.clone(), worker_ranges.clone(), worker_busiest.clone());
                let answer = move || answer(stream, &bytes, status, &ranges, &busiest, delay);
                match delay {
                    Some(_) => answering.push(thread::spawn(answer)),
                    None => answer(),
                }
            }
            for thread in answering {
                thread.join().unwrap();
            }
        });
        Self {
            url: format!("http://{address}/package"),
            ranges,
            busiest,
            stop,
            worker: Some(worker),
        }
    }
}
fn answer(
    mut stream: TcpStream,
    bytes: &[u8],
    status: u16,
    worker_ranges: &Mutex<Vec<(usize, usize)>>,
    busiest: &Mutex<(usize, usize)>,
    delay: Option<Duration>,
) {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut range = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("range: bytes=") {
            if let Some((a, b)) = value.trim().split_once('-') {
                range = Some((a.parse::<usize>().unwrap(), b.parse::<usize>().unwrap()));
            }
        }
    }
    if status != 206 {
        write!(
            stream,
            "HTTP/1.1 {status} Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .ok();
        return;
    }
    let Some((a, b)) = range else { return };
    worker_ranges.lock().unwrap().push((a, b));
    if b >= bytes.len() {
        write!(
            stream,
            "HTTP/1.1 416 Range\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .ok();
        return;
    }
    {
        let mut busy = busiest.lock().unwrap();
        busy.0 += 1;
        busy.1 = busy.1.max(busy.0);
    }
    if let Some(delay) = delay {
        thread::sleep(delay);
    }
    write!(stream,"HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {a}-{b}/{}\r\nConnection: close\r\n\r\n",b-a+1,bytes.len()).unwrap();
    stream.write_all(&bytes[a..=b]).ok();
    busiest.lock().unwrap().0 -= 1;
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        TcpStream::connect(
            self.url
                .strip_prefix("http://")
                .unwrap()
                .split('/')
                .next()
                .unwrap(),
        )
        .ok();
        self.worker.take().unwrap().join().unwrap();
    }
}
async fn fixture(changed: bool) -> (Vec<u8>, XvdFile, Entry, Vec<u8>) {
    let package = msixvc::xvd::testing::package_with(|pages| {
        if changed {
            pages[32][30] ^= 1;
        }
    });
    let start = package.drive_page * PAGE_SIZE;
    let length = 64 * PAGE_SIZE;
    let expected = package.bytes[start..start + length].to_vec();
    let hashes = expected
        .chunks_exact(PAGE_SIZE)
        .map(|p| {
            let digest = Sha256::digest(p);
            let mut out = [0; 20];
            out.copy_from_slice(&digest[..20]);
            out
        })
        .collect();
    let xvd = XvdFile::parse_verified(&mut std::io::Cursor::new(&package.bytes))
        .await
        .unwrap();
    let entry = Entry {
        name: "Content/payload.dat".into(),
        content: SegmentFile {
            offset: start as u64,
            length: length as u64,
            data_hashs: hashes,
            keep_encrypted: false,
        },
    };
    (package.bytes, xvd, entry, expected)
}
fn client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_file_is_fetched_in_request_sized_ranges_that_cover_it_once() {
    let drive_pages = 8 * REQUEST_PAGES + 1;
    let package = msixvc::xvd::testing::package_with_drive_pages(drive_pages, |_| {});
    let start = package.drive_page * PAGE_SIZE;
    let length = drive_pages * PAGE_SIZE;
    let expected = package.bytes[start..start + length].to_vec();
    let xvd = XvdFile::parse_verified(&mut std::io::Cursor::new(&package.bytes))
        .await
        .unwrap();
    let server = Server::new(package.bytes, 206);
    let client = client();

    for parallel in [1, 4, 8] {
        server.ranges.lock().unwrap().clear();
        let root = tempfile::tempdir().unwrap();
        let entry = Entry {
            name: "payload.dat".into(),
            content: SegmentFile {
                offset: start as u64,
                length: length as u64,
                data_hashs: vec![],
                keep_encrypted: false,
            },
        };
        let mut written = 0;
        execute(
            &client,
            &xvd,
            vec![entry],
            &HashMap::new(),
            root.path(),
            &server.url,
            [0; 32],
            parallel,
            |n| written += n,
        )
        .await
        .unwrap();
        assert_eq!(written, length as u64, "parallel={parallel}");
        assert_eq!(fs::read(root.path().join("payload.dat")).unwrap(), expected);
        let mut ranges = server.ranges.lock().unwrap();
        ranges.sort_unstable();
        assert_eq!(ranges.len(), drive_pages.div_ceil(REQUEST_PAGES));
        for (i, &(first, last)) in ranges.iter().enumerate() {
            let request_start = start + i * REQUEST_PAGES * PAGE_SIZE;
            assert_eq!(first, request_start);
            assert_eq!(
                last,
                (request_start + REQUEST_PAGES * PAGE_SIZE).min(start + length) - 1
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn small_files_are_fetched_side_by_side_up_to_the_requested_parallelism() {
    let files = 12;
    let package =
        msixvc::xvd::testing::package_with_drive_pages(msixvc::xvd::testing::DRIVE_PAGES, |_| {});
    let first = package.drive_page * PAGE_SIZE;
    let xvd = XvdFile::parse_verified(&mut std::io::Cursor::new(&package.bytes))
        .await
        .unwrap();
    // Each file is a page and a bit, listed in reverse to check package order.
    let entries = || {
        (0..files)
            .rev()
            .map(|i| Entry {
                name: format!("Content/file-{i:02}.dat"),
                content: SegmentFile {
                    offset: (first + 2 * i * PAGE_SIZE) as u64,
                    length: (PAGE_SIZE + 100) as u64,
                    data_hashs: vec![],
                    keep_encrypted: false,
                },
            })
            .collect::<Vec<_>>()
    };
    let expected: Vec<Vec<u8>> = (0..files)
        .map(|i| {
            let start = first + 2 * i * PAGE_SIZE;
            package.bytes[start..start + PAGE_SIZE + 100].to_vec()
        })
        .collect();
    let server = Server::with_delay(package.bytes, 206, Some(Duration::from_millis(150)));
    let root = tempfile::tempdir().unwrap();
    execute(
        &client(),
        &xvd,
        entries(),
        &HashMap::new(),
        root.path(),
        &server.url,
        [0; 32],
        4,
        |_| {},
    )
    .await
    .unwrap();
    for (i, bytes) in expected.iter().enumerate() {
        let path = root.path().join(format!("Content/file-{i:02}.dat"));
        assert_eq!(&fs::read(path).unwrap(), bytes, "file {i}");
    }
    assert_eq!(server.ranges.lock().unwrap().len(), files);
    assert_eq!(
        server.busiest.lock().unwrap().1,
        4,
        "Small files must share the request slots instead of waiting for each other"
    );
    assert!(
        fs::read_dir(root.path().join("Content"))
            .unwrap()
            .all(|e| !e.unwrap().file_name().to_string_lossy().starts_with('.')),
        "No staging output is left behind"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn authentic_local_content_needs_no_network_request() {
    let (_, xvd, entry, expected) = fixture(false).await;
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("Content")).unwrap();
    fs::write(root.path().join(&entry.name), &expected).unwrap();
    let mut durable = 0;
    execute(
        &client(),
        &xvd,
        vec![entry],
        &HashMap::new(),
        root.path(),
        "http://127.0.0.1:9/unavailable",
        [0; 32],
        4,
        |n| durable += n,
    )
    .await
    .unwrap();
    assert_eq!(durable, expected.len() as u64);
    assert_eq!(
        fs::read(root.path().join("Content/payload.dat")).unwrap(),
        expected
    );
    assert!(
        download_state::incomplete(root.path()).unwrap(),
        "Only metadata commit may clear the barrier"
    );
}
#[tokio::test(flavor = "multi_thread")]
async fn failed_updates_keep_the_old_file_and_resume_only_verified_staged_pages() {
    let (bytes, xvd, entry, expected) = fixture(false).await;
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("Content")).unwrap();
    let target = root.path().join(&entry.name);
    fs::write(&target, b"previous installed version").unwrap();
    let (_, stage) = download_state::partial(
        root.path(),
        &entry.name,
        &fingerprint(xvd.transfer_stamp(), &entry.content),
    )
    .unwrap();
    stage.write_all_at(&expected[..2 * PAGE_SIZE], 0).unwrap();
    stage.sync_all().unwrap();
    drop(stage);
    let refused = Server::new(bytes.clone(), 403);
    assert!(
        execute(
            &client(),
            &xvd,
            vec![entry],
            &HashMap::new(),
            root.path(),
            &refused.url,
            [0; 32],
            4,
            |_| {}
        )
        .await
        .is_err()
    );
    assert_eq!(fs::read(&target).unwrap(), b"previous installed version");
    assert!(download_state::incomplete(root.path()).unwrap());
    let (_, _, entry, _) = fixture(false).await;
    let server = Server::new(bytes, 206);
    let first = entry.content.offset as usize;
    execute(
        &client(),
        &xvd,
        vec![entry],
        &HashMap::new(),
        root.path(),
        &server.url,
        [0; 32],
        4,
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(fs::read(target).unwrap(), expected);
    assert!(
        server
            .ranges
            .lock()
            .unwrap()
            .iter()
            .all(|(start, _)| *start >= first + 2 * PAGE_SIZE)
    );
}
#[tokio::test(flavor = "multi_thread")]
async fn a_corrupt_saved_page_is_replaced_instead_of_trusting_its_length() {
    let (bytes, xvd, entry, expected) = fixture(false).await;
    let root = tempfile::tempdir().unwrap();
    let (_, stage) = download_state::partial(
        root.path(),
        &entry.name,
        &fingerprint(xvd.transfer_stamp(), &entry.content),
    )
    .unwrap();
    let mut saved = expected[..5 * PAGE_SIZE].to_vec();
    saved[PAGE_SIZE + 100] ^= 1;
    stage.write_all_at(&saved, 0).unwrap();
    stage.sync_all().unwrap();
    drop(stage);
    let server = Server::new(bytes, 206);
    let first = entry.content.offset as usize;
    execute(
        &client(),
        &xvd,
        vec![entry],
        &HashMap::new(),
        root.path(),
        &server.url,
        [0; 32],
        4,
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(
        fs::read(root.path().join("Content/payload.dat")).unwrap(),
        expected
    );
    assert_eq!(
        server.ranges.lock().unwrap().iter().map(|(a, _)| *a).min(),
        Some(first + PAGE_SIZE)
    );
}
#[tokio::test(flavor = "multi_thread")]
async fn an_incremental_update_fetches_only_changed_authenticated_pages() {
    let (_, _, old_entry, old_bytes) = fixture(false).await;
    let (bytes, xvd, entry, expected) = fixture(true).await;
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("Content")).unwrap();
    fs::write(root.path().join(&entry.name), old_bytes).unwrap();
    let mut old = HashMap::new();
    old.insert(old_entry.name, old_entry.content);
    let server = Server::new(bytes, 206);
    execute(
        &client(),
        &xvd,
        vec![entry],
        &old,
        root.path(),
        &server.url,
        [0; 32],
        4,
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(
        fs::read(root.path().join("Content/payload.dat")).unwrap(),
        expected
    );
    let transferred: usize = server
        .ranges
        .lock()
        .unwrap()
        .iter()
        .map(|(a, b)| b - a + 1)
        .sum();
    assert_eq!(
        transferred, PAGE_SIZE,
        "The other 63 pages must be authenticated and reused locally"
    );
}
