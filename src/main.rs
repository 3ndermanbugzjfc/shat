use std::{fs::{File, OpenOptions}, io::{Seek, SeekFrom, Write}, ops::{Range}, sync::{Arc, Mutex}, thread};

use itertools::Itertools;
use log::{debug, info};
use num_traits::SaturatingAdd;
use sha2::{Digest, Sha256};

type Byte = u8;
pub struct Shared {
    hash: String,
    buf_cap: u64,
    buf_file: Mutex<File>,
    most_matching: Mutex<usize>
}

fn main() {
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("info")
    ).init();

    let hash: String = std::env::args().nth(1).expect("no hash provided");
    verify_input_hash(&hash);
    let cores: usize = thread::available_parallelism().expect("failed to get CPU core count").into();
    let ram_kb = sys_info::mem_info().expect("failed to get remaining RAM").avail;
    let ram_kb_core = ram_kb / cores as u64;
    let buf_cap_display = ram_kb_core / 1024;
    let buf_cap = buf_cap_display * 1024;

    let path = "./payload";
    info!("Spawning {cores} threaded tasks, each limited to {buf_cap_display} MiB");
    info!("Highest matching payloads written to {path}");
    let buf_file = OpenOptions::new().write(true).create(true).truncate(true).open(path).expect("failed to open {path}");
    let shared = Arc::new(Shared { hash, buf_cap, buf_file: Mutex::new(buf_file), most_matching: Mutex::new(0) });

    let responsibility_size = Byte::MAX / cores as Byte;
    let mut responsibility = 0..responsibility_size;
    let handles: Vec<_> = (0..cores).map(|id| {
        if id == cores {
            responsibility.end = Byte::MAX;
        }

        let handle = {
            let responsibility = responsibility.clone();
            let shared = Arc::clone(&shared);
            let builder = thread::Builder::new().name(format!("Task {id}"));
            builder.spawn(move || task(id, shared, responsibility)).unwrap_or_else(|_| panic!("failded to spawn threaded task {id}"))
        };
        responsibility = shift_range(&responsibility, &responsibility_size);

        handle
    }).collect();

    for (id, handle) in handles.into_iter().enumerate() {
        handle.join().unwrap_or_else(|_| panic!("task {id} panicked"));
    }
}

fn verify_input_hash(hash: &str) {
    if hash.to_lowercase() != hash {
        panic!("enter hash in lowercase");
    }
    if hash.len() != 64 {
        panic!("enter hash in exactly 64 hex characters");
    }
}

pub fn task(id: usize, shared: Arc<Shared>, responsibility: Range<Byte>) {
    for cap in 1..=shared.buf_cap {
        let size = cap.try_into().unwrap_or(usize::MAX);
        let mut buf = vec![0; size];
        let max_index = buf.len() - 1;
        buf_dfs(id, Arc::clone(&shared), responsibility.clone(), &mut buf, max_index);
        debug!("[Task {id}] expanding to {size} bytes");
    }

    info!("[Task {id}] stopping: reached memory / architecture limit");
}

fn buf_dfs(id: usize, shared: Arc<Shared>, responsibility: Range<Byte>, buf: &mut [Byte], index: usize) {
    for byte in responsibility.clone() {
        *buf.get_mut(index).unwrap_or_else(|| panic!("buf is prealloc to at least {index} bytes")) = byte;
        if index > 0 {
            buf_dfs(id, Arc::clone(&shared), responsibility.clone(), buf, index - 1);
        }

        let mut hasher = Sha256::new();
        hasher.update(&buf);

        let hashed = hex::encode(hasher.finalize());
        let matching = compare_hash_right_to_left(&shared.hash, &hashed);
        if set_most_matching(id, &shared, matching) {
            report_matching(id, &shared, matching, buf);
        }
    }
}

/// Returns the matching characters.
fn compare_hash_right_to_left<'a>(hash: &str, hashed: &'a str) -> &'a str {
    let mut split = hashed.len();
    for (char_a, char_b) in hash.chars().rev().zip_eq(hashed.chars().rev()) {
        if char_a == char_b {
            split -= 1;
        } else {
            break;
        }
    }

    &hashed[split..]
}

fn set_most_matching(id: usize, shared: &Shared, matching: &str) -> bool {
    let mut most_matching = shared.most_matching.lock().unwrap_or_else(|_| panic!("[Task {id}] failed to lock most_matching mutex"));
    if matching.len() > *most_matching {
        *most_matching = matching.len();

        true
    } else {
        false
    }
}


fn report_matching(id: usize, shared: &Shared, matching: &str, buf: &[Byte]) {
    info!("[Task {id}] {} chars matching ({matching})", matching.len());
    {
        let mut file = shared.buf_file.lock().expect("failed to lock buf_file mutex");
        file.set_len(0).expect("failed to truncate buf_file");
        file.seek(SeekFrom::Start(0)).expect("failed to seek buf_file");
        file.write_all(buf).expect("failed to write buf");
        file.flush().expect("failed to flush buf_file");
    }
}

fn shift_range<T: SaturatingAdd<Output = T>>(range: &Range<T>, size: &T) -> Range<T> {
    (range.start.saturating_add(size))..(range.end.saturating_add(size))
}
