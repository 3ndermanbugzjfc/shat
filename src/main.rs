use core::panic;
use std::{env, fs::{self}, ops::Range, path::{Path, PathBuf}, sync::{Arc, Mutex}, thread};

use itertools::Itertools;
use log::info;
use num_traits::SaturatingAdd;

type Byte = u8;
pub struct Shared {
    hash: String,
    buf_cap: u64,
    bufs_home: PathBuf,
    most_matching: Mutex<usize>,
    hash_shader_exe: PathBuf,
}

fn main() {
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("info")
    ).init();

    let hash: String = std::env::args().nth(1).expect("no hash provided");
    verify_input_hash(&hash);
    let cores: usize = thread::available_parallelism().expect("failed to get CPU core count").into();
    let ram_kb = sys_info::mem_info().expect("failed to get remaining RAM").avail;
    let ram_kb_core = ram_kb / 2 / cores as u64;
    let buf_cap_display = ram_kb_core / 1024;
    let buf_cap = buf_cap_display * 1024;

    let path = "./payload";
    let hash_shader_exe = env!("CARGO_BIN_FILE_SHA256_RGPU_sha256_rgpu");
    info!("Spawning {cores} threaded tasks, each limited to {buf_cap_display} MiB");
    info!("Highest matching payloads written to {path}");
    info!("Hash computation executable: {hash_shader_exe}");
    let shared = Arc::new(Shared {
        hash,
        buf_cap,
        bufs_home: PathBuf::from("/tmp/shat"),
        most_matching: Mutex::new(0),
        hash_shader_exe: PathBuf::from(hash_shader_exe),
    });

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
    let mut dir = shared.bufs_home.clone();
    dir.push(format!("{id}"));

    for cap in 1..=shared.buf_cap {
        let _ = fs::remove_dir(&dir);
        fs::create_dir_all(&dir).expect("failed to create bufs dir");

        let size = cap.try_into().unwrap_or(usize::MAX);
        let mut buf = vec![0; size];
        let max_index = buf.len() - 1;
        let mut buf_files = Vec::with_capacity((responsibility.end - responsibility.start) as usize);
        buf_files = buf_dfs(Arc::clone(&shared), responsibility.clone(), &mut buf, max_index, &dir, buf_files);

        let output = std::process::Command::new(&shared.hash_shader_exe)
            .args(buf_files)
            .output()
            .expect("Failed to run sha256_rgpu")
            .stdout;
        let output = String::from_utf8_lossy(&output);
        let hashes: Vec<(&str, &str)> = output.lines()
            .filter_map(|line| {
                let mut blocks = line.split_whitespace();
                blocks.next().zip(blocks.next())
            })
            .collect();

        for (hash, file) in hashes {
            let matching = compare_hash_right_to_left(&shared.hash, hash);
            if set_most_matching(id, &shared, matching) {
                report_matching(id, matching, file);
            }
        }
    }

    info!("[Task {id}] stopping: reached memory / architecture limit");
}

/// Returns a list of paths to buffer files.
fn buf_dfs(
    shared: Arc<Shared>,
    responsibility: Range<Byte>,
    buf: &mut [Byte],
    index: usize,
    buf_dir: &Path,
    mut buf_files: Vec<PathBuf>,
) -> Vec<PathBuf> {
    for byte in responsibility.clone() {
        *buf.get_mut(index).unwrap_or_else(|| panic!("buf is prealloc to at least {index} bytes")) = byte;
        if index > 0 {
            buf_files = buf_dfs(Arc::clone(&shared), responsibility.clone(), buf, index - 1, buf_dir, buf_files);
        }

        let mut path = buf_dir.to_path_buf();
        let file_id = buf_files.len();
        path.push(format!("{file_id}"));
        fs::write(&path, &buf).unwrap_or_else(|_| panic!("failed to write {}", path.to_string_lossy()));
        buf_files.push(path);
    }

    buf_files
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


fn report_matching(id: usize, matching: &str, buf_file: &str) {
    let len = matching.len();
    info!("[Task {id}] {len} chars matching ({matching}): {buf_file}");
}

fn shift_range<T: SaturatingAdd<Output = T>>(range: &Range<T>, size: &T) -> Range<T> {
    (range.start.saturating_add(size))..(range.end.saturating_add(size))
}
