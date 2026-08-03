use core::{panic};
use std::{env, fs::{self}, ops::Range, path::{Path, PathBuf}, sync::{Arc, Mutex}, thread};

use itertools::Itertools;
use log::{error, info};
use num_traits::SaturatingAdd;

type Byte = u8;

/// Max candidate files per `sha256_rgpu` invocation. Bounds argv length and
/// on-disk file count; slots are reused after each batch is hashed.
const BATCH: usize = 1024;
pub struct Shared {
    hash: String,
    buf_file_lock: Mutex<PathBuf>,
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

    let path = "./payload";
    let hash_shader_exe = env!("CARGO_BIN_FILE_SHA256_RGPU_sha256_rgpu");
    info!("Spawning {cores} threaded tasks");
    info!("Highest matching payloads written to {path}");
    info!("Hash computation executable: {hash_shader_exe}");
    let shared = Arc::new(Shared {
        hash,
        bufs_home: PathBuf::from("/tmp/shat"),
        buf_file_lock: Mutex::new(PathBuf::from(path)),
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

    for cap in 1.. {
        let _ = fs::remove_dir(&dir);
        fs::create_dir_all(&dir).expect("failed to create bufs dir");

        let size = cap.try_into().unwrap_or(usize::MAX);
        let mut buf = vec![0; size];
        let max_index = buf.len() - 1;
        let mut buf_files = Vec::with_capacity(BATCH);
        buf_files = match buf_dfs(id, Arc::clone(&shared), responsibility.clone(), &mut buf, max_index, &dir, buf_files) {
            Ok(buf_files) => buf_files,
            Err(err) => {
                error!("[Task {id}] failed to generate batch: {err}");
                continue;
            },
        };

        // Hash the final partial batch left over by the DFS.
        if !buf_files.is_empty() {
            process_batch(id, &shared, &buf_files).unwrap_or_else(|err| error!("[Task {id}] failed to process batch: {err}"));
        }
    }

    info!("[Task {id}] stopping: reached memory / architecture limit");
}

/// Returns the paths of the candidate files that did not fill a whole batch.
/// Full batches are hashed and their file slots reused as the DFS proceeds, so
/// argv length and on-disk file count stay bounded by [`BATCH`].
fn buf_dfs(
    id: usize,
    shared: Arc<Shared>,
    responsibility: Range<Byte>,
    buf: &mut [Byte],
    index: usize,
    buf_dir: &Path,
    mut buf_files: Vec<PathBuf>,
) -> Result<Vec<PathBuf>, String> {
    for byte in responsibility.clone() {
        let Some(slot) = buf.get_mut(index) else { return Err(format!("buf is prealloc to at least {index} bytes")); };
        *slot = byte;
        if index > 0 {
            buf_files = buf_dfs(id, Arc::clone(&shared), responsibility.clone(), buf, index - 1, buf_dir, buf_files)?;
        }

        let mut path = buf_dir.to_path_buf();
        let file_id = buf_files.len();
        path.push(format!("{file_id}"));
        fs::write(&path, &buf).unwrap_or_else(|_| error!("failed to write {}", path.to_string_lossy()));
        buf_files.push(path);

        if buf_files.len() >= BATCH {
            process_batch(id, &shared, &buf_files)?;
            buf_files.clear();
        }
    }

    Ok(buf_files)
}

/// Runs the hash shader over a batch of candidate files and records any that
/// improve on the best suffix match seen so far.
fn process_batch(id: usize, shared: &Shared, buf_files: &[PathBuf]) -> Result<(), String> {
    let output = std::process::Command::new(&shared.hash_shader_exe)
        .args(buf_files)
        .output()
        .map_err(|err| format!("failed to run sha256_rgpu: {err}"))?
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
        if set_most_matching(shared, matching)? {
            report_matching(id, shared, matching, file)?;
        }
    }

    Ok(())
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

fn set_most_matching(shared: &Shared, matching: &str) -> Result<bool, String> {
    let mut most_matching = shared.most_matching.lock().map_err(|err| format!("failed to lock most_matching: {err}"))?;

    if matching.len() > *most_matching {
        *most_matching = matching.len();

        Ok(true)
    } else {
        Ok(false)
    }
}


fn report_matching(id: usize, shared: &Shared, matching: &str, buf_file: &str) -> Result<(), String> {
    let len = matching.len();
    info!("[Task {id}] {len} chars matching ({matching})");
    {
        let lock = shared.buf_file_lock.lock().map_err(|err| format!("failed to lock buf_file_lock: {err}"))?;
        let copy_to = &*lock;
        let _ = fs::remove_file(copy_to);
        fs::copy(buf_file, copy_to).map_err(|err| format!("failed to copy buf_file: {err}"))?;
    }

    Ok(())
}

fn shift_range<T: SaturatingAdd<Output = T>>(range: &Range<T>, size: &T) -> Range<T> {
    (range.start.saturating_add(size))..(range.end.saturating_add(size))
}
