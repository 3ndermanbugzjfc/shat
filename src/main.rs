use std::{fs::{File, OpenOptions}, io::{Seek, SeekFrom, Write}, ops::{Add, Range}, sync::{Arc, Mutex}, thread};

use itertools::Itertools;
use sha2::{Digest, Sha256};

type Byte = u8;

pub struct Shared {
    hash: String,
    buf_cap: u64,
    buf_file: Mutex<File>,
    most_matching: Mutex<usize>
}

fn main() {
    let hash: String = std::env::args().nth(1).expect("no hash provided");
    verify_input_hash(&hash);
    let cores: usize = thread::available_parallelism().expect("failed to get CPU core count").into();
    let ram_kb = sys_info::mem_info().expect("failed to get remaining RAM").avail;
    let ram_kb_core = ram_kb / cores as u64;
    let buf_cap_display = ram_kb_core / 1024;
    let buf_cap = buf_cap_display * 1024;

    let path = "./payload";
    println!("Spawning {cores} threaded tasks, each limited to {buf_cap_display} MiB");
    println!("Highest matching payloads written to {path}");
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
            thread::spawn(move || task(id, shared, responsibility, vec![]))
        };
        responsibility = shift_range(&responsibility, responsibility_size);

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

pub fn task(id: usize, shared: Arc<Shared>, responsibility: Range<Byte>, mut buf: Vec<u8>) {
    loop {
        if buf.len() as u64 > shared.buf_cap {
            println!("Task {id} stopped, reached memory limit");
            return;
        }

        buf.push(0);
        for byte in responsibility.clone() {
            let mut hasher = Sha256::new();
            *buf.last_mut().expect("buf is not empty") = byte;
            hasher.update(&buf);

            let hashed = hex::encode(hasher.finalize());
            let matching = compare_hash_right_to_left(&shared.hash, &hashed);
            let report_matching = {
                let mut most_matching = shared.most_matching.lock().expect("failed to lock most_matching mutex");
                if matching.len() > *most_matching {
                    *most_matching = matching.len();

                    true
                } else {
                    false
                }
            };

            if report_matching {
                println!("{} chars matching ({matching})", matching.len());
                {
                    let mut file = shared.buf_file.lock().expect("failed to lock buf_file mutex");
                    file.set_len(0).expect("failed to truncate buf_file");
                    file.seek(SeekFrom::Start(0)).expect("failed to seek buf_file");
                    file.write_all(&buf).expect("failed to write buf");
                    file.flush().expect("failed to flush buf_file");
                }
            }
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

fn shift_range<T: Add<Output = T> + Copy>(range: &Range<T>, size: T) -> Range<T> {
    (range.start + size)..(range.end + size)
}
