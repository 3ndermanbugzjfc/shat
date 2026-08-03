use std::{ops::{Add, Range}, sync::{Arc, Mutex}, thread};

use base64::{prelude::BASE64_STANDARD, Engine};
use itertools::Itertools;
use sha2::{Digest, Sha256};

type Byte = u8;

pub struct Shared {
    hash: String,
    buf_cap: u64,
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

    println!("Spawning {cores} threaded tasks, each limited to {buf_cap_display} MiB");
    let shared = Arc::new(Shared { hash, buf_cap, most_matching: Mutex::new(0) });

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
            {
                let mut most_matching = shared.most_matching.lock().expect("failed to lock most_matching mutex");
                if matching.len() > *most_matching {
                    *most_matching = matching.len();
                    let b64 = BASE64_STANDARD.encode(&buf);
                    println!("{} chars matching ({matching}), data b64: {b64}", matching.len());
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
