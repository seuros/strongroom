//! Distinct items seen in the last complete window, from two rotating sketches.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use probabilistic_machines::HyperLogLog;

pub const WINDOW: Duration = Duration::from_secs(60);

type Sketch = HyperLogLog<1024>;

#[derive(Debug)]
pub struct DistinctWindow {
    origin: Instant,
    sketches: Mutex<Sketches>,
}

#[derive(Debug)]
struct Sketches {
    window: u64,
    current: Sketch,
    previous: Sketch,
}

impl Sketches {
    const fn rotate(&mut self, window: u64) {
        if window <= self.window {
            return;
        }
        self.previous = if window == self.window + 1 { self.current } else { Sketch::new() };
        self.current = Sketch::new();
        self.window = window;
    }
}

impl DistinctWindow {
    pub const fn new(origin: Instant) -> Self {
        Self {
            origin,
            sketches: Mutex::new(Sketches {
                window: 0,
                current: Sketch::new(),
                previous: Sketch::new(),
            }),
        }
    }

    fn sketches(&self, now: Instant) -> MutexGuard<'_, Sketches> {
        let window = now.duration_since(self.origin).as_secs() / WINDOW.as_secs();
        let mut sketches = self.sketches.lock().unwrap_or_else(PoisonError::into_inner);
        sketches.rotate(window);
        sketches
    }

    /// Records an item its caller already hashed.
    pub fn add(&self, hash: u64, now: Instant) {
        self.sketches(now).current.add_hash(hash);
    }

    /// Distinct items in the last complete window.
    pub fn estimate(&self, now: Instant) -> f64 {
        self.sketches(now).previous.estimate()
    }
}

impl Default for DistinctWindow {
    fn default() -> Self {
        Self::new(Instant::now())
    }
}

#[cfg(test)]
mod tests;
