//! Observational samples, not latency SLOs or an allocator leak detector.

use super::*;
use std::collections::BTreeMap;
use std::process::Command;
use tokio::task::JoinHandle;

pub(super) fn rss_kib() -> Option<u64> {
    let output = Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    std::str::from_utf8(&output.stdout).ok()?.trim().parse().ok()
}

pub(super) struct Memory {
    peak: Arc<std::sync::atomic::AtomicU64>,
    in_flight: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Memory {
    pub fn start(state: Arc<PublicState>) -> Self {
        let peak = Arc::new(std::sync::atomic::AtomicU64::new(rss_kib().unwrap_or(0)));
        let sampled = Arc::clone(&peak);
        let in_flight = Arc::new(AtomicUsize::new(0));
        let occupied = Arc::clone(&in_flight);
        let slots = state.login.workers.available_permits();
        let task = tokio::spawn(async move {
            let mut tick = 0;
            loop {
                tokio::time::sleep(Duration::from_millis(5)).await;
                occupied
                    .fetch_max(slots - state.login.workers.available_permits(), Ordering::Relaxed);
                tick += 1;
                if tick % 20 == 0
                    && let Some(rss) =
                        tokio::task::spawn_blocking(rss_kib).await.expect("RSS sampler")
                {
                    sampled.fetch_max(rss, Ordering::Relaxed);
                }
            }
        });
        Self { peak, in_flight, task }
    }

    pub fn peak_kib(&self) -> Option<u64> {
        let peak = self.peak.load(Ordering::Relaxed).max(rss_kib().unwrap_or(0));
        (peak > 0).then_some(peak)
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) fn report(name: &str, elapsed: Duration, samples: &[(u16, Duration)], memory: &Memory) {
    let mut grouped = BTreeMap::<u16, Vec<f64>>::new();
    for (status, duration) in samples {
        grouped.entry(*status).or_default().push(duration.as_secs_f64() * 1000.0);
    }
    let statuses: BTreeMap<_, _> = grouped
        .into_iter()
        .map(|(status, mut values)| {
            values.sort_by(f64::total_cmp);
            let percentile =
                |percent: usize| values[(values.len() * percent).div_ceil(100).saturating_sub(1)];
            (
                status,
                serde_json::json!({
                    "n": values.len(), "p50_ms": percentile(50),
                    "p95_ms": percentile(95), "max_ms": percentile(100),
                }),
            )
        })
        .collect();
    println!(
        "LOAD {}",
        serde_json::json!({
            "phase": name, "elapsed_s": elapsed.as_secs_f64(),
            "sampled_peak_process_rss_kib": memory.peak_kib(),
            "sampled_peak_workers": memory.in_flight.load(Ordering::Relaxed),
            "statuses": statuses,
        })
    );
}
