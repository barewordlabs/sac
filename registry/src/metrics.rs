//! Request counters in the Prometheus text format.
//!
//! The labels have a fixed set of values, so no client can make them grow, and
//! counting neither allocates nor locks.
use axum::http::{Method, StatusCode};
use std::{
    fmt::Write as _,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Duration,
};

/// Routes of the service. Every other path counts as the last one.
pub(crate) const ROUTES: [&str; 9] = [
    "/v1/releases",
    "/v1/releases/{namespace}/{name}/{version}",
    "/v1/blobs/missing",
    "/v1/blobs/{digest}",
    "/v1/layouts/{digest}",
    "/v1/archives/{digest}",
    "/healthz",
    "/metrics",
    "other",
];
const METHODS: [&str; 5] = ["GET", "HEAD", "PUT", "POST", "other"];
/// Statuses that the service returns. Zero stands for every other one.
const STATUSES: [u16; 21] = [
    200, 201, 202, 206, 304, 400, 401, 403, 404, 405, 408, 409, 410, 412, 413, 416, 428, 431, 500,
    503, 0,
];
/// Upper bounds in milliseconds. A last bucket holds all slower requests.
const BUCKETS: [u64; 9] = [1, 5, 10, 50, 100, 500, 1000, 5000, 20_000];

#[derive(Default)]
struct Latency {
    buckets: [AtomicU64; BUCKETS.len() + 1],
    microseconds: AtomicU64,
}

#[derive(Default)]
pub(crate) struct Metrics {
    requests: [[[AtomicU64; STATUSES.len()]; METHODS.len()]; ROUTES.len()],
    latency: [Latency; ROUTES.len()],
    active: AtomicU64,
}

/// Counts a request as active until it is dropped, also if its client leaves.
pub(crate) struct Active<'a>(&'a AtomicU64);

impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

fn position<T: PartialEq>(rows: &[T], wanted: &T) -> usize {
    rows.iter()
        .position(|row| row == wanted)
        .unwrap_or(rows.len() - 1)
}

impl Metrics {
    pub fn begin(&self) -> Active<'_> {
        self.active.fetch_add(1, Relaxed);
        Active(&self.active)
    }

    /// `elapsed` ends when the response begins. Its body can take longer.
    pub fn record(&self, route: &str, method: &Method, status: StatusCode, elapsed: Duration) {
        let route = position(&ROUTES, &route);
        let method = position(&METHODS, &method.as_str());
        let status = position(&STATUSES, &status.as_u16());
        self.requests[route][method][status].fetch_add(1, Relaxed);
        let latency = &self.latency[route];
        let bucket = BUCKETS.partition_point(|bound| elapsed > Duration::from_millis(*bound));
        latency.buckets[bucket].fetch_add(1, Relaxed);
        latency
            .microseconds
            .fetch_add(elapsed.as_micros() as u64, Relaxed);
    }

    pub fn render(&self) -> String {
        let mut text = String::from(
            "# HELP sac_registry_requests_total Requests that were answered.\n\
             # TYPE sac_registry_requests_total counter\n",
        );
        for (route, methods) in ROUTES.iter().zip(&self.requests) {
            for (method, statuses) in METHODS.iter().zip(methods) {
                for (status, count) in STATUSES.iter().zip(statuses) {
                    let count = count.load(Relaxed);
                    if count > 0 {
                        let _ = writeln!(
                            text,
                            "sac_registry_requests_total{{route=\"{route}\",method=\"{method}\",status=\"{status}\"}} {count}"
                        );
                    }
                }
            }
        }
        text += "# HELP sac_registry_request_seconds Time until a response began.\n\
                 # TYPE sac_registry_request_seconds histogram\n";
        for (route, latency) in ROUTES.iter().zip(&self.latency) {
            let counts = latency.buckets.each_ref().map(|count| count.load(Relaxed));
            let total: u64 = counts.iter().sum();
            if total == 0 {
                continue;
            }
            let mut sum = 0;
            for (bound, count) in BUCKETS.iter().zip(counts) {
                sum += count;
                let _ = writeln!(
                    text,
                    "sac_registry_request_seconds_bucket{{route=\"{route}\",le=\"{}\"}} {sum}",
                    *bound as f64 / 1000.0
                );
            }
            let seconds = latency.microseconds.load(Relaxed) as f64 / 1e6;
            let _ = writeln!(
                text,
                "sac_registry_request_seconds_bucket{{route=\"{route}\",le=\"+Inf\"}} {total}\n\
                 sac_registry_request_seconds_sum{{route=\"{route}\"}} {seconds}\n\
                 sac_registry_request_seconds_count{{route=\"{route}\"}} {total}"
            );
        }
        let _ = writeln!(
            text,
            "# HELP sac_registry_requests_active Requests without a response yet.\n\
             # TYPE sac_registry_requests_active gauge\n\
             sac_registry_requests_active {}\n\
             # HELP sac_registry_build_info The running version.\n\
             # TYPE sac_registry_build_info gauge\n\
             sac_registry_build_info{{version=\"{}\"}} 1",
            self.active.load(Relaxed),
            env!("CARGO_PKG_VERSION")
        );
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_add_up_and_unknown_values_share_one_label() {
        let metrics = Metrics::default();
        let active = metrics.begin();
        let record = |route, method, status, milliseconds| {
            let status = StatusCode::from_u16(status).unwrap();
            metrics.record(route, &method, status, Duration::from_millis(milliseconds));
        };
        record("/healthz", Method::GET, 200, 0);
        record("/healthz", Method::GET, 200, 5);
        record("/healthz", Method::GET, 503, 60_000);
        for path in ["/a", "/b", "/\"}\n"] {
            record(path, Method::from_bytes(b"BREW").unwrap(), 418, 6);
        }
        let text = metrics.render();
        for line in [
            "sac_registry_requests_total{route=\"/healthz\",method=\"GET\",status=\"200\"} 2",
            "sac_registry_requests_total{route=\"/healthz\",method=\"GET\",status=\"503\"} 1",
            "sac_registry_requests_total{route=\"other\",method=\"other\",status=\"0\"} 3",
            "sac_registry_request_seconds_bucket{route=\"/healthz\",le=\"0.001\"} 1",
            "sac_registry_request_seconds_bucket{route=\"/healthz\",le=\"0.005\"} 2",
            "sac_registry_request_seconds_bucket{route=\"/healthz\",le=\"20\"} 2",
            "sac_registry_request_seconds_bucket{route=\"/healthz\",le=\"+Inf\"} 3",
            "sac_registry_request_seconds_sum{route=\"/healthz\"} 60.005",
            "sac_registry_requests_active 1",
        ] {
            assert!(text.lines().any(|row| row == line), "{line}\n{text}");
        }
        drop(active);
        assert!(
            metrics
                .render()
                .contains("sac_registry_requests_active 0\n")
        );
    }
}
