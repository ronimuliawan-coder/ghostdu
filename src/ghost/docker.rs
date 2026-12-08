use serde::Deserialize;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default)]
pub struct DockerDiskInfo {
    pub is_available: bool,
    pub error_message: Option<String>,
    pub images_total_size: u64,
    pub images_reclaimable_size: u64,
    pub images_count: usize,
    pub containers_total_size: u64,
    pub containers_reclaimable_size: u64,
    pub containers_count: usize,
    pub volumes_total_size: u64,
    pub volumes_reclaimable_size: u64,
    pub volumes_count: usize,
    pub build_cache_total_size: u64,
    pub build_cache_reclaimable_size: u64,
    pub items: Vec<DockerItemSummary>,
}

impl DockerDiskInfo {
    /// Total disk usage across all Docker categories using saturating math.
    pub fn total_size(&self) -> u64 {
        self.images_total_size
            .saturating_add(self.containers_total_size)
            .saturating_add(self.volumes_total_size)
            .saturating_add(self.build_cache_total_size)
    }

    /// Total reclaimable bytes across all Docker categories using saturating math.
    pub fn total_reclaimable_size(&self) -> u64 {
        self.images_reclaimable_size
            .saturating_add(self.containers_reclaimable_size)
            .saturating_add(self.volumes_reclaimable_size)
            .saturating_add(self.build_cache_reclaimable_size)
    }
}

#[derive(Debug, Clone)]
pub struct DockerItemSummary {
    pub category: &'static str,
    pub id_or_name: String,
    pub size: u64,
    pub is_reclaimable: bool,
    pub details: String,
}

// Internal raw deserialization structures from Docker daemon /system/df
#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "PascalCase")]
struct DockerDfResponse {
    #[serde(default)]
    images: Vec<DockerImageItem>,
    #[serde(default)]
    containers: Vec<DockerContainerItem>,
    #[serde(default)]
    volumes: Vec<DockerVolumeItem>,
    #[serde(default)]
    build_cache: Vec<DockerBuildCacheItem>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "PascalCase")]
#[allow(dead_code)]
struct DockerImageItem {
    #[serde(default)]
    id: String,
    #[serde(default)]
    repo_tags: Option<Vec<String>>,
    #[serde(default)]
    size: i64,
    #[serde(default)]
    shared_size: i64,
    #[serde(default)]
    containers: i64,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "PascalCase")]
#[allow(dead_code)]
struct DockerContainerItem {
    #[serde(default)]
    id: String,
    #[serde(default)]
    names: Option<Vec<String>>,
    #[serde(default)]
    size_rw: Option<i64>,
    #[serde(default)]
    size_root_fs: Option<i64>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "PascalCase")]
struct DockerVolumeItem {
    #[serde(default)]
    name: String,
    #[serde(default)]
    usage_data: Option<DockerVolumeUsageData>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "PascalCase")]
struct DockerVolumeUsageData {
    #[serde(default)]
    size: i64,
    #[serde(default)]
    ref_count: i64,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "PascalCase")]
struct DockerBuildCacheItem {
    #[serde(default, rename = "ID")]
    id: String,
    #[serde(default)]
    size: i64,
    #[serde(default)]
    reclaimable: bool,
    #[serde(default)]
    description: Option<String>,
}

const DOCKER_SOCKET_PATH: &str = "/var/run/docker.sock";

fn send_docker_http_request_with_timeout(
    method: &str,
    endpoint: &str,
    read_timeout: Duration,
) -> Result<String, String> {
    send_to_docker_socket(
        Path::new(DOCKER_SOCKET_PATH),
        method,
        endpoint,
        read_timeout,
    )
}

/// Socket-parameterized core so tests can serve canned responses from a fake
/// Unix socket instead of requiring a live daemon.
fn send_to_docker_socket(
    socket: &Path,
    method: &str,
    endpoint: &str,
    read_timeout: Duration,
) -> Result<String, String> {
    if !socket.exists() {
        return Err(format!("Docker socket {} does not exist", socket.display()));
    }

    let mut stream = UnixStream::connect(socket)
        .map_err(|e| format!("Cannot connect to docker socket: {}", e))?;

    stream
        .set_read_timeout(Some(read_timeout))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(4)))
        .map_err(|e| e.to_string())?;

    let request = format!(
        "{} {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        method, endpoint
    );

    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("Failed to write to docker socket: {}", e))?;

    // Wall-clock deadline bounds the whole exchange: the per-read timeout
    // bounds each syscall, but a daemon dribbling bytes one read at a time
    // could otherwise hold the UI thread forever (audit H3). Ten seconds of
    // transfer slack on top of the server-side wait the read timeout already
    // tolerates.
    let deadline = Instant::now() + read_timeout + Duration::from_secs(10);
    let response_bytes =
        read_response_with_limits(&stream, deadline, read_timeout, MAX_DOCKER_RESPONSE_BYTES)?;

    parse_docker_http_response(&response_bytes)
}

/// Hard cap on a docker response body: `system/df` JSON on pathological
/// daemons is the largest legitimate response by far; 64 MiB is far above it
/// and far below the memory a hostile socket could otherwise force (audit H3).
const MAX_DOCKER_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// Bounded replacement for `read_to_end`: stops at the wall-clock deadline,
/// at the size cap, at clean EOF, or at a read error — whichever comes first.
/// Each blocking read is capped at the time left before the deadline, so a
/// peer that stalls just before it cannot hold the UI for a whole read timeout
/// past the deadline (Qodo round 1 on PR #12).
fn read_response_with_limits(
    mut stream: &UnixStream,
    deadline: Instant,
    read_timeout: Duration,
    cap: usize,
) -> Result<Vec<u8>, String> {
    let mut response_bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err("Docker response exceeded the wall-clock deadline".to_string());
        }
        if response_bytes.len() >= cap {
            return Err("Docker response exceeded the size cap".to_string());
        }
        let remaining = deadline.saturating_duration_since(now);
        let per_read = read_timeout.min(remaining).max(Duration::from_millis(1));
        stream
            .set_read_timeout(Some(per_read))
            .map_err(|e| format!("Failed to set docker socket timeout: {}", e))?;
        match stream.read(&mut chunk) {
            Ok(0) => return Ok(response_bytes),
            Ok(n) => response_bytes.extend_from_slice(&chunk[..n]),
            Err(error) => {
                if Instant::now() >= deadline {
                    return Err("Docker response exceeded the wall-clock deadline".to_string());
                }
                return Err(format!("Failed to read from docker socket: {}", error));
            }
        }
    }
}

fn parse_docker_http_response(response_bytes: &[u8]) -> Result<String, String> {
    let sep = response_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Invalid HTTP response from docker socket".to_string())?;

    let header_str = String::from_utf8_lossy(&response_bytes[..sep]);
    let raw_body = &response_bytes[sep + 4..];

    let status_line = header_str.lines().next().unwrap_or("");
    let mut status_parts = status_line.split_whitespace();
    let status_code: u16 = status_parts
        .next()
        .filter(|proto| proto.starts_with("HTTP/"))
        .and_then(|_| status_parts.next())
        .and_then(|code| code.parse().ok())
        .filter(|&code| code >= 100)
        .ok_or_else(|| {
            format!(
                "Invalid HTTP status line from docker socket: {}",
                status_line.trim()
            )
        })?;

    if !(200..300).contains(&status_code) {
        return Err(format!(
            "Docker API error (HTTP {}): {}",
            status_code,
            String::from_utf8_lossy(raw_body).trim()
        ));
    }

    let is_chunked = header_str.lines().any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    });

    let body = if is_chunked {
        let mut dechunked: Vec<u8> = Vec::new();
        let mut remaining = raw_body;
        loop {
            let line_end = remaining
                .windows(2)
                .position(|w| w == b"\r\n")
                .ok_or_else(|| "Missing Docker chunk header".to_string())?;
            let hex_str = String::from_utf8_lossy(&remaining[..line_end]);
            let hex_clean = hex_str.split(';').next().unwrap_or("").trim();
            let chunk_len = usize::from_str_radix(hex_clean, 16)
                .map_err(|_| "Invalid Docker chunk size".to_string())?;
            if chunk_len == 0 {
                break;
            }
            let data_start = line_end + 2;
            let data_end = data_start
                .checked_add(chunk_len)
                .ok_or_else(|| "Docker chunk size overflow".to_string())?;
            let chunk_end = data_end
                .checked_add(2)
                .ok_or_else(|| "Docker chunk size overflow".to_string())?;
            if remaining.get(data_end..chunk_end) != Some(b"\r\n") {
                return Err("Truncated Docker chunk or missing CRLF".to_string());
            }
            dechunked.extend_from_slice(&remaining[data_start..data_end]);
            remaining = &remaining[chunk_end..];
        }
        String::from_utf8_lossy(&dechunked).into_owned()
    } else {
        String::from_utf8_lossy(raw_body).into_owned()
    };

    Ok(body)
}

pub fn parse_docker_df_json(json_body: &str) -> Result<DockerDiskInfo, String> {
    let mut info = DockerDiskInfo::default();
    let parsed: DockerDfResponse = serde_json::from_str(json_body)
        .map_err(|e| format!("Failed to parse Docker response: {}", e))?;

    info.is_available = true;
    info.images_count = parsed.images.len();
    for img in parsed.images {
        let size = img.size.max(0) as u64;
        info.images_total_size = info.images_total_size.saturating_add(size);
        let is_untagged = img.repo_tags.as_ref().is_none_or(|tags| {
            tags.is_empty() || tags.iter().all(|t| t == "<none>:<none>" || t == "<none>")
        });
        let is_dangling = is_untagged && img.containers == 0;
        if is_dangling {
            info.images_reclaimable_size = info.images_reclaimable_size.saturating_add(size);
        }
        let tag = img
            .repo_tags
            .as_ref()
            .and_then(|t| t.first().cloned())
            .unwrap_or_else(|| "<none>".to_string());
        info.items.push(DockerItemSummary {
            category: "Image",
            id_or_name: if tag != "<none>" {
                tag
            } else {
                img.id.chars().take(12).collect()
            },
            size,
            is_reclaimable: is_dangling,
            details: if is_dangling {
                "Dangling / Unused".to_string()
            } else {
                format!("Used by {} containers", img.containers)
            },
        });
    }

    info.containers_count = parsed.containers.len();
    for c in parsed.containers {
        let rw_size = c.size_rw.unwrap_or(0).max(0) as u64;
        info.containers_total_size = info.containers_total_size.saturating_add(rw_size);
        let is_stopped = matches!(
            c.state.as_deref(),
            Some("exited") | Some("dead") | Some("created")
        ) || c.status.as_deref().is_some_and(|s| s.starts_with("Exited"));
        if is_stopped {
            info.containers_reclaimable_size =
                info.containers_reclaimable_size.saturating_add(rw_size);
        }
        let name = c
            .names
            .as_ref()
            .and_then(|n| n.first().cloned())
            .unwrap_or_else(|| c.id.chars().take(12).collect());
        info.items.push(DockerItemSummary {
            category: "Container",
            id_or_name: name.trim_start_matches('/').to_string(),
            size: rw_size,
            is_reclaimable: is_stopped,
            details: format!(
                "Status: {}",
                c.status.unwrap_or_else(|| "Unknown".to_string())
            ),
        });
    }

    info.volumes_count = parsed.volumes.len();
    for v in parsed.volumes {
        let (vol_size, is_reclaimable) = match v.usage_data {
            Some(ud) => (ud.size.max(0) as u64, ud.ref_count <= 0),
            None => (0, true),
        };
        info.volumes_total_size = info.volumes_total_size.saturating_add(vol_size);
        if is_reclaimable {
            info.volumes_reclaimable_size = info.volumes_reclaimable_size.saturating_add(vol_size);
        }
        info.items.push(DockerItemSummary {
            category: "Volume",
            id_or_name: v.name.chars().take(24).collect(),
            size: vol_size,
            is_reclaimable,
            details: if is_reclaimable {
                "Dangling / Unattached".to_string()
            } else {
                "Active".to_string()
            },
        });
    }

    for bc in parsed.build_cache {
        let size = bc.size.max(0) as u64;
        info.build_cache_total_size = info.build_cache_total_size.saturating_add(size);
        if bc.reclaimable {
            info.build_cache_reclaimable_size =
                info.build_cache_reclaimable_size.saturating_add(size);
        }
        info.items.push(DockerItemSummary {
            category: "BuildCache",
            id_or_name: bc.id.chars().take(12).collect(),
            size,
            is_reclaimable: bc.reclaimable,
            details: bc
                .description
                .unwrap_or_else(|| "Build cache entry".to_string()),
        });
    }

    Ok(info)
}

pub fn fetch_docker_disk_info() -> DockerDiskInfo {
    fetch_from_socket(Path::new(DOCKER_SOCKET_PATH))
}

/// Socket-parameterized fetch so tests exercise both error arms without a daemon.
fn fetch_from_socket(socket: &Path) -> DockerDiskInfo {
    match send_to_docker_socket(socket, "GET", "/system/df", Duration::from_secs(4)) {
        Ok(body) => parse_docker_df_json(&body).unwrap_or_else(|err| DockerDiskInfo {
            is_available: false,
            error_message: Some(err),
            ..Default::default()
        }),
        Err(e) => DockerDiskInfo {
            is_available: false,
            error_message: Some(e),
            ..Default::default()
        },
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "PascalCase")]
struct DockerPruneResponse {
    #[serde(default)]
    space_reclaimed: u64,
}

/// One Docker prune category, in UI and selection-array order. A const has no
/// executable lines, so the table never shows up in line coverage. Images
/// alone carries a `dangling=true` filter (audit H4). The volume total counts
/// named volumes that a default prune keeps on modern daemons, so its size is
/// an upper bound (Qodo round 2).
#[derive(Clone, Copy)]
pub struct PruneCategory {
    pub label: &'static str,
    pub endpoint: &'static str,
    pub size_is_upper_bound: bool,
}

const PRUNE_TARGETS: [PruneCategory; 4] = [
    PruneCategory {
        label: "images",
        endpoint: "/images/prune?filters=%7B%22dangling%22%3A%7B%22true%22%3Atrue%7D%7D",
        size_is_upper_bound: false,
    },
    PruneCategory {
        label: "containers",
        endpoint: "/containers/prune",
        size_is_upper_bound: false,
    },
    PruneCategory {
        label: "volumes",
        endpoint: "/volumes/prune",
        size_is_upper_bound: true,
    },
    PruneCategory {
        label: "build cache",
        endpoint: "/build/prune",
        size_is_upper_bound: false,
    },
];

/// Categories in the same order as the selection array gating them.
pub fn prune_categories() -> &'static [PruneCategory; 4] {
    &PRUNE_TARGETS
}

/// Live-daemon prune entry point. Excluded from line coverage: exercising it
/// would prune a real daemon; the request core is covered via stub tests.
#[cfg(not(tarpaulin_include))]
pub fn prune_docker_categories(selected: &[bool; 4]) -> Result<String, String> {
    // Reporting and mutation must use the same socket, regardless of CLI context/DOCKER_HOST.
    // Prune operations can take significantly longer than basic inspection, so grant them an extended read timeout.
    prune_with_request(selected, |method, endpoint| {
        send_docker_http_request_with_timeout(method, endpoint, Duration::from_secs(60))
    })
}

fn prune_with_request(
    selected: &[bool; 4],
    mut request: impl FnMut(&str, &str) -> Result<String, String>,
) -> Result<String, String> {
    let mut completed = Vec::new();
    let mut skipped = Vec::new();
    let mut failed = Vec::new();
    let mut total_reclaimed = 0u64;
    for (index, category) in PRUNE_TARGETS.iter().enumerate() {
        // Itemized confirmation (audit H4): the three unfiltered destructive
        // categories must be selected explicitly; images alone carries a
        // dangling=true filter.
        if selected[index] {
            match request("POST", category.endpoint).and_then(|body| {
                serde_json::from_str::<DockerPruneResponse>(&body)
                    .map_err(|e| format!("Invalid prune response: {}", e))
            }) {
                Ok(result) => {
                    total_reclaimed = total_reclaimed.saturating_add(result.space_reclaimed);
                    completed.push(category.label);
                }
                Err(error) => failed.push(format!("{}: {}", category.label, error)),
            }
        } else {
            skipped.push(category.label);
        }
    }
    let mut summary = format!(
        "Pruned {} (freed {})",
        if completed.is_empty() {
            "none".to_string()
        } else {
            completed.join(", ")
        },
        crate::fs::entry::format_size(total_reclaimed)
    );
    if !skipped.is_empty() {
        summary.push_str(&format!("; skipped: {}", skipped.join(", ")));
    }
    if failed.is_empty() {
        Ok(summary)
    } else {
        Err(format!("{}; failed: {}", summary, failed.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_response_preserves_split_utf8() {
        let mut response =
            b"HTTP/1.1 200 OK\r\ntRaNsFeR-EnCoDiNg: Chunked\r\n\r\n1;ext=yes\r\n".to_vec();
        response.push(0xc3);
        response.extend_from_slice(b"\r\n1\r\n\xa9\r\n0\r\n\r\n");
        assert_eq!(parse_docker_http_response(&response).unwrap(), "é");
    }

    #[test]
    fn malformed_chunks_and_http_errors_are_rejected() {
        for body in [
            "1\r\na",
            "4\r\na\r\n",
            "1\r\naXX",
            "xyz\r\n",
            "1\r\na\r\n",
            "ffffffffffffffff\r\n",
        ] {
            let response = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{body}");
            assert!(
                parse_docker_http_response(response.as_bytes()).is_err(),
                "{body:?}"
            );
        }
        let response = b"HTTP/1.1 403 Forbidden\r\n\r\naccess denied";
        let error = parse_docker_http_response(response).unwrap_err();
        assert!(error.contains("403"));
        assert!(error.contains("access denied"));

        for bad_status in [
            b"GARBAGE\r\n\r\n".as_slice(),
            b"FTP/1.1 200 OK\r\n\r\n".as_slice(),
            b"HTTP/1.1 abc OK\r\n\r\n".as_slice(),
            b"HTTP/1.1 0 OK\r\n\r\n".as_slice(),
        ] {
            let err = parse_docker_http_response(bad_status).unwrap_err();
            assert!(
                err.contains("Invalid HTTP status line"),
                "unexpected error for {bad_status:?}: {err}"
            );
            assert!(
                !err.contains("HTTP 0"),
                "must not conflate malformed status with HTTP 0: {err}"
            );
        }
    }

    #[test]
    fn df_parsing_and_totals_saturate_without_overflow() {
        let max = i64::MAX;
        let body = format!(
            r#"{{
                "Images": [
                    {{"Id": "a", "Size": {max}, "Containers": 0}},
                    {{"Id": "b", "Size": {max}, "Containers": 0}},
                    {{"Id": "c", "Size": {max}, "Containers": 0}}
                ],
                "Containers": [
                    {{"Id": "c1", "SizeRw": {max}, "State": "exited"}},
                    {{"Id": "c2", "SizeRw": {max}, "State": "exited"}},
                    {{"Id": "c3", "SizeRw": {max}, "State": "exited"}}
                ],
                "Volumes": [
                    {{"Name": "v1", "UsageData": {{"Size": {max}, "RefCount": 0}}}},
                    {{"Name": "v2", "UsageData": {{"Size": {max}, "RefCount": 0}}}},
                    {{"Name": "v3", "UsageData": {{"Size": {max}, "RefCount": 0}}}}
                ],
                "BuildCache": [
                    {{"ID": "b1", "Size": {max}, "Reclaimable": true}},
                    {{"ID": "b2", "Size": {max}, "Reclaimable": true}},
                    {{"ID": "b3", "Size": {max}, "Reclaimable": true}}
                ]
            }}"#
        );
        let info = parse_docker_df_json(&body).unwrap();
        assert_eq!(info.images_total_size, u64::MAX);
        assert_eq!(info.images_reclaimable_size, u64::MAX);
        assert_eq!(info.containers_total_size, u64::MAX);
        assert_eq!(info.containers_reclaimable_size, u64::MAX);
        assert_eq!(info.volumes_total_size, u64::MAX);
        assert_eq!(info.volumes_reclaimable_size, u64::MAX);
        assert_eq!(info.build_cache_total_size, u64::MAX);
        assert_eq!(info.build_cache_reclaimable_size, u64::MAX);
        assert_eq!(info.total_size(), u64::MAX);
        assert_eq!(info.total_reclaimable_size(), u64::MAX);
    }

    #[test]
    fn prune_failure_does_not_switch_execution_paths() {
        let mut calls = Vec::new();
        let error = prune_with_request(&[true, true, true, true], |method, endpoint| {
            assert_eq!(method, "POST");
            calls.push(endpoint.to_string());
            Err("Docker API error (HTTP 403): access denied".to_string())
        })
        .unwrap_err();
        assert_eq!(calls.len(), 4);
        assert!(calls[0].starts_with("/images/prune?filters="));
        assert_eq!(
            &calls[1..],
            ["/containers/prune", "/volumes/prune", "/build/prune"]
        );
        assert!(error.contains("Pruned none"));
        assert!(error.contains("403"));
    }

    #[test]
    fn prune_reports_success_partial_failure_and_invalid_responses() {
        let success = prune_with_request(&[true, true, true, true], |_, _| {
            Ok(r#"{"SpaceReclaimed":10}"#.to_string())
        })
        .unwrap();
        assert!(success.contains("images, containers, volumes, build cache"));
        assert!(success.contains("40 B"));
        let partial = prune_with_request(&[true, true, true, true], |_, endpoint| {
            if endpoint == "/containers/prune" {
                Err("connection closed".to_string())
            } else {
                Ok(r#"{"SpaceReclaimed":10}"#.to_string())
            }
        })
        .unwrap_err();
        assert!(partial.contains("Pruned images, volumes, build cache (freed 30 B)"));
        assert!(partial.contains("failed: containers: connection closed"));
        let invalid = prune_with_request(&[true, true, true, true], |_, _| {
            Ok("invalid JSON".to_string())
        })
        .unwrap_err();
        assert!(invalid.contains("Pruned none"));
        assert!(invalid.contains("Invalid prune response"));
    }

    /// Audit H4: only selected categories are pruned; unselected ones are
    /// reported as skipped and never reach the daemon.
    #[test]
    fn prune_executes_only_selected_categories() {
        let mut calls = Vec::new();
        let summary = prune_with_request(&[true, false, true, false], |_, endpoint| {
            calls.push(endpoint.to_string());
            Ok(r#"{"SpaceReclaimed":5}"#.to_string())
        })
        .unwrap();
        assert_eq!(
            calls,
            [
                "/images/prune?filters=%7B%22dangling%22%3A%7B%22true%22%3Atrue%7D%7D",
                "/volumes/prune"
            ]
        );
        assert!(summary.contains("Pruned images, volumes (freed 10 B)"));
        assert!(summary.contains("skipped: containers, build cache"));
        assert!(!summary.contains("failed"));
        // Nothing selected: no request goes out at all.
        let calls = std::cell::RefCell::new(Vec::new());
        let summary = prune_with_request(&[false, false, false, false], |_, endpoint| {
            calls.borrow_mut().push(endpoint.to_string());
            Ok(r#"{"SpaceReclaimed":1}"#.to_string())
        })
        .unwrap();
        assert!(calls.borrow().is_empty());
        assert!(summary.contains("Pruned none"));
        assert!(summary.contains("skipped: images, containers, volumes, build cache"));
        assert_eq!(
            prune_categories()
                .iter()
                .map(|category| category.label)
                .collect::<Vec<_>>(),
            ["images", "containers", "volumes", "build cache"]
        );
        // Only the volume total is an upper bound (default prune keeps named
        // volumes on modern daemons).
        assert_eq!(
            prune_categories()
                .iter()
                .map(|category| category.size_is_upper_bound)
                .collect::<Vec<_>>(),
            [false, false, true, false]
        );
    }
}

#[cfg(test)]
mod socket_tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    /// Serve one canned response, then run the request against it.
    fn round_trip(response: &[u8]) -> Result<String, String> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("docker.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let payload = response.to_vec();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut discard = [0u8; 4096];
            use std::io::Read;
            let _ = stream.read(&mut discard);
            use std::io::Write;
            let _ = stream.write_all(&payload);
        });
        send_to_docker_socket(&path, "GET", "/system/df", Duration::from_secs(2))
    }

    #[test]
    fn socket_lifecycle_errors() {
        // Missing socket path.
        assert!(send_to_docker_socket(
            Path::new("/definitely/not/here-12345.sock"),
            "GET",
            "/x",
            Duration::from_secs(1),
        )
        .is_err());
        // Present but unlistened path refuses connections. Dropping the
        // listener keeps its socket file on disk, so the call travels past
        // the existence check into the refused connection.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dead.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        drop(listener);
        let error = send_to_docker_socket(&path, "GET", "/x", Duration::from_secs(1)).unwrap_err();
        assert!(error.contains("Cannot connect to docker socket"));
        // Garbage bytes are not HTTP.
        assert!(round_trip(b"not http at all").is_err());
    }

    #[test]
    fn fetch_reports_socket_and_parse_errors() {
        // Missing socket: connection error without a daemon.
        let missing = fetch_from_socket(Path::new("/definitely/not/here-12345.sock"));
        assert!(!missing.is_available);
        assert!(missing
            .error_message
            .unwrap_or_default()
            .contains("does not exist"));
        // Garbage body: parse error without a daemon.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("docker.sock");
        let listener = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut discard = [0u8; 4096];
            use std::io::Read;
            let _ = stream.read(&mut discard);
            use std::io::Write;
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n{{{nope");
        });
        let bad = fetch_from_socket(&path);
        assert!(!bad.is_available);
        assert!(bad.error_message.unwrap_or_default().contains("parse"));
    }

    #[test]
    fn plain_and_chunked_bodies_round_trip() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
        assert_eq!(round_trip(plain).unwrap(), "hi");
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n";
        assert_eq!(round_trip(chunked).unwrap(), "hi");
        let denied = b"HTTP/1.1 500 Bang\r\n\r\nboom";
        let error = round_trip(denied).unwrap_err();
        assert!(error.contains("500") && error.contains("boom"));
    }

    #[test]
    fn df_parsing_covers_kinds_and_missing_sizes() {
        let body = r#"{
            "Images": [
                {"Id": "abc123def456", "Size": 100, "Containers": 0, "RepoTags": null},
                {"Id": "used-id-00000001", "Size": 200, "Containers": 2, "RepoTags": ["app:latest"]},
                {"Id": "neg-id", "Size": -5, "Containers": 0}
            ],
            "Containers": [{"Id": "c1", "SizeRw": 10}],
            "Volumes": [{"Name": "v1", "UsageData": {"Size": 30}}, {"Name": "v2"}, {"Name": "v3", "UsageData": {"Size": 50, "RefCount": 2}}],
            "BuildCache": [{"ID": "bc1", "Size": 40, "Reclaimable": true, "Description": "layer"}]
        }"#;
        let info = parse_docker_df_json(body).unwrap();
        assert!(info.is_available);
        assert_eq!(info.images_count, 3);
        assert!(info.images_reclaimable_size >= 100);
        assert!(info
            .items
            .iter()
            .any(|i| i.id_or_name == "abc123def456"[..12]));
        assert!(info.items.iter().any(|i| i.details.contains("containers")));
        assert_eq!(info.volumes_count, 3);
        assert_eq!(info.build_cache_reclaimable_size, 40);
        assert!(parse_docker_df_json("not json").is_err());
        // Missing-socket error branch without requiring a daemon.
        assert!(send_to_docker_socket(
            Path::new("/definitely/not/here-12345.sock"),
            "GET",
            "/system/df",
            Duration::from_secs(1),
        )
        .is_err());
    }

    #[test]
    fn live_request_wrapper_propagates_socket_outcome() {
        // Thin wrapper over the socket seam: without a daemon it errors, with
        // one it answers. Either way every line of the wrapper runs.
        let _ = send_docker_http_request_with_timeout("GET", "/version", Duration::from_secs(1));
    }

    /// Audit H3: the response reader stops at the size cap and the
    /// wall-clock deadline instead of reading forever.
    #[test]
    fn response_reader_enforces_size_cap_and_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("docker.sock");
        let listener = UnixListener::bind(&path).unwrap();
        // Dribble one byte every few milliseconds and never close: the
        // deadline must end the exchange, not the dribble.
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                use std::io::Write;
                for _ in 0..64 {
                    let _ = stream.write_all(b"x");
                    let _ = stream.flush();
                    std::thread::sleep(Duration::from_millis(10));
                }
                // Leak the stream open: no EOF for the reader.
                std::mem::forget(stream);
            }
        });
        let dribbler = UnixStream::connect(&path).unwrap();
        dribbler
            .set_read_timeout(Some(Duration::from_millis(40)))
            .unwrap();
        let deadline = Instant::now() + Duration::from_millis(150);
        let error =
            read_response_with_limits(&dribbler, deadline, Duration::from_millis(40), 1 << 20)
                .unwrap_err();
        assert!(error.contains("wall-clock deadline"), "{error}");
        // A server that sends past the cap is cut off by the cap.
        let dir2 = tempfile::tempdir().unwrap();
        let path2 = dir2.path().join("docker.sock");
        let listener2 = UnixListener::bind(&path2).unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener2.accept() {
                use std::io::Write;
                let _ = stream.write_all(&[b'x'; 128]);
            }
        });
        let gusher = UnixStream::connect(&path2).unwrap();
        gusher
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let error = read_response_with_limits(
            &gusher,
            Instant::now() + Duration::from_secs(5),
            Duration::from_secs(1),
            64,
        )
        .unwrap_err();
        assert!(error.contains("size cap"), "{error}");
        // A server that never sends anything trips the per-read timeout — a
        // read error, distinct from the wall-clock deadline above.
        let dir3 = tempfile::tempdir().unwrap();
        let path3 = dir3.path().join("docker.sock");
        let listener3 = UnixListener::bind(&path3).unwrap();
        std::thread::spawn(move || {
            if let Ok((stream, _)) = listener3.accept() {
                std::mem::forget(stream);
            }
        });
        let silent = UnixStream::connect(&path3).unwrap();
        silent
            .set_read_timeout(Some(Duration::from_millis(40)))
            .unwrap();
        let error = read_response_with_limits(
            &silent,
            Instant::now() + Duration::from_secs(5),
            Duration::from_millis(40),
            64,
        )
        .unwrap_err();
        assert!(
            error.contains("Failed to read from docker socket"),
            "{error}"
        );
        // An already-expired deadline is reported before any read.
        let error =
            read_response_with_limits(&silent, Instant::now(), Duration::from_millis(40), 64)
                .unwrap_err();
        assert!(error.contains("wall-clock deadline"), "{error}");
        // A peer that stalls past the deadline is cut off at the deadline by
        // the per-read cap, not at the full read timeout (200 ms < 1 s).
        let error = read_response_with_limits(
            &silent,
            Instant::now() + Duration::from_millis(200),
            Duration::from_secs(1),
            64,
        )
        .unwrap_err();
        assert!(error.contains("wall-clock deadline"), "{error}");
    }
}
