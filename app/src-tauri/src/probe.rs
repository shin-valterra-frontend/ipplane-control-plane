//! TCP-connect latency to proxy endpoints (a real round-trip measurement, not a guess).

use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// Median connect time over the endpoints that answered within `timeout`; `None` if none did.
/// Probes run in parallel threads so 100+ endpoints finish within about one timeout.
pub fn median_connect_ms(targets: &[SocketAddr], timeout: Duration) -> Option<u32> {
    let handles: Vec<_> = targets
        .iter()
        .map(|t| {
            let t = *t;
            std::thread::spawn(move || {
                let start = Instant::now();
                TcpStream::connect_timeout(&t, timeout)
                    .ok()
                    .map(|_| u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX))
            })
        })
        .collect();
    let mut ok: Vec<u32> = handles
        .into_iter()
        .filter_map(|h| h.join().ok().flatten())
        .collect();
    if ok.is_empty() {
        return None;
    }
    ok.sort_unstable();
    Some(ok[ok.len() / 2])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn measures_a_listening_port_and_ignores_a_closed_one() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let open = l.local_addr().unwrap();
        let closed = {
            let t = TcpListener::bind("127.0.0.1:0").unwrap();
            t.local_addr().unwrap()
        }; // listener dropped: port is closed
        let ms = median_connect_ms(&[open, closed], Duration::from_millis(500));
        assert!(ms.is_some_and(|m| m < 500));
        assert_eq!(
            median_connect_ms(&[closed], Duration::from_millis(200)),
            None
        );
        assert_eq!(median_connect_ms(&[], Duration::from_millis(200)), None);
    }
}
