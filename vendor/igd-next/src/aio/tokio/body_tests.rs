//! Regression tests for HTTP response body collection.

use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use futures::stream;
use http::{HeaderMap, HeaderValue};
use http_body_util::{Full, StreamBody};
use hyper::body::Frame;

use super::{read_body, MAX_RESPONSE_BYTES};

struct ChunkOwner {
    buffer: Box<[u8; 8192]>,
    active: Arc<AtomicUsize>,
    dropped: Arc<AtomicUsize>,
}

impl AsRef<[u8]> for ChunkOwner {
    fn as_ref(&self) -> &[u8] {
        &self.buffer[..1]
    }
}

impl Drop for ChunkOwner {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn read_body_releases_each_chunk_owner_before_reading_the_next() {
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let dropped = Arc::new(AtomicUsize::new(0));
    // Create owners only when the body is polled, so retained chunks determine the peak.
    let chunks = (0u8..32).map({
        let active = active.clone();
        let peak = peak.clone();
        let dropped = dropped.clone();
        move |value| {
            let owner = ChunkOwner {
                buffer: Box::new([value; 8192]),
                active: active.clone(),
                dropped: dropped.clone(),
            };
            let live = active.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(live, Ordering::SeqCst);
            Ok::<_, Infallible>(Frame::data(Bytes::from_owner(owner)))
        }
    });
    let body = StreamBody::new(stream::iter(chunks));

    let output = read_body(body).await.unwrap();
    assert_eq!(output, (0u8..32).collect::<Vec<_>>());
    assert_eq!(active.load(Ordering::SeqCst), 0, "all chunk owners must be released");
    assert_eq!(dropped.load(Ordering::SeqCst), 32, "every chunk owner must be dropped");
    let peak = peak.load(Ordering::SeqCst);
    assert!(
        peak <= 1,
        "chunk owners must not accumulate while reading: peak = {peak}"
    );
}

#[tokio::test]
async fn read_body_accepts_the_limit_and_rejects_one_more_byte() {
    let body = Full::new(Bytes::from(vec![b'x'; MAX_RESPONSE_BYTES]));
    assert_eq!(read_body(body).await.unwrap(), vec![b'x'; MAX_RESPONSE_BYTES]);

    let body = StreamBody::new(stream::iter([
        Ok::<_, Infallible>(Frame::data(Bytes::from(vec![b'x'; MAX_RESPONSE_BYTES]))),
        Ok(Frame::data(Bytes::from_static(b"x"))),
    ]));
    let error = read_body(body).await.unwrap_err();
    assert!(error.is::<http_body_util::LengthLimitError>());
    assert_eq!(error.to_string(), "length limit exceeded");
}

#[tokio::test]
async fn read_body_ignores_trailers_and_preserves_stream_errors() {
    let mut trailers = HeaderMap::new();
    trailers.insert("x-body-trailer", HeaderValue::from_static("not body data"));
    let body = StreamBody::new(stream::iter([
        Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"body"))),
        Ok(Frame::trailers(trailers)),
    ]));
    assert_eq!(read_body(body).await.unwrap(), b"body");

    // Reaching the length limit must not hide a later stream error.
    for data in [
        Bytes::from_static(b"before error"),
        Bytes::from(vec![b'x'; MAX_RESPONSE_BYTES]),
    ] {
        let body = StreamBody::new(stream::iter([
            Ok(Frame::data(data)),
            Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "body stream failed",
            )),
        ]));
        let error = read_body(body).await.unwrap_err();
        let original = error
            .downcast_ref::<std::io::Error>()
            .expect("the original stream error must be preserved");
        assert_eq!(original.kind(), std::io::ErrorKind::ConnectionReset);
        assert_eq!(original.to_string(), "body stream failed");
    }
}
