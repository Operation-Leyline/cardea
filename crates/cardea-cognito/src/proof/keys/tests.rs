//! The cache policy, over a scripted provider and a clock the test moves.

use std::{
    io,
    sync::{
        Mutex as SyncMutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use tokio::sync::Notify;

use super::*;

/// Serves whichever kids it is told to, and counts how often it is asked.
struct Scripted {
    kids: SyncMutex<Vec<&'static str>>,
    fetches: AtomicUsize,
}

#[async_trait]
impl KeyFetcher for Scripted {
    async fn fetch(&self, _url: &str) -> Result<Vec<u8>, KeyFetchError> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let keys: Vec<serde_json::Value> = self
            .kids
            .lock()
            .unwrap()
            .iter()
            // Any valid modulus and exponent will do: the cache never
            // verifies a signature.
            .map(|kid| serde_json::json!({"kid": kid, "kty": "RSA", "n": "AQAB", "e": "AQAB"}))
            .collect();
        Ok(serde_json::json!({ "keys": keys }).to_string().into_bytes())
    }
}

/// A cache over a scripted provider, with a clock the test moves by hand.
fn scripted(kids: &[&'static str]) -> (Arc<Scripted>, Keys, Arc<SyncMutex<Instant>>) {
    let fetcher = Arc::new(Scripted {
        kids: SyncMutex::new(kids.to_vec()),
        fetches: AtomicUsize::new(0),
    });
    let now = Arc::new(SyncMutex::new(Instant::now()));
    let clock = Arc::clone(&now);
    let mut keys = Keys::new("https://issuer.test/jwks", fetcher.clone());
    keys.clock = Arc::new(move || *clock.lock().unwrap());
    (fetcher, keys, now)
}

fn advance(now: &SyncMutex<Instant>, by: Duration) {
    *now.lock().unwrap() += by;
}

fn fetches(fetcher: &Scripted) -> usize {
    fetcher.fetches.load(Ordering::SeqCst)
}

#[tokio::test]
async fn a_known_kid_is_served_from_one_fetch() {
    let (fetcher, keys, _) = scripted(&["a"]);
    assert!(keys.key("a").await.unwrap().is_some());
    assert!(keys.key("a").await.unwrap().is_some());
    assert_eq!(fetches(&fetcher), 1);
}

/// The rotation case: a token signed by a key the cache has never seen makes
/// the cache look again once the backoff has passed.
#[tokio::test]
async fn an_unknown_kid_refetches_after_the_backoff() {
    let (fetcher, keys, now) = scripted(&["a"]);
    assert!(keys.key("a").await.unwrap().is_some());
    *fetcher.kids.lock().unwrap() = vec!["a", "b"];

    advance(&now, UNKNOWN_KID_BACKOFF);
    assert!(keys.key("b").await.unwrap().is_some());
    assert_eq!(fetches(&fetcher), 2);
}

/// The flood case: unknown kids inside the backoff are answered from the
/// cache, not with another request.
#[tokio::test]
async fn a_second_unknown_kid_inside_the_backoff_does_not_refetch() {
    let (fetcher, keys, now) = scripted(&["a"]);
    assert!(keys.key("a").await.unwrap().is_some());
    *fetcher.kids.lock().unwrap() = vec!["a", "b"];

    advance(&now, UNKNOWN_KID_BACKOFF - Duration::from_secs(1));
    assert!(keys.key("b").await.unwrap().is_none());
    assert!(keys.key("c").await.unwrap().is_none());
    assert!(keys.key("a").await.unwrap().is_some());
    assert_eq!(fetches(&fetcher), 1);
}

#[tokio::test]
async fn a_known_kid_is_refetched_after_the_lifetime() {
    let (fetcher, keys, now) = scripted(&["a"]);
    assert!(keys.key("a").await.unwrap().is_some());
    advance(&now, TTL);
    assert!(keys.key("a").await.unwrap().is_some());
    assert_eq!(fetches(&fetcher), 2);
}

/// Serves a selected key or fails the fetch. A request may be held.
#[derive(Default)]
struct Flaky {
    kid: SyncMutex<Option<&'static str>>,
    hold: AtomicBool,
    held: Notify,
    release: Notify,
    fetches: AtomicUsize,
}

#[async_trait]
impl KeyFetcher for Flaky {
    async fn fetch(&self, _url: &str) -> Result<Vec<u8>, KeyFetchError> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        if self.hold.load(Ordering::SeqCst) {
            self.held.notify_one();
            self.release.notified().await;
        }
        let kid = self.kid.lock().unwrap().ok_or_else(|| {
            KeyFetchError::Fetch(Box::new(io::Error::from(io::ErrorKind::ConnectionRefused)))
        })?;
        let key = serde_json::json!({"kid": kid, "kty": "RSA", "n": "AQAB", "e": "AQAB"});
        Ok(serde_json::json!({"keys": [key]}).to_string().into_bytes())
    }
}

fn flaky() -> (Arc<Flaky>, Arc<Keys>, Arc<SyncMutex<Instant>>) {
    let fetcher = Arc::new(Flaky {
        kid: SyncMutex::new(Some("a")),
        ..Flaky::default()
    });
    let now = Arc::new(SyncMutex::new(Instant::now()));
    let clock = Arc::clone(&now);
    let mut keys = Keys::new("https://issuer.test/jwks", fetcher.clone());
    keys.clock = Arc::new(move || *clock.lock().unwrap());
    (fetcher, Arc::new(keys), now)
}

#[tokio::test]
async fn an_outage_with_no_set_is_not_fetched_again_at_once() {
    let (fetcher, keys, now) = flaky();
    *fetcher.kid.lock().unwrap() = None;
    assert!(matches!(keys.key("a").await, Err(KeyFetchError::Fetch(_))));
    for kid in ["a", "b"] {
        assert!(matches!(
            keys.key(kid).await,
            Err(KeyFetchError::RecentlyFailed)
        ));
    }
    assert_eq!(fetcher.fetches.load(Ordering::SeqCst), 1);

    *fetcher.kid.lock().unwrap() = Some("a");
    advance(&now, FAILURE_BACKOFF);
    assert!(keys.key("a").await.unwrap().is_some());
    assert_eq!(fetcher.fetches.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_failed_early_refresh_keeps_the_fresh_key_and_throttles_misses() {
    let (fetcher, keys, now) = flaky();
    assert!(keys.key("a").await.unwrap().is_some());
    *fetcher.kid.lock().unwrap() = None;
    advance(&now, UNKNOWN_KID_BACKOFF);
    assert!(matches!(
        keys.key("made-up").await,
        Err(KeyFetchError::Fetch(_))
    ));
    advance(&now, UNKNOWN_KID_BACKOFF - Duration::from_secs(1));
    assert!(matches!(
        keys.key("another").await,
        Err(KeyFetchError::RecentlyFailed)
    ));
    assert!(keys.key("a").await.unwrap().is_some());
    assert_eq!(fetcher.fetches.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_known_key_is_served_when_the_post_ttl_refresh_fails() {
    let (fetcher, keys, now) = flaky();
    assert!(keys.key("a").await.unwrap().is_some());
    *fetcher.kid.lock().unwrap() = None;
    advance(&now, TTL);

    assert!(keys.key("a").await.unwrap().is_some());
    assert_eq!(fetcher.fetches.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_failed_post_ttl_refresh_throttles_retries_for_all_kids() {
    let (fetcher, keys, now) = flaky();
    assert!(keys.key("a").await.unwrap().is_some());
    *fetcher.kid.lock().unwrap() = None;
    advance(&now, TTL);

    assert!(matches!(
        keys.key("missing").await,
        Err(KeyFetchError::Fetch(_))
    ));
    assert!(keys.key("a").await.unwrap().is_some());
    assert!(matches!(
        keys.key("another").await,
        Err(KeyFetchError::RecentlyFailed)
    ));
    assert_eq!(fetcher.fetches.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_rotated_kid_is_served_once_an_issuer_recovers_after_backoff() {
    let (fetcher, keys, now) = flaky();
    assert!(keys.key("a").await.unwrap().is_some());
    *fetcher.kid.lock().unwrap() = None;
    advance(&now, TTL);
    assert!(keys.key("a").await.unwrap().is_some());
    *fetcher.kid.lock().unwrap() = Some("rotated");

    advance(&now, FAILURE_BACKOFF);
    assert!(keys.key("rotated").await.unwrap().is_some());
    assert!(keys.key("a").await.unwrap().is_none());
    assert_eq!(fetcher.fetches.load(Ordering::SeqCst), 3);
}

/// The 15-minute grace ends even if failures have repeatedly held the key.
#[tokio::test]
async fn a_post_ttl_key_is_refused_once_its_stale_grace_ends() {
    let (fetcher, keys, now) = flaky();
    assert!(keys.key("a").await.unwrap().is_some());
    *fetcher.kid.lock().unwrap() = None;
    let grace = Duration::from_secs(15 * 60);
    advance(&now, TTL);
    assert!(keys.key("a").await.unwrap().is_some());
    advance(&now, grace - Duration::from_secs(1));
    assert!(keys.key("a").await.unwrap().is_some());

    advance(&now, Duration::from_secs(1));
    assert!(matches!(
        keys.key("a").await,
        Err(KeyFetchError::RecentlyFailed)
    ));
    assert_eq!(fetcher.fetches.load(Ordering::SeqCst), 3);

    advance(&now, FAILURE_BACKOFF);
    assert!(matches!(keys.key("a").await, Err(KeyFetchError::Fetch(_))));
    assert_eq!(fetcher.fetches.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn a_known_key_is_answered_while_a_fetch_is_under_way() {
    let (fetcher, keys, now) = flaky();
    assert!(keys.key("a").await.unwrap().is_some());
    fetcher.hold.store(true, Ordering::SeqCst);
    advance(&now, UNKNOWN_KID_BACKOFF);
    let slow = {
        let keys = Arc::clone(&keys);
        tokio::spawn(async move { keys.key("b").await.map(|key| key.is_some()) })
    };
    fetcher.held.notified().await;

    let known = tokio::time::timeout(Duration::from_secs(10), keys.key("a")).await;
    assert!(known.expect("not held up").unwrap().is_some());

    fetcher.release.notify_one();
    assert!(!slow.await.unwrap().unwrap());
}

#[tokio::test]
async fn keys_are_only_fetched_over_https() {
    let fetcher = HttpKeyFetcher::new().unwrap();
    // Refused before anything is sent.
    assert!(matches!(
        fetcher.fetch("http://127.0.0.1:1/keys").await,
        Err(KeyFetchError::Fetch(_))
    ));
}

#[tokio::test]
async fn an_oversized_or_malformed_set_is_an_error_not_a_key() {
    struct Body(Vec<u8>);
    #[async_trait]
    impl KeyFetcher for Body {
        async fn fetch(&self, _: &str) -> Result<Vec<u8>, KeyFetchError> {
            Ok(self.0.clone())
        }
    }
    let read = |body: Vec<u8>| async {
        Keys::new("https://issuer.test/jwks", Arc::new(Body(body)))
            .key("a")
            .await
    };
    assert!(matches!(
        read(vec![b'{'; MAX_BYTES + 1]).await,
        Err(KeyFetchError::TooLarge)
    ));
    assert!(matches!(
        read(b"not json".to_vec()).await,
        Err(KeyFetchError::Malformed(_))
    ));
}
