//! Apple runs two push services, and each refuses the other's tokens. Both are
//! played here by local servers.

use std::sync::{Arc, Mutex};

use axum::{extract::Path, http::HeaderMap, http::StatusCode, routing::post, Router};
use p256::{ecdsa::SigningKey, pkcs8::EncodePrivateKey};
use push_relay::apns::{ApnsOutcome, ApnsSender, RealApnsSender};

const TOKEN: &str = "6666666666666666666666666666666666666666666666666666666666666666";

type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// Answers with `status` and `reason`; records topic and push type.
async fn apple(status: u16, reason: &'static str) -> (String, Seen) {
    let seen: Seen = Default::default();
    let log = seen.clone();
    let app = Router::new().route(
        "/3/device/:token",
        post(move |Path(token): Path<String>, headers: HeaderMap| async move {
            assert_eq!(token, TOKEN);
            let h = |n: &str| headers[n].to_str().unwrap().to_string();
            log.lock().unwrap().push((h("apns-topic"), h("apns-push-type")));
            let body = if reason.is_empty() { String::new() } else { format!(r#"{{"reason":"{reason}"}}"#) };
            (StatusCode::from_u16(status).unwrap(), body)
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, seen)
}

fn sender(production: &str, sandbox: &str) -> RealApnsSender {
    let der = SigningKey::random(&mut rand::rngs::OsRng).to_pkcs8_der().unwrap();
    RealApnsSender::from_pkcs8_der(der.as_bytes(), "K".into(), "T".into())
        .unwrap()
        .with_endpoints(production.into(), sandbox.into())
}

fn count(s: &Seen) -> usize {
    s.lock().unwrap().len()
}

/// The released app: its token fits at once, the other service hears nothing.
#[tokio::test]
async fn a_token_that_fits_is_sent_once() {
    let ((p, production), (s, sandbox)) = (apple(200, "").await, apple(400, "BadDeviceToken").await);
    assert_eq!(sender(&p, &s).send_alert(TOKEN, false).await, ApnsOutcome::Sent);
    assert_eq!((count(&production), count(&sandbox)), (1, 0));
}

/// A release build installed from a Mac names production, but its token is a
/// developer's. The notification arrives all the same, and so does a call.
#[tokio::test]
async fn a_token_of_the_other_service_still_arrives() {
    let ((p, production), (s, sandbox)) = (apple(400, "BadDeviceToken").await, apple(200, "").await);
    let apns = sender(&p, &s);
    assert_eq!(apns.send_alert(TOKEN, false).await, ApnsOutcome::Sent);
    assert_eq!(apns.send_call(TOKEN, false).await, ApnsOutcome::Sent);
    let alert = ("app.ladon.messenger".to_string(), "alert".to_string());
    let call = ("app.ladon.messenger.voip".to_string(), "voip".to_string());
    assert_eq!(*production.lock().unwrap(), vec![alert.clone(), call.clone()]);
    assert_eq!(*sandbox.lock().unwrap(), vec![alert, call], "the same push, only elsewhere");
}

/// The other way round as well.
#[tokio::test]
async fn a_released_token_named_as_a_developers_arrives() {
    let ((p, production), (s, _)) = (apple(200, "").await, apple(400, "BadDeviceToken").await);
    assert_eq!(sender(&p, &s).send_alert(TOKEN, true).await, ApnsOutcome::Sent);
    assert_eq!(count(&production), 1);
}

/// A token nobody knows is refused after one try at each; any other refusal is
/// final at once.
#[tokio::test]
async fn refusals_do_not_go_round_in_circles() {
    let ((p, production), (s, sandbox)) = (apple(400, "BadDeviceToken").await, apple(400, "BadDeviceToken").await);
    assert_eq!(sender(&p, &s).send_alert(TOKEN, false).await, ApnsOutcome::Rejected(400));
    assert_eq!((count(&production), count(&sandbox)), (1, 1));
    for (status, reason) in [(410, "Unregistered"), (400, "BadTopic"), (429, "TooManyRequests"), (403, "InvalidProviderToken")] {
        let ((p, production), (s, sandbox)) = (apple(status, reason).await, apple(200, "").await);
        assert_eq!(sender(&p, &s).send_alert(TOKEN, false).await, ApnsOutcome::Rejected(status));
        assert_eq!((count(&production), count(&sandbox)), (1, 0), "{reason}");
    }
}
