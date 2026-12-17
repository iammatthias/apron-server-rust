//! The frames of a webhook call's 2xx answer, run as the bot, and the error
//! call that reports what failed (§4.9.4), from apron-server-cloudflare's
//! test/webhook.integration.test.ts ("webhook calls", "kill switch").

use std::sync::mpsc::{channel, Sender};
use std::sync::Mutex;

use rust_stdlib::time;

use super::helpers::*;
use super::webhook_calls_test::{mention, setup, setup_with, Setup};
use super::webhook_receiver::*;
use crate::obj;
use crate::server::protocol::*;
use crate::server::webhooks::HookState;

pub(super) fn line(id: &str, method: &str, params: Object) -> String {
    String::from_utf8(
        encode_json(&obj! {"id" => id, "method" => method, "params" => params}).unwrap(),
    )
    .unwrap()
}

pub(super) fn post_line(id: &str, text: &str) -> String {
    line(
        id,
        "message",
        obj! {"room_id" => "general", "body" => obj! {"text" => text}},
    )
}

/// The answer to a call to message_id: a reply and a reaction.
pub(super) fn answer(message_id: &str) -> Vec<String> {
    vec![
        line(
            &format!("answer-{message_id}"),
            "message",
            obj! {"room_id" => "general", "reply_to" => obj! {"message_id" => message_id}, "body" => obj! {"text" => "Sunny, 21°C"}},
        ),
        line(
            &format!("react-{message_id}"),
            "reactions",
            obj! {"room_id" => "general", "message_id" => message_id, "emojis" => vec!["👀".to_owned()]},
        ),
    ]
}

pub(super) fn posts_of(s: &Setup) -> usize {
    let st = s.server.app.lock();
    st.messages.values().filter(|m| m.owner == s.bot_id).count()
}

pub(super) fn error_calls(s: &Setup) -> Vec<Hit> {
    let path = &s.url[s.receiver.url.len()..];
    s.receiver
        .hits()
        .into_iter()
        .filter(|h| h.path == path && h.params().contains_key("errors"))
        .collect()
}

/// Runs lines as the answer to a call that carried `records` records.
pub(super) fn run(s: &Setup, lines: &[String], records: usize) {
    let hook = s
        .server
        .app
        .lock()
        .hooks
        .by_endpoint(&s.endpoint_id)
        .unwrap()
        .1
        .clone();
    let expires = time::now().unix_milli() + 60_000;
    s.server
        .app
        .run_webhook_frames(&hook, lines.join("\n").as_bytes(), expires, &[], records);
}

fn denied(id: &str, message: &str) -> Json {
    obj! {"id" => id, "error" => obj! {"code" => CODE_DENIED, "message" => message}}.into()
}

fn fault(code: i64, message: &str) -> Json {
    obj! {"error" => obj! {"code" => code, "message" => message}}.into()
}

#[test]
fn runs_the_request_frames_a_2xx_answer_holds_as_the_bot_deduplicated_at_most_40_and_reports_what_failed(
) {
    let mut s = setup("/answer", Object::new());
    // Frames count whatever the Content-Type, and empty lines (CRLF, a
    // trailing newline) are skipped (§1, §4.9.4). An error call's 500 is
    // ignored.
    s.receiver.respond(Box::new(|hit| {
        if hit.params().contains_key("errors") {
            return (500, Vec::new(), b"ignored".to_vec());
        }
        let message_id = hit.params()["messages"].as_list()[0].as_object().unwrap()["message_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let body = format!("\n{}\r\n\r\n", answer(&message_id).join("\r\n\n"));
        (
            200,
            vec![("Content-Type".into(), "text/plain".into())],
            body.into_bytes(),
        )
    }));
    let bot_id = s.bot_id.clone();
    let message_id = mention(&mut s.owner, &bot_id, "weather?");
    s.wait_calls(1);
    wait_for(|| {
        let st = s.server.app.lock();
        st.messages
            .get(&message_id)
            .is_some_and(|m| m.reactions.contains_key(&bot_id))
    });
    assert_eq!(posts_of(&s), 1);
    {
        let st = s.server.app.lock();
        let reply = st.messages.values().find(|m| m.owner == bot_id).unwrap();
        assert_eq!(reply.room_id, "general");
    }
    // Every frame worked: no error call, and the call's success stands.
    assert!(error_calls(&s).is_empty());
    assert_eq!(s.state(), ("on".into(), None));

    // The same frames again (a retried call) post nothing twice: the ids
    // deduplicate them (§1.2).
    run(&s, &answer(&message_id), 1);
    assert_eq!(posts_of(&s), 1);

    // A frame the token may not send fails; past 40 frames each request is
    // refused. Both are reported in an error call right after.
    let mut lines = vec![line(
        "set",
        "room_set",
        obj! {"room_id" => "general", "title" => "Hijacked"},
    )];
    lines.extend((0..45).map(|i| post_line(&format!("many-{i}"), &format!("line {i}"))));
    run(&s, &lines, 0);
    assert_eq!(posts_of(&s), 1 + 39);
    wait_for(|| error_calls(&s).len() == 1);
    let error_call = &error_calls(&s)[0];
    let params = error_call.params();
    let keys: Vec<&String> = params.keys().collect();
    assert_eq!(keys, ["errors", "server", "you"]);
    assert_eq!(
        params["you"].as_object().unwrap()["user_id"],
        Json::from(bot_id.as_str())
    );
    let mut want = vec![denied("set", "room_set: not allowed with a webhook token")];
    want.extend((39..45).map(|i| {
        denied(
            &format!("many-{i}"),
            "message: past the 40 frames that a response to this call may run",
        )
    }));
    assert_eq!(params["errors"].as_list(), want.as_slice());
    // Signed as any call, with its own webhook-id.
    let id = error_call.header("webhook-id");
    assert!(id.starts_with("msg_"), "{id}");
    assert_ne!(id, s.calls()[0].header("webhook-id"));
    assert!(error_call.signed_for(&s.endpoint_id));
    // Not retried, and a frame's failure is no delivery's.
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(error_calls(&s).len(), 1);
    assert_eq!(s.state(), ("on".into(), None));

    // Notifications run too: typing reaches the room; one the token does
    // not allow gets no error.
    s.owner.drain();
    run(
        &s,
        &[
            String::from_utf8(encode_json(&obj! {"method" => "activity", "params" => obj! {"room_id" => "general", "typing" => 5i64}}).unwrap()).unwrap(),
            String::from_utf8(encode_json(&obj! {"method" => "activity", "params" => obj! {"room_id" => "elsewhere", "typing" => 5i64}}).unwrap()).unwrap(),
        ],
        0,
    );
    let typing = s
        .owner
        .drain()
        .into_iter()
        .find(|f| f.get("method") == Some(&Json::from("activity")))
        .expect("typing");
    let typing = typing["params"].as_object().unwrap();
    assert_eq!(typing["room_id"], Json::from("general"));
    assert_eq!(
        typing["from"].as_object().unwrap()["user_id"],
        Json::from(bot_id.as_str())
    );
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(error_calls(&s).len(), 1);

    // An error call moves no since: the next call's is the last call's
    // last_log_id.
    mention(&mut s.owner, &bot_id, "again");
    let calls = s.wait_calls(2);
    assert_eq!(calls[1].params()["since"], calls[0].params()["last_log_id"]);
}

/// A line nested past what a recursive decoder's stack holds is reported
/// in the error call like any line that is not a frame, and the lines after
/// it run: it used to abort the process on the webhook's thread.
#[test]
fn reports_a_line_nested_too_deep_to_decode_and_runs_the_next() {
    let s = setup_with("/deep", Object::new(), |config| {
        config.frame.max_bytes = 32 * 1024;
    });
    let arrays = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
    let lines = vec![
        arrays(12_000),
        format!(
            r#"{{"method":"message","id":"deep","params":{{"x":{}}}}}"#,
            arrays(12_000)
        ),
        post_line("after", "after the deep lines"),
    ];
    run(&s, &lines, 1);
    assert_eq!(posts_of(&s), 1);
    wait_for(|| error_calls(&s).len() == 1);
    assert_eq!(
        error_calls(&s)[0].params()["errors"].as_list().to_vec(),
        [
            fault(CODE_INVALID_REQUEST, "Invalid request"),
            fault(CODE_TOO_LARGE, "JSON structure is too large"),
        ]
    );
}

#[test]
fn runs_two_frames_for_each_message_a_call_carries_and_reports_lines_that_are_not_frames_without_an_id(
) {
    let s = setup_with("/lines", Object::new(), |config| {
        config.frame.max_bytes = 32 * 1024;
    });
    let mut lines = vec![
        "not json".to_owned(),
        "[1]".to_owned(),
        r#"{"id":"no-method"}"#.to_owned(),
        // A request that fails gets the message any connection would get.
        line(
            "empty",
            "message",
            obj! {"room_id" => "general", "body" => obj! {"text" => ""}},
        ),
    ];
    lines.extend((0..52).map(|i| post_line(&format!("pair-{i}"), &format!("pair {i}"))));
    // A call of 25 records runs 50 frames (§4.9.4: at least two for each).
    run(&s, &lines, 25);
    assert_eq!(posts_of(&s), 49);
    wait_for(|| error_calls(&s).len() == 1);
    let errors = error_calls(&s)[0].params()["errors"].as_list().to_vec();
    assert_eq!(
        errors[..3],
        [
            fault(CODE_PARSE_ERROR, "Parse error"),
            fault(CODE_INVALID_REQUEST, "Invalid request"),
            fault(CODE_INVALID_REQUEST, "Invalid request"),
        ]
    );
    let empty = errors[3].as_object().unwrap();
    assert_eq!(empty["id"], Json::from("empty"));
    let message = empty["error"].as_object().unwrap()["message"]
        .as_str()
        .unwrap();
    assert!(!message.contains("webhook"), "{message}");
    assert_eq!(
        errors[4..],
        (49..52)
            .map(|i| denied(
                &format!("pair-{i}"),
                "message: past the 50 frames that a response to this call may run"
            ))
            .collect::<Vec<_>>()
    );

    // A frame past the frame size closes the connection the answer runs
    // on, as it would a socket: the requests after it are refused.
    run(
        &s,
        &[
            post_line("huge", &"x".repeat(40_000)),
            post_line("after-post", "too late"),
            line("after-read", "history", obj! {"room_id" => "general"}),
        ],
        0,
    );
    wait_for(|| error_calls(&s).len() == 2);
    assert_eq!(
        error_calls(&s)[1].params()["errors"].as_list(),
        [
            fault(CODE_TOO_LARGE, "Frame exceeds the maximum size"),
            denied(
                "after-post",
                "message: not run, as the connection the response ran on closed"
            ),
            denied(
                "after-read",
                "history: not run, as the connection the response ran on closed"
            ),
        ]
    );
    assert_eq!(posts_of(&s), 49);
}

/// A response that waits for each release, and answers with its status
/// and body.
pub(super) fn held_answer() -> (Respond, Sender<(u16, String)>) {
    let (tx, rx) = channel::<(u16, String)>();
    let rx = Mutex::new(rx);
    (
        Box::new(move |_| {
            let (status, body) = rx.lock().unwrap().recv().unwrap_or((202, String::new()));
            (status, Vec::new(), body.into_bytes())
        }),
        tx,
    )
}

#[test]
fn keeps_a_pause_that_lands_while_a_call_is_out_its_failure_success_and_frames_change_nothing() {
    let mut s = setup_with("/kill", Object::new(), |config| {
        // No retries: an answer that fails is given up at once.
        config.webhook_retry_delays = Vec::new();
    });
    let (respond, release) = held_answer();
    s.receiver.respond(respond);
    let bot_id = s.bot_id.clone();
    let set_state = |s: &Setup, state: HookState| {
        s.server
            .app
            .lock()
            .update_webhook_locked(&s.endpoint_id, &[], |h| {
                h.state = state;
                h.reason = None;
                h.failures = 0;
            });
    };
    // A 503 that comes back after the pause: no failure counted.
    mention(&mut s.owner, &bot_id, "one");
    s.wait_calls(1);
    set_state(&s, HookState::Paused);
    release.send((503, String::new())).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!((s.state(), s.failures()), (("paused".into(), None), 0));

    // A 2xx that comes back after the pause: not `on`, and its frames do
    // not run.
    set_state(&s, HookState::On);
    mention(&mut s.owner, &bot_id, "two");
    s.wait_calls(2);
    set_state(&s, HookState::Paused);
    release
        .send((200, post_line("late", "after the pause")))
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(s.state().0, "paused");
    assert_eq!(posts_of(&s), 0);
    assert!(error_calls(&s).is_empty());
}

#[test]
fn runs_none_of_an_answers_frames_once_the_webhook_is_no_longer_called_and_sends_no_error_call() {
    let s = setup("/stopped-frames", Object::new());
    s.server
        .app
        .lock()
        .update_webhook_locked(&s.endpoint_id, &[], |h| {
            h.state = HookState::Paused;
        });
    run(
        &s,
        &[
            post_line("first", "first"),
            line("set", "room_set", obj! {"room_id" => "general"}),
        ],
        1,
    );
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(posts_of(&s), 0);
    assert!(error_calls(&s).is_empty());
}
