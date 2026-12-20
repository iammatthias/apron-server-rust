//! persist_test.go, test by test.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::helpers::*;
use crate::obj;
use rust_stdlib::encoding::json::v2 as json;
use rust_stdlib::time;

use super::webauthn_test::*;
use crate::server::config::Config;
use crate::server::persist::{DirtySet, StoredUser, ENTRY_META};
use crate::server::protocol::*;
use crate::server::State;
use crate::store::{self, Entry, Store};

/// Starts a passkey-enabled server on a store.
pub(super) fn start_with_store(s: Arc<dyn Store>, upload_dir: &str) -> TestServer {
    start_with(s, upload_dir, |_| {})
}

/// `start_with_store` with `configure` applied to the configuration.
pub(super) fn start_with(
    s: Arc<dyn Store>,
    upload_dir: &str,
    configure: impl FnOnce(&mut Config),
) -> TestServer {
    let mut config = default_config();
    config.web_authn = Some(test_web_authn());
    config.store = Some(s);
    config.upload_dir = upload_dir.to_owned();
    configure(&mut config);
    new_test_server(config)
}

impl State {
    /// Renders the whole state as the entries a store holding it would have,
    /// for checking that every change reaches the store (Go's `dumpLocked`).
    pub fn dump_locked(&self) -> Vec<Entry> {
        let mut records: BTreeSet<i64> = self.records.keys().copied().collect();
        for r in self.rooms.values() {
            records.extend(r.log.iter().copied());
        }
        // Every field, so a new kind is dumped too.
        let all = DirtySet {
            records,
            rooms: self.rooms.keys().cloned().collect(),
            messages: self.messages.keys().cloned().collect(),
            users: self.users.keys().cloned().collect(),
            sessions: self.sessions.keys().copied().collect(),
            devices: self.devices.keys().copied().collect(),
            bots: self.bots.keys().copied().collect(),
            invites: self.invites.keys().copied().collect(),
            embeds: self.embeds.keys().cloned().collect(),
            pushes: self
                .pushes
                .keys()
                .chain(self.hooks.map.keys())
                .chain(self.parked_pushes.keys())
                .cloned()
                .collect(),
            dedup: self
                .users
                .values()
                .filter(|u| u.persists())
                .flat_map(|u| {
                    u.dedup
                        .iter()
                        .filter(|(_, e)| e.result().is_some())
                        .map(|(id, _)| (u.id.clone(), id.clone()))
                })
                .collect(),
            sign_ins: {
                use crate::server::sign_ins::SignInKind;
                let s = &self.sign_ins;
                let codes = s.codes.keys().map(|k| (SignInKind::Code, *k));
                let ceremonies = s.ceremonies.keys().map(|k| (SignInKind::Ceremony, *k));
                let requests = s.requests.keys().map(|k| (SignInKind::Request, *k));
                codes.chain(ceremonies).chain(requests).collect()
            },
            changes: self.changes.keys().cloned().collect(),
            used_ids: self.used_ids.iter().cloned().collect(),
            vapid: self.vapid_stored,
            webhook_key: self.hooks.keys_stored,
            server: self.server_meta != Default::default(),
            emoji: self.stored_emoji() != Default::default(),
        };
        let mut entries = self.entries_for(&all);
        entries.push(Entry::put(
            ENTRY_META,
            "counters",
            encode_json(&self.meta_locked()).unwrap(),
        ));
        entries
    }
}

fn load(s: &dyn Store) -> BTreeMap<String, String> {
    let mut got = BTreeMap::new();
    s.load(&mut |e| {
        got.insert(
            format!("{}/{}", e.kind, e.id),
            String::from_utf8(e.value.unwrap_or_default()).unwrap(),
        );
        Ok(())
    })
    .unwrap();
    got
}

#[test]
fn test_state_survives_restart() {
    type Opener = Box<dyn Fn() -> Arc<dyn Store>>;
    let dir = TempDir::new("apron-persist-");
    let path = format!("{dir}/aprond.db");
    let memory: Arc<dyn Store> = Arc::new(store::Memory::new());
    let openers: Vec<(&str, Opener)> = vec![
        ("memory", Box::new(move || memory.clone())),
        (
            "sqlite",
            Box::new(move || Arc::new(store::SQLite::open(&path).unwrap())),
        ),
    ];
    for (name, open) in openers {
        let upload_dir = format!("{dir}/uploads-{name}");
        let mut server = start_with_store(open(), &upload_dir);
        let (mut owner, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
        let registered = register_test_passkey(&mut owner, &mut new_test_authenticator());
        let owner_id = you_of(&registered)["user_id"].as_str().unwrap().to_owned();
        let token = registered["token"].as_str().unwrap().to_owned();
        let mut guest = dial_test_client(&server);
        owner.drain();

        let (hello, _) = save(
            &mut owner,
            "hello",
            obj! {"body" => obj! {"text" => "Hello <world> & all"}},
        );
        guest.drain();
        react(&mut guest, "react", &hello, &["👍"]);
        owner.drain();
        let (gone, _) = save(
            &mut owner,
            "gone",
            obj! {"body" => obj! {"text" => "Secret first line\nmore"}},
        );
        guest.drain();
        let (thread, _) = save_room(
            &mut owner,
            "thread",
            obj! {"parent_room_id" => "general", "description" => "Hello thread"},
        );
        let (ops, _) = save_room(
            &mut owner,
            "ops",
            obj! {"title" => "Ops", "private" => true},
        );
        owner.request(
            "message",
            "delete",
            obj! {"room_id" => "general", "message_id" => gone.as_str(), "deleted" => true},
        );
        let attached = post_embeds(
            &mut owner,
            "attach",
            obj! {"room_id" => ops.as_str(), "body" => obj! {"text" => "file", "embeds" => vec![Json::from(obj! {"kind" => "upload", "title" => "dots.png"})]}},
        );
        let write_url = attached["embeds"].as_list()[0].as_object().unwrap()["write_url"]
            .as_str()
            .unwrap()
            .to_owned();
        let image = test_png();
        assert_eq!(
            http_do("PUT", &write_url, Some(&image), "image/png").0,
            201,
            "{name}: upload"
        );
        let file_url = embeds_of(&owner.notification("message")).remove(0)["url"]
            .as_str()
            .unwrap()
            .to_owned();
        let file_path = file_url
            .strip_prefix(server.http.url.as_str())
            .unwrap()
            .to_owned();
        owner.drain();
        guest.drain();

        // The guest leaves first, so that shutdown changes nothing more.
        let guest_id = guest.user_id.clone();
        drop(guest);
        expect_membership(&owner, "general", &guest_id, false);
        owner.expect_quiet();
        // Every change reached the store: after shutdown it holds exactly
        // the state the server had.
        let want: BTreeMap<String, String> = server
            .app
            .lock()
            .dump_locked()
            .into_iter()
            .map(|e| {
                (
                    format!("{}/{}", e.kind, e.id),
                    String::from_utf8(e.value.unwrap()).unwrap(),
                )
            })
            .collect();

        let mut before: BTreeMap<String, Object> = BTreeMap::new();
        for room in ["general", thread.as_str(), ops.as_str()] {
            before.insert(
                room.to_owned(),
                history_page(&mut owner, room, obj! {"limit" => Json::from(1000i64)}),
            );
        }
        let stopping = time::now().unix_milli();
        server.stop();
        let reopened = open();
        let mut stored = load(reopened.as_ref());
        reopened.close().unwrap();
        // Shutdown closes the owner's connection, which shows them offline,
        // so it adds their seen and stores them as no longer shown otherwise
        // (§4.5.2).
        let key = format!("user/{owner_id}");
        let mut owner_user = StoredUser::default();
        let decoded = json::unmarshal(stored[&key].as_bytes(), &mut owner_user, &[]);
        assert!(
            decoded.is_ok() && owner_user.seen >= stopping && !owner_user.shown,
            "{name}: owner after shutdown: seen {}, shown {} ({decoded:?}), want seen at least {stopping}, not shown",
            owner_user.seen,
            owner_user.shown
        );
        owner_user.seen = 0;
        owner_user.shown = true;
        stored.insert(
            key,
            String::from_utf8(encode_json(&owner_user).unwrap()).unwrap(),
        );
        assert_eq!(
            stored, want,
            "{name}: the store after shutdown differs from the server's state"
        );

        let server = start_with_store(open(), &upload_dir);
        let (mut resumed, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
        let result = passkey_result(&passkey_call(
            &mut resumed,
            "resume",
            "token",
            "",
            obj! {"token" => token.as_str()},
        ));
        assert_eq!(
            you_of(&result)["user_id"],
            Json::from(owner_id.as_str()),
            "{name}: resumed as {:?}",
            result.get("you")
        );
        for (room, page) in &before {
            let after = history_page(&mut resumed, room, obj! {"limit" => Json::from(1000i64)});
            for key in ["rooms", "messages", "reactions"] {
                assert_eq!(
                    after.get(key),
                    page.get(key),
                    "{name}: {room} {key} after restart"
                );
            }
            if room == "general" {
                // The guest's leave is in the log.
                let memberships = records(&after, "memberships");
                let last = memberships.last().unwrap()["members"].as_list()[0]
                    .as_object()
                    .cloned()
                    .unwrap();
                assert!(
                    last["user"].as_object().unwrap()["user_id"] == Json::from(guest_id.as_str())
                        && last["joined"] == Json::from(false),
                    "{name}: guest after restart: {last:?}"
                );
            }
        }
        let listed = list_rooms(&mut resumed, obj! {"filter" => "joined"});
        let ids = room_ids(listed.get("joined"));
        assert_eq!(ids.len(), 3, "{name}: joined rooms after restart: {ids:?}");
        let (status, _, content) =
            http_do("GET", &format!("{}{file_path}", server.http.url), None, "");
        assert!(
            status == 200 && content == image,
            "{name}: upload after restart: {status}"
        );
        // Guest IDs are never reissued, across restarts too.
        let mut next = dial_test_client(&server);
        assert_ne!(next.user_id, guest_id, "{name}: guest ID reissued");
        // A private room stays private.
        next.expect_error(
            "history",
            "private",
            obj! {"room_id" => ops.as_str()},
            CODE_INVALID_PARAMS,
        );
        // A new message's log_id follows every restored record.
        resumed.drain();
        let (id, _) = save(
            &mut resumed,
            "after",
            obj! {"body" => obj! {"text" => "after"}},
        );
        assert!(
            parse_id(Some(&Json::from(id.as_str())))
                > parse_id(before["general"].get("latest_log_id")),
            "{name}: log_id {id} does not follow {:?}",
            before["general"].get("latest_log_id")
        );
    }
}

/// Restores a store written while a guest was connected and an upload was
/// pending, as after a crash: the guest is retired and the pending embed
/// leaves its message.
#[test]
fn test_restore_after_a_crash() {
    let dir = TempDir::new("apron-crash-");
    let server = start_with_store(Arc::new(store::Memory::new()), &format!("{dir}/before"));
    let mut guest = dial_test_client(&server);
    let pending = post_embeds(
        &mut guest,
        "pending",
        obj! {"room_id" => "general", "body" => obj! {"text" => "soon", "embeds" => vec![Json::from(obj! {"kind" => "upload"})]}},
    );
    let crashed = Arc::new(store::Memory::new());
    crashed.apply(&server.app.lock().dump_locked()).unwrap();

    let restored = start_with_store(crashed, &format!("{dir}/after"));
    assert!(
        !restored.app.lock().users.contains_key(&guest.user_id),
        "a guest outlived the restart"
    );
    let mut c = dial_test_client(&restored);
    let page = history_page(&mut c, "general", Object::new());
    let messages = records(&page, "messages");
    let last = messages.last().unwrap();
    assert!(
        last.get("message_id") == pending.get("message_id") && embeds_of(last).is_empty(),
        "pending upload after restart: {last:?}"
    );
    let memberships = records(&page, "memberships");
    let left = memberships
        .iter()
        .flat_map(|m| m["members"].as_list().to_vec())
        .any(|e| {
            let m = e.as_object().unwrap();
            m["user"].as_object().unwrap()["user_id"] == Json::from(guest.user_id.as_str())
                && m["joined"] == Json::from(false)
        });
    assert!(
        left,
        "no leave logged for the retired guest: {memberships:?}"
    );
    drop((c, guest, restored, server));
}

/// Roles from the configuration are granted to accounts, shown in their
/// current user objects, and never settable with `me`; a granted user_id
/// that was never used is not given to a guest. server.welcome is the
/// configured Markdown, and a summary without it.
#[test]
fn test_roles_and_welcome() {
    let kept: Arc<dyn Store> = Arc::new(store::Memory::new());
    let dir = TempDir::new("apron-roles-");
    let mut server = start_with_store(kept.clone(), &format!("{dir}/before"));
    let (mut ada, frame) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    assert!(
        frame["params"].as_object().unwrap()["welcome"]
            .as_str()
            .unwrap()
            .starts_with("Guests can "),
        "welcome without configuration: {frame:?}"
    );
    let registered = register_test_passkey(&mut ada, &mut new_test_authenticator());
    let ada_id = you_of(&registered)["user_id"].as_str().unwrap().to_owned();
    assert_eq!(
        you_of(&registered).get("roles"),
        Some(&Json::Array(vec![])),
        "an account without roles: {registered:?}"
    );
    drop(ada);
    server.stop();

    let welcome = "Chat as a guest, or **sign in** to keep your name.";
    let server = start_with(kept.clone(), &format!("{dir}/after"), |config| {
        config.welcome = welcome.into();
        config.roles = BTreeMap::from([
            ("admin".into(), vec![ada_id.clone(), "Newbie".into()]),
            ("mod".into(), vec![ada_id.clone()]),
        ]);
    });
    let (mut ada, frame) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    assert_eq!(
        frame["params"].as_object().unwrap().get("welcome"),
        Some(&Json::from(welcome)),
        "server frame: {frame:?}"
    );
    let resumed = passkey_result(&passkey_call(
        &mut ada,
        "resume",
        "token",
        "",
        obj! {"token" => registered["token"].clone()},
    ));
    let admin_moderator = Json::from(vec!["admin".to_owned(), "mod".to_owned()]);
    assert_eq!(
        you_of(&resumed).get("roles"),
        Some(&admin_moderator),
        "resumed account's roles: {resumed:?}"
    );
    expect_joined_wake(&ada);
    // `me` cannot set roles, nor clear them.
    let you = you_of(&ada.result(
        "me",
        "me",
        obj! {"roles" => Json::Array(vec![]), "name" => "Ada"},
    ));
    assert_eq!(
        you.get("roles"),
        Some(&admin_moderator),
        "me changed roles: {you:?}"
    );

    let (mut guest, _) = dial_raw(&server);
    let (_, authed) = guest.request(
        "auth",
        "auth",
        obj! {"scheme" => "guest", "user_id" => "newbie"},
    );
    guest.user_id = you_of(&authed)["user_id"].as_str().unwrap().to_owned();
    expect_joined_default(&guest, &guest.user_id);
    assert_ne!(guest.user_id, "newbie", "a guest took a granted user_id");
    let you = you_of(&guest.result(
        "me",
        "me",
        obj! {"roles" => Json::from(vec!["admin".to_owned()])},
    ));
    assert!(!you.contains_key("roles"), "me granted roles: {you:?}");
    // Roles travel in current objects, such as room_list's users, and not
    // in recorded ones.
    ada.drain();
    let listed = list_rooms(&mut guest, obj! {"room_id" => "general", "members" => true});
    let roles_of = |users: &Json| {
        users
            .as_list()
            .iter()
            .filter_map(Json::as_object)
            .find(|u| u["user_id"] == Json::from(ada_id.as_str()))
            .and_then(|u| u.get("roles").cloned())
    };
    assert_eq!(
        roles_of(&listed["users"]),
        Some(admin_moderator.clone()),
        "listed users: {:?}",
        listed["users"]
    );
    ada.user_id = ada_id.clone();
    let (_, snapshot) = save(&mut ada, "hello", obj! {"body" => obj! {"text" => "hi"}});
    guest.drain();
    assert_eq!(
        snapshot.get("from"),
        Some(&Json::from(
            obj! {"user_id" => ada_id.as_str(), "name" => "Ada"}
        )),
        "recorded sender"
    );
    // room_update joined carries them too.
    let (ops_room, _) = save_room(&mut ada, "ops", obj! {"title" => "Ops"});
    let (before, _) = guest.request(
        "room_join",
        "join-ops",
        obj! {"room_id" => ops_room.as_str()},
    );
    let joined = notification_params(&before[0], "room_update");
    assert_eq!(
        roles_of(&joined["users"]),
        Some(admin_moderator.clone()),
        "room_update joined users: {before:?}"
    );
    ada.drain();
    // An admin may remove others from any room they can see.
    let (room, _) = save_room(
        &mut guest,
        "room",
        obj! {"title" => "Mine", "parent_room_id" => "general"},
    );
    ada.drain();
    ada.result(
        "room_leave",
        "remove",
        obj! {"room_id" => room.as_str(), "user_id" => guest.user_id.as_str()},
    );
    expect_left(&guest, &room, &guest.user_id);
    guest.expect_error(
        "room_leave",
        "remove-admin",
        obj! {"room_id" => "general", "user_id" => ada_id.as_str()},
        CODE_DENIED,
    );
    drop((ada, guest));
    let mut server = server;
    server.stop();

    // The roles are the account's now: they stay with the grants gone.
    let server = start_with(kept, &format!("{dir}/later"), |_| {});
    let (mut ada, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    let resumed = passkey_result(&passkey_call(
        &mut ada,
        "resume",
        "token",
        "",
        obj! {"token" => registered["token"].clone()},
    ));
    assert_eq!(
        you_of(&resumed).get("roles"),
        Some(&admin_moderator),
        "roles after the grants went: {resumed:?}"
    );
    drop(server);
}

/// An avatar comes only from /avatar, so one stored without its upload, as
/// `me` once set from a URL, is dropped at startup.
#[test]
fn test_url_avatars_are_dropped() {
    let kept: Arc<dyn Store> = Arc::new(store::Memory::new());
    let dir = TempDir::new("apron-avatar-");
    let mut server = start_with_store(kept.clone(), &format!("{dir}/before"));
    let (mut ada, _) = dial_origin(&server, TEST_PASSKEY_ORIGIN);
    let registered = register_test_passkey(&mut ada, &mut new_test_authenticator());
    let ada_id = you_of(&registered)["user_id"].as_str().unwrap().to_owned();
    {
        let mut st = server.app.lock();
        st.users.get_mut(&ada_id).unwrap().avatar = "https://example.com/a.png".into();
        st.touch_user(&ada_id);
    }
    drop(ada);
    server.stop();
    assert!(
        load(kept.as_ref())[&format!("user/{ada_id}")].contains("example.com"),
        "the avatar was not stored"
    );

    let server = start_with_store(kept, &format!("{dir}/after"));
    assert_eq!(server.app.lock().users[&ada_id].avatar, "");
}

/// An avatar, custom emoji or server avatar write still pending when the
/// server stopped never finishes: it is dropped on restore, as a message's
/// is, rather than kept without its expiry.
#[test]
fn test_pending_image_writes_are_dropped_on_restore() {
    use super::metadata_test::{command_with, upload_embed, write_url};
    let dir = TempDir::new("apron-pending-");
    let configure = |config: &mut Config| {
        config.admin_token = super::helpers::admin_config().admin_token;
    };
    let kept: Arc<dyn Store> = Arc::new(store::Memory::new());
    let server = start_with(kept.clone(), &format!("{dir}/before"), configure);
    let mut ada = super::helpers::admin(&server);
    let mut urls = Vec::new();
    for command in ["/avatar", "/emoji add :late:", "/server avatar"] {
        let (_, started) = command_with(&mut ada, command, upload_embed());
        urls.push(write_url(&started));
    }
    let pending: Vec<String> = server.app.lock().embeds.keys().cloned().collect();
    assert_eq!(pending.len(), 3, "pending writes: {pending:?}");
    let old_url = server.http.url.clone();
    drop(ada);
    let mut server = server;
    server.stop();

    let restored = start_with(kept, &format!("{dir}/after"), configure);
    let left: Vec<String> = restored.app.lock().embeds.keys().cloned().collect();
    assert!(
        left.is_empty(),
        "pending writes kept after a restart: {left:?}"
    );
    for url in urls {
        let url = url.replace(&old_url, &restored.http.url);
        assert_eq!(
            http_do("PUT", &url, Some(&test_png()), "image/png").0,
            409,
            "{url}"
        );
    }
}

/// An accepted request's id stays deduplicated across a restart (§1.2): a
/// retry gets the original result and posts nothing again, and the same id
/// for another operation is invalid_params.
#[test]
fn test_deduplication_survives_restart() {
    use super::helpers::{token_auth, ADMIN_TOKEN};
    let dir = TempDir::new("apron-dedup-");
    let path = format!("{dir}/aprond.db");
    let upload_dir = format!("{dir}/uploads");
    let start = || {
        start_with(
            Arc::new(store::SQLite::open(&path).unwrap()),
            &upload_dir,
            |config| {
                config.admin_token =
                    Some(rust_stdlib_crypto::sha256::sum256(ADMIN_TOKEN.as_bytes()))
            },
        )
    };
    let params = obj! {"room_id" => "general", "body" => obj! {"text" => "exactly once"}};
    let mut server = start();
    let (mut admin, _) = dial_raw(&server);
    token_auth(&mut admin, ADMIN_TOKEN);
    let (_, first) = admin.request("message", "once", params.clone());
    drop(admin);
    server.stop();

    let server = start();
    let (mut admin, _) = dial_raw(&server);
    token_auth(&mut admin, ADMIN_TOKEN);
    admin.drain();
    let retry = admin.call("message", "once", params);
    assert_eq!(
        retry.get("result"),
        Some(&Json::from(first.clone())),
        "{retry:?}"
    );
    let other = admin.call(
        "message",
        "once",
        obj! {"room_id" => "general", "body" => obj! {"text" => "something else"}},
    );
    assert_eq!(
        other["error"].as_object().unwrap()["code"],
        Json::from(CODE_INVALID_PARAMS),
        "{other:?}"
    );
    let page = history_page(&mut admin, "general", Object::new());
    let texts = records(&page, "messages")
        .iter()
        .filter(|m| {
            m.get("body")
                .and_then(Json::as_object)
                .and_then(|b| b.get("text"))
                == Some(&Json::from("exactly once"))
        })
        .count();
    assert_eq!(texts, 1);
}

/// A `Memory` whose next `failures` applies fail, as a full disk would.
struct FlakyStore {
    inner: store::Memory,
    failures: std::sync::atomic::AtomicUsize,
}

impl Store for FlakyStore {
    fn load(
        &self,
        visit: &mut dyn FnMut(Entry) -> Result<(), store::StoreError>,
    ) -> Result<(), store::StoreError> {
        self.inner.load(visit)
    }

    fn apply(&self, batch: &[Entry]) -> Result<(), store::StoreError> {
        use std::sync::atomic::Ordering;
        let fail = self
            .failures
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        if fail {
            return Err("disk full".into());
        }
        self.inner.apply(batch)
    }

    fn close(&self) -> Result<(), store::StoreError> {
        Ok(())
    }
}

/// A batch the store refuses is written again once the store recovers, so
/// a message saved during the failure survives a restart.
#[test]
fn test_failed_write_is_retried() {
    let dir = TempDir::new("apron-retry-");
    let flaky = Arc::new(FlakyStore {
        inner: store::Memory::new(),
        failures: Default::default(),
    });
    let server = start_with_store(flaky.clone(), &format!("{dir}/before"));
    let mut c = dial_test_client(&server);
    flaky.failures.store(1, std::sync::atomic::Ordering::SeqCst);
    let (id, _) = save(
        &mut c,
        "kept",
        obj! {"body" => obj! {"text" => "written on retry"}},
    );
    wait_for(|| load(&flaky.inner).contains_key(&format!("message/{id}")));
    drop((c, server));

    let restored = start_with_store(flaky.clone(), &format!("{dir}/after"));
    let mut c = dial_test_client(&restored);
    let page = history_page(&mut c, "general", Object::new());
    let kept = records(&page, "messages")
        .into_iter()
        .find(|m| m["message_id"] == Json::from(id.as_str()))
        .map(|m| m["body"].as_object().unwrap()["text"].clone());
    assert_eq!(kept, Some(Json::from("written on retry")));
}

/// Batches refused until shutdown are written then, merged in order: the
/// later delete and put of an entry win over the refused ones.
#[test]
fn test_refused_batches_are_written_at_shutdown() {
    let flaky = Arc::new(FlakyStore {
        inner: store::Memory::new(),
        failures: 2.into(),
    });
    flaky
        .inner
        .apply(&[Entry::put("record", "1", "old")])
        .unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(2);
    tx.send(vec![
        Entry::put("room", "a", "first"),
        Entry::put("record", "1", "refused"),
    ])
    .unwrap();
    tx.send(vec![
        Entry::delete("record", "1"),
        Entry::put("room", "a", "second"),
    ])
    .unwrap();
    drop(tx);
    let writer_store: Arc<dyn Store> = flaky.clone();
    std::thread::spawn(move || {
        crate::server::persist::write_store(writer_store, rx, &Default::default())
    })
    .join()
    .unwrap();
    let want: BTreeMap<String, String> = [("room/a".to_owned(), "second".to_owned())].into();
    assert_eq!(load(&flaky.inner), want);
}

/// /healthz answers 503 while the store refuses writes, and 200 again once
/// a retry is written (apron-server-go #38).
#[test]
fn test_health_reports_a_failing_store() {
    use std::sync::atomic::Ordering;
    let dir = TempDir::new("apron-health-");
    let flaky = Arc::new(FlakyStore {
        inner: store::Memory::new(),
        failures: Default::default(),
    });
    let server = start_with_store(flaky.clone(), &format!("{dir}/store"));
    let health = || {
        let (status, _, body) = super::connection_status_test::probe(&server, "/healthz", &[]);
        (status, body)
    };
    assert_eq!(health(), (200, Json::from(obj! {"status" => "ok"})));
    let mut c = dial_test_client(&server);
    flaky.failures.store(usize::MAX, Ordering::SeqCst);
    let (id, _) = save(&mut c, "refused", obj! {"body" => obj! {"text" => "later"}});
    wait_for(|| health().0 == 503);
    assert_eq!(
        health(),
        (503, Json::from(obj! {"status" => "store_failed"}))
    );
    flaky.failures.store(0, Ordering::SeqCst);
    wait_for(|| load(&flaky.inner).contains_key(&format!("message/{id}")));
    wait_for(|| health().0 == 200);
}
