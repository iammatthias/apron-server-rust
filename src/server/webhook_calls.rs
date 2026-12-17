//! Webhook calls (§4.9.4): each endpoint's calls in memory, their
//! delivery and retries, and the connections a call's token signs in.

use rust_stdlib::time::{Duration, Timer};

use super::server::State;

/// One endpoint's calls in memory.
#[derive(Default)]
pub struct Queue {
    /// The retry a failed call waits for, which a registration again
    /// starts at once.
    pub waiting: Option<Timer>,
}

/// What a connection signed in with a webhook call's token may do.
pub struct TokenSession {
    pub expires_ms: i64,
    pub room_tags: Vec<Vec<u8>>,
    /// Closes the connection when the token expires.
    pub timer: Option<Timer>,
}

impl State {
    /// Drops an endpoint's calls in memory.
    pub fn drop_webhook_queue_locked(&mut self, endpoint_id: &str) {
        if let Some(timer) = self
            .hooks
            .queues
            .remove(endpoint_id)
            .and_then(|q| q.waiting)
        {
            timer.stop();
        }
    }

    /// Retries at once a call that waits for its retry.
    pub fn retry_webhook_now_locked(&mut self, endpoint_id: &str) {
        if let Some(timer) = self
            .hooks
            .queues
            .get_mut(endpoint_id)
            .and_then(|q| q.waiting.take())
        {
            timer.reset(Duration::from_nanos(0));
        }
    }

    /// Closes a bot's connections signed in with a call's token (1008,
    /// `reason`) once none of its webhooks is called, the rule a token
    /// signs in by.
    pub fn close_webhook_tokens_locked(&mut self, user_id: &str, reason: &str) {
        if self.hooks.of_user(user_id).iter().any(|h| h.callable()) {
            return;
        }
        let Some(u) = self.users.get(user_id) else {
            return;
        };
        for id in &u.clients {
            if let Some(conn) = self.clients.get(id).filter(|c| c.webhook.is_some()) {
                conn.client.close_with_code(1008, reason);
            }
        }
    }
}
