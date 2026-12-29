//! A second authenticated connection may collect a delayed reply. It never
//! submits a command. Only the original connection owns the published reply.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

type Key = (u64, Uuid);
#[derive(Default)]
pub(super) struct Replies(Mutex<HashMap<Key, Arc<Vec<u8>>>>);

pub(super) struct Published<'a> {
    replies: &'a Replies,
    key: Key,
}

impl Replies {
    pub(super) fn publish(
        &self,
        peer: u64,
        id: Uuid,
        frame: &Arc<Vec<u8>>,
    ) -> Option<Published<'_>> {
        // Limit retained encoded responses to 16 MiB per listener.
        if id.is_nil() || frame.capacity() > 64 * 1024 {
            return None;
        }
        let key = (peer, id);
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= 256 || map.contains_key(&key) {
            return None;
        }
        map.insert(key, Arc::clone(frame));
        Some(Published { replies: self, key })
    }
    pub(super) fn read(&self, peer: u64, id: Uuid) -> Option<Arc<Vec<u8>>> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(peer, id))
            .cloned()
    }
}

impl Drop for Published<'_> {
    fn drop(&mut self) {
        self.replies
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_receipt_is_scoped_to_its_authenticated_sender_and_live_exchange() {
        let replies = Replies::default();
        let id = Uuid::new_v4();
        let frame = Arc::new(vec![1, 2, 3]);
        let open = replies.publish(2, id, &frame).unwrap();
        assert!(replies.read(3, id).is_none());
        assert!(replies.read(2, Uuid::new_v4()).is_none());
        assert!(replies.publish(2, id, &Arc::new(vec![4])).is_none());
        assert_eq!(replies.read(2, id).unwrap(), frame);
        drop(open);
        assert!(replies.read(2, id).is_none());
        assert!(replies.publish(2, id, &Arc::new(vec![0; 65537])).is_none());
    }
}
