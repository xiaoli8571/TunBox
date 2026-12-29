use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;
use tokio_util::sync::PollSender;

use super::meta;
use super::underlay::{Event, Out, broken};
use crate::util::lock;

/// A TCP underlay's sessions. An id stays taken until its stream lets go and every close
/// queued for it has been written; frames the peer already sent are not covered.
pub(crate) struct Sessions {
    table: Mutex<Table>,
}

struct Table {
    slots: HashMap<u32, Slot>,
    ended: bool,
}

struct Slot {
    /// Gone once the peer has closed the session.
    events: Option<mpsc::Sender<Event>>,
    held: bool,
    /// Closes queued for the writer.
    owed: u8,
    /// Whether this session's data goes out in low entropy, where the pattern has it.
    low: bool,
}

impl Slot {
    fn target(&self) -> Option<&mpsc::Sender<Event>> {
        self.held.then_some(self.events.as_ref()).flatten()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloseFrame {
    Request,
    Response,
}

impl CloseFrame {
    pub(crate) fn decode(kind: u8) -> Option<Self> {
        match kind {
            meta::CLOSE_REQUEST => Some(Self::Request),
            meta::CLOSE_RESPONSE => Some(Self::Response),
            _ => None,
        }
    }
}

impl Sessions {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Sessions {
            table: Mutex::new(Table {
                slots: HashMap::new(),
                ended: false,
            }),
        })
    }

    pub(crate) fn insert(&self, id: u32, events: mpsc::Sender<Event>, low: bool) -> io::Result<()> {
        let mut table = lock(&self.table);
        if table.ended {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        match table.slots.entry(id) {
            Entry::Occupied(_) => Err(io::ErrorKind::AlreadyExists.into()),
            Entry::Vacant(slot) => {
                slot.insert(Slot {
                    events: Some(events),
                    held: true,
                    owed: 0,
                    low,
                });
                Ok(())
            }
        }
    }

    pub(crate) fn get(&self, id: u32) -> Option<mpsc::Sender<Event>> {
        lock(&self.table).slots.get(&id)?.target().cloned()
    }

    pub(crate) fn takes_low(&self, id: u32) -> bool {
        lock(&self.table)
            .slots
            .get(&id)
            .is_some_and(|slot| slot.low)
    }

    pub(crate) fn set_low(&self, id: u32) {
        if let Some(slot) = lock(&self.table).slots.get_mut(&id) {
            slot.low = true;
        }
    }

    pub(crate) fn none_live(&self) -> bool {
        !lock(&self.table)
            .slots
            .values()
            .any(|slot| slot.target().is_some())
    }

    /// Queues a data frame, refusing a session that no longer takes writes. Under the table
    /// lock, so nothing follows the answer to the peer's close.
    pub(crate) fn submit(
        &self,
        id: u32,
        sink: &mut PollSender<Out>,
        frame: Option<Out>,
    ) -> io::Result<()> {
        let table = lock(&self.table);
        if table.slots.get(&id).and_then(Slot::target).is_none() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        frame.map_or(Ok(()), |frame| sink.send_item(frame).map_err(broken))
    }

    /// Queues the held stream's close unless the peer closed first. False when the
    /// underlay has ended.
    pub(crate) fn submit_close(&self, id: u32, sink: &mut PollSender<Out>) -> bool {
        let mut table = lock(&self.table);
        if table.ended {
            return false;
        }
        if let Some(slot) = table.slots.get_mut(&id)
            && slot.events.is_some()
        {
            if sink.send_item(Out::Close { id }).is_err() {
                return false;
            }
            slot.owed += 1;
        }
        true
    }

    /// The events to tell of the peer's close, and whether it is to be answered.
    pub(crate) fn peer_close(
        &self,
        id: u32,
        received: CloseFrame,
    ) -> Option<(mpsc::Sender<Event>, bool)> {
        let mut table = lock(&self.table);
        let slot = table.slots.get_mut(&id)?;
        let events = slot.events.take()?;
        let answer = received == CloseFrame::Request;
        slot.owed += u8::from(answer);
        Some((events, answer))
    }

    /// Where data for `id` goes. When nothing takes it, the same step claims the close the
    /// caller is to queue, which holds the id like any other until it is written.
    pub(crate) fn target_or_owe(&self, id: u32) -> Option<mpsc::Sender<Event>> {
        let mut table = lock(&self.table);
        let slot = table.slots.entry(id).or_insert(Slot {
            events: None,
            held: false,
            owed: 0,
            low: false,
        });
        let target = slot.target().cloned();
        if target.is_none() {
            slot.owed += 1;
        }
        target
    }

    /// The stream is gone. True when the caller is to queue its close.
    pub(crate) fn release(&self, id: u32, close: bool) -> bool {
        let mut table = lock(&self.table);
        let Entry::Occupied(mut entry) = table.slots.entry(id) else {
            return false;
        };
        let slot = entry.get_mut();
        slot.held = false;
        let owes = close && slot.events.is_some() && slot.owed == 0;
        if owes {
            slot.owed = 1;
        } else if slot.owed == 0 {
            entry.remove();
        }
        owes
    }

    /// One of the id's closes has been written.
    pub(crate) fn written(&self, id: u32) {
        let mut table = lock(&self.table);
        let Entry::Occupied(mut entry) = table.slots.entry(id) else {
            return;
        };
        let slot = entry.get_mut();
        slot.owed = slot.owed.saturating_sub(1);
        if !slot.held && slot.owed == 0 {
            entry.remove();
        }
    }

    pub(crate) fn end(&self) {
        let mut table = lock(&self.table);
        table.ended = true;
        table.slots.clear();
    }
}
