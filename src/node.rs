//! RNS node initialization and event callbacks.
//!
//! Provides a shared `create_node()` factory and the unified `ProxyEvent` /
//! `ProxyCallbacks` types used by both client and server.

use std::sync::Arc;

use rns_net::{Callbacks, DestHash, IdentityHash, LinkId, RnsNode, TeardownReason};
use tokio::sync::mpsc;

// ---------------------------------------------------------------------------
// Node initialization
// ---------------------------------------------------------------------------

/// Create an RNS node connected to the local daemon in shared-client mode.
///
/// Returns the node handle and the event receiver for proxy events.
pub fn create_node() -> Result<(Arc<RnsNode>, mpsc::UnboundedReceiver<ProxyEvent>), String> {
    let (tx, rx) = mpsc::unbounded_channel();
    let callbacks = Box::new(ProxyCallbacks { tx });
    // The config-backed shared client persists destination stamps under
    // ~/.reticulum/storage/stamps. A bare connect_shared sends unstamped announces.
    let node = RnsNode::connect_shared_from_config(None, callbacks)
        .map_err(|e| format!("Failed to start RNS node: {}", e))?;
    Ok((Arc::new(node), rx))
}

// ---------------------------------------------------------------------------
// Proxy events & callbacks
// ---------------------------------------------------------------------------

/// Unified event type for both client and server sides.
#[derive(Debug)]
pub enum ProxyEvent {
    LinkEstablished {
        link_id: LinkId,
        rtt: f64,
        is_initiator: bool,
    },
    LinkClosed {
        link_id: LinkId,
        reason: Option<TeardownReason>,
    },
    RemoteIdentified {
        link_id: LinkId,
        identity_hash: IdentityHash,
    },
    LinkData {
        link_id: LinkId,
        data: Vec<u8>,
    },
}

/// Shared RNS callbacks that forward events via an mpsc channel.
pub struct ProxyCallbacks {
    pub tx: mpsc::UnboundedSender<ProxyEvent>,
}

impl Callbacks for ProxyCallbacks {
    fn on_link_established(
        &mut self,
        link_id: LinkId,
        _dest_hash: DestHash,
        rtt: f64,
        is_initiator: bool,
    ) {
        let _ = self.tx.send(ProxyEvent::LinkEstablished {
            link_id,
            rtt,
            is_initiator,
        });
    }

    fn on_link_closed(&mut self, link_id: LinkId, reason: Option<TeardownReason>) {
        let _ = self.tx.send(ProxyEvent::LinkClosed { link_id, reason });
    }

    fn on_remote_identified(
        &mut self,
        link_id: LinkId,
        identity_hash: IdentityHash,
        _public_key: [u8; 64],
    ) {
        let _ = self.tx.send(ProxyEvent::RemoteIdentified {
            link_id,
            identity_hash,
        });
    }

    fn on_link_data(&mut self, link_id: LinkId, _context: u8, data: Vec<u8>) {
        let _ = self.tx.send(ProxyEvent::LinkData { link_id, data });
    }
}
