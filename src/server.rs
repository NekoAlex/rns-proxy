//! RNS SOCKS5 server -- accepts incoming RNS links, proxies TCP connections.
//!
//! Equivalent of `rns_socks_server.py`.
//!
//! The server:
//! 1. Creates an RNS identity and registers a link destination.
//! 2. Periodically announces itself.
//! 3. Only creates a `MuxHandle` after RNS identifies an allowed client.
//! 4. For each CONNECT frame, spawns a tokio task that opens a real TCP connection
//!    and relays data bidirectionally.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use log::{error, info, warn};
use rns_crypto::identity::Identity;
use rns_net::storage;
use rns_net::{Destination, IdentityHash, LinkId};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::mux::MuxHandle;
use crate::{
    create_node, decode_connect_payload, relay_bidirectional, relay_udp_server, Frame, FrameType,
    ProxyEvent, APP_ASPECT, APP_NAME, AUTH_TIMEOUT,
};

/// Default identity filename inside the Reticulum config directory.
const DEFAULT_IDENTITY_FILENAME: &str = "rns_proxy_identity";

/// Resolve the identity file path.
///
/// If `override_path` is given, uses it as-is.  Otherwise defaults to
/// `~/.reticulum/<DEFAULT_IDENTITY_FILENAME>`.
fn identity_file_path(override_path: Option<&str>) -> PathBuf {
    match override_path {
        Some(p) => PathBuf::from(p),
        None => storage::resolve_config_dir(None).join(DEFAULT_IDENTITY_FILENAME),
    }
}

/// Run the SOCKS5 server.
///
/// `identity_path` overrides the default identity file location
/// (`~/.reticulum/rns_proxy_identity`).
pub async fn run_server(identity_path: Option<&str>, allowed_identities: HashSet<IdentityHash>) {
    let id_path = identity_file_path(identity_path);

    let identity = if id_path.exists() {
        let id = storage::load_identity(&id_path).unwrap_or_else(|e| {
            panic!("Failed to load identity from {}: {}", id_path.display(), e);
        });
        info!("Loaded identity from {}", id_path.display());
        id
    } else {
        let id = Identity::new(&mut rns_crypto::OsRng);
        if let Some(parent) = id_path.parent() {
            std::fs::create_dir_all(parent).unwrap_or_else(|e| {
                panic!("Failed to create directory {}: {}", parent.display(), e);
            });
        }
        storage::save_identity(&id, &id_path).unwrap_or_else(|e| {
            panic!("Failed to save identity to {}: {}", id_path.display(), e);
        });
        info!("Generated new identity, saved to {}", id_path.display());
        id
    };

    let identity_prv_bytes = identity.get_private_key().expect("has private key");
    let dest = Destination::single_in(APP_NAME, &[APP_ASPECT], IdentityHash(*identity.hash()));
    let dest_hash = dest.hash.0;

    // Get signing keys for link destination registration
    let prv_key = identity
        .get_private_key()
        .expect("identity has private key");
    let pub_key = identity.get_public_key().expect("identity has public key");
    let sig_prv: [u8; 32] = prv_key[32..64].try_into().unwrap();
    let sig_pub: [u8; 32] = pub_key[32..64].try_into().unwrap();

    info!("Server address (stable across restarts):");
    info!("  {}", hex::encode(dest_hash));

    let (node, mut rx) = match create_node() {
        Ok(v) => v,
        Err(e) => {
            error!("Failed to create RNS node: {}", e);
            return;
        }
    };

    node.set_link_request_stamps_enforced(true);

    // Register link destination (server accepts incoming links)
    if let Err(e) = node.register_link_destination(dest_hash, sig_prv, sig_pub, 0) {
        error!("Failed to register link destination: {:?}", e);
        return;
    }

    let id = Identity::from_private_key(&identity_prv_bytes);
    if let Err(e) = node.announce(&dest, &id, None).await {
        warn!("Failed to send announce: {:?}", e);
    }
    info!("Server ready, waiting for connections...");

    // Only the event loop owns these maps. Pending links have no sessions or frame buffers.
    let mut pending = HashMap::<LinkId, Instant>::new();
    let mut link_muxes = HashMap::<LinkId, MuxHandle>::new();
    let mut expiry = tokio::time::interval(Duration::from_secs(1));

    // Periodic announce task
    let node_announce = Arc::clone(&node);
    let dest_clone = dest.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let id = Identity::from_private_key(&identity_prv_bytes);
            if let Err(e) = node_announce.announce(&dest_clone, &id, None).await {
                warn!("Failed to send periodic announce: {:?}", e);
            }
        }
    });

    // Event loop
    loop {
        let event = tokio::select! {
            event = rx.recv() => match event {
                Some(event) => event,
                None => return,
            },
            _ = expiry.tick() => {
                let now = Instant::now();
                pending.retain(|link_id, deadline| {
                    if *deadline > now {
                        return true;
                    }
                    warn!("Identity timeout on link {}", link_id);
                    let _ = node.teardown_link(link_id.0);
                    false
                });
                continue;
            }
        };

        match event {
            ProxyEvent::LinkEstablished {
                link_id,
                rtt,
                is_initiator,
            } => {
                if is_initiator {
                    continue; // We only care about incoming links
                }
                info!(
                    "Awaiting identity (link={}, rtt={:.1}ms)",
                    link_id,
                    rtt * 1000.0
                );
                pending.insert(link_id, Instant::now() + AUTH_TIMEOUT);
            }

            // rns-net emits this callback only after validating LINKIDENTIFY on this link.
            ProxyEvent::RemoteIdentified {
                link_id,
                identity_hash,
            } => {
                let Some(deadline) = pending.remove(&link_id) else {
                    continue;
                };
                if Instant::now() >= deadline || !allowed_identities.contains(&identity_hash) {
                    warn!("Rejected identity {} on link {}", identity_hash, link_id);
                    let _ = node.teardown_link(link_id.0);
                    continue;
                }

                let mux = MuxHandle::new(Arc::clone(&node));
                mux.set_link_id(link_id);
                mux.send(FrameType::AuthOk, 0, Vec::new()).await;
                link_muxes.insert(link_id, mux);
                info!("Authorized identity {} on link {}", identity_hash, link_id);
            }

            ProxyEvent::LinkClosed { link_id, .. } => {
                info!("Client disconnected (link={})", link_id);
                pending.remove(&link_id);
                if let Some(mux) = link_muxes.remove(&link_id) {
                    mux.reset();
                }
            }

            ProxyEvent::LinkData { link_id, data } => {
                let Some(mux) = link_muxes.get(&link_id) else {
                    if pending.remove(&link_id).is_some() {
                        warn!("Rejected data before authentication on link {}", link_id);
                        let _ = node.teardown_link(link_id.0);
                    }
                    continue;
                };

                for frame in mux.receive_data(&data) {
                    match frame.frame_type {
                        FrameType::Connect => {
                            let sid = frame.session_id;
                            if let Some((host, port, is_udp)) =
                                decode_connect_payload(&frame.payload)
                            {
                                let session_rx = mux.register_session(sid);
                                let mux_clone = mux.clone();
                                if is_udp {
                                    info!("[{}] UDP -> {}:{}", sid, host, port);
                                    tokio::spawn(async move {
                                        handle_server_udp_session(
                                            sid, host, port, mux_clone, session_rx,
                                        )
                                        .await;
                                    });
                                } else {
                                    info!("[{}] TCP -> {}:{}", sid, host, port);
                                    tokio::spawn(async move {
                                        handle_server_tcp_session(
                                            sid, host, port, mux_clone, session_rx,
                                        )
                                        .await;
                                    });
                                }
                            } else {
                                warn!("[{}] Invalid CONNECT payload", sid);
                                mux.send(FrameType::ConnectErr, sid, b"invalid payload".to_vec())
                                    .await;
                            }
                        }
                        FrameType::Data | FrameType::Close => {
                            mux.dispatch(frame);
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

/// Handle a single proxied TCP session on the server side.
async fn handle_server_tcp_session(
    sid: u32,
    host: String,
    port: u16,
    mux: MuxHandle,
    session_rx: mpsc::UnboundedReceiver<Frame>,
) {
    // Attempt TCP connection
    let stream = match TcpStream::connect(format!("{}:{}", host, port)).await {
        Ok(s) => s,
        Err(e) => {
            warn!("[{}] Connection failed: {}", sid, e);
            mux.send(FrameType::ConnectErr, sid, e.to_string().into_bytes())
                .await;
            mux.drop_session(sid);
            return;
        }
    };

    // Signal success
    mux.send(FrameType::ConnectOk, sid, Vec::new()).await;

    // Data relay (shared implementation)
    relay_bidirectional(sid, stream, mux, session_rx).await;
    info!("[{}] TCP Closed", sid);
}

/// Handle a single proxied UDP session on the server side.
async fn handle_server_udp_session(
    sid: u32,
    _host: String,
    _port: u16,
    mux: MuxHandle,
    session_rx: mpsc::UnboundedReceiver<Frame>,
) {
    // Bind an ephemeral UDP socket on the exit server
    let socket = match bind_udp_exit_socket().await {
        Ok(s) => s,
        Err(e) => {
            warn!("[{}] UDP socket bind failed: {}", sid, e);
            mux.send(FrameType::ConnectErr, sid, e.to_string().into_bytes())
                .await;
            mux.drop_session(sid);
            return;
        }
    };

    // Signal success to the client
    mux.send(FrameType::ConnectOk, sid, Vec::new()).await;

    // Data relay (shared implementation)
    relay_udp_server(sid, socket, mux, session_rx).await;
    info!("[{}] UDP Closed", sid);
}

/// Prefer a dual-stack exit socket, retaining IPv4 on hosts without IPv6.
pub(crate) async fn bind_udp_exit_socket() -> std::io::Result<UdpSocket> {
    let dual_stack = (|| -> std::io::Result<UdpSocket> {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        socket.set_only_v6(false)?;
        socket.bind(&"[::]:0".parse::<std::net::SocketAddr>().unwrap().into())?;
        socket.set_nonblocking(true)?;
        UdpSocket::from_std(socket.into())
    })();
    match dual_stack {
        Ok(socket) => Ok(socket),
        Err(_) => UdpSocket::bind("0.0.0.0:0").await,
    }
}
