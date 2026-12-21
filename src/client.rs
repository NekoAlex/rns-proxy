//! RNS SOCKS5 client -- local SOCKS5 server that tunnels through RNS.
//!
//! Equivalent of `rns_socks_client.py`.
//!
//! The client:
//! 1. Starts an RNS node, waits for a path to the server destination.
//! 2. Establishes a link and waits for the server to accept the client's Identity.
//! 3. Listens on a local TCP port for SOCKS5 connections.
//! 4. For each SOCKS5 CONNECT, sends a CONNECT frame through the mux and
//!    relays data bidirectionally.
//! 5. Automatically reconnects when the link is lost.
//!
//! SOCKS5 protocol handling is delegated to `fast-socks5`.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fast_socks5::server::Socks5ServerProtocol;
use fast_socks5::{ReplyError, Socks5Command};
use log::{debug, error, info, warn};
use rns_crypto::identity::Identity;
use rns_net::{storage, LinkId, RnsNode};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Notify};

use crate::mux::MuxHandle;
use crate::{
    create_node, encode_connect_payload, ensure_path, recall_sig_pub, relay_bidirectional,
    relay_udp_client, Frame, FrameType, ProxyEvent, AUTH_TIMEOUT,
};

/// Keep the client Identity separate from the server's destination key.
pub fn client_identity(path: Option<&Path>) -> io::Result<Identity> {
    let path = match path {
        Some(path) => path.to_owned(),
        None => {
            let home = std::env::var_os("HOME")
                .ok_or_else(|| io::Error::other("Set HOME or provide --identity-file"))?;
            PathBuf::from(home).join(".reticulum/rns_proxy_client_identity")
        }
    };
    if path.try_exists()? {
        return storage::load_identity(&path);
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let identity = Identity::new(&mut rns_crypto::OsRng);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(&path)?
        .write_all(&identity.get_private_key().expect("new private identity"))?;
    Ok(identity)
}

/// Run the SOCKS5 client.
pub async fn run_client(server_hex: &str, listen_addr: &str, identity: Identity) {
    let server_dest_hash: [u8; 16] = match hex::decode(server_hex) {
        Ok(v) if v.len() == 16 => {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&v);
            arr
        }
        _ => {
            error!("Invalid server address: must be 32 hex chars (16 bytes)");
            return;
        }
    };

    let (node, mut rx) = match create_node() {
        Ok(v) => v,
        Err(e) => {
            error!("{}", e);
            return;
        }
    };

    let mux = MuxHandle::new(Arc::clone(&node));

    // Initial path + link establishment
    info!("Looking for route to {}...", server_hex);
    let sig_pub_bytes = wait_for_path(&node, &server_dest_hash).await;

    info!("Client identity: {}", hex::encode(identity.hash()));
    let Some(active_link) = establish_link(
        &node,
        &mux,
        &server_dest_hash,
        sig_pub_bytes,
        &identity,
        &mut rx,
    )
    .await
    else {
        return;
    };

    // Start SOCKS5 listener
    let listener = match TcpListener::bind(listen_addr).await {
        Ok(l) => l,
        Err(e) => {
            error!("Failed to bind SOCKS5 listener on {}: {}", listen_addr, e);
            return;
        }
    };
    info!("SOCKS5 ready: {}", listen_addr);

    // Notify used to signal the accept loop that the link was lost and reconnected
    let reconnect_notify = Arc::new(Notify::new());

    // Spawn event dispatch + reconnection task
    let mux_dispatch = mux.clone();
    let node_reconn = Arc::clone(&node);
    let reconnect_notify_clone = Arc::clone(&reconnect_notify);
    tokio::spawn(async move {
        dispatch_and_reconnect(
            mux_dispatch,
            node_reconn,
            server_dest_hash,
            identity,
            active_link,
            rx,
            reconnect_notify_clone,
        )
        .await;
    });

    // Accept SOCKS5 connections
    loop {
        tokio::select! {
            accept_result = listener.accept() => {
                let (stream, _addr) = match accept_result {
                    Ok(sa) => sa,
                    Err(e) => {
                        warn!("Accept error: {}", e);
                        continue;
                    }
                };

                if !mux.is_connected() {
                    warn!("No RNS link, rejecting connection");
                    drop(stream);
                    continue;
                }

                let sid = mux.next_session_id();
                let session_rx = mux.register_session(sid);
                let mux_clone = mux.clone();

                tokio::spawn(async move {
                    handle_socks5_session(sid, stream, mux_clone, session_rx).await;
                });
            }
            _ = reconnect_notify.notified() => {
                // Link was re-established, just continue accepting
                info!("SOCKS5 ready: {}", listen_addr);
            }
        }
    }
}

/// The mux stays disconnected until this specific link has been authorized.
async fn establish_link(
    node: &RnsNode,
    mux: &MuxHandle,
    dest_hash: &[u8; 16],
    sig_pub_bytes: [u8; 32],
    identity: &Identity,
    rx: &mut mpsc::UnboundedReceiver<ProxyEvent>,
) -> Option<LinkId> {
    info!("Establishing link...");
    let link_id = match node.create_link(*dest_hash, sig_pub_bytes) {
        Ok(id) => LinkId::from(id),
        Err(e) => {
            error!("Failed to create link: {:?}", e);
            return None;
        }
    };

    loop {
        let event = match rx.recv().await {
            Some(e) => e,
            None => {
                error!("Event channel closed");
                return None;
            }
        };

        match event {
            ProxyEvent::LinkEstablished {
                link_id: lid,
                rtt,
                is_initiator,
            } => {
                if lid == link_id && is_initiator {
                    info!("RNS link established (rtt={:.1}ms)", rtt * 1000.0);
                    break;
                }
            }
            ProxyEvent::LinkClosed {
                link_id: lid,
                reason,
            } => {
                if lid == link_id {
                    error!("Link closed during setup: {:?}", reason);
                    return None;
                }
            }
            _ => {}
        }
    }

    let key = identity.get_private_key().expect("client private identity");
    if let Err(e) = node.identify_on_link(link_id.0, key) {
        error!("Failed to identify on link {}: {:?}", link_id, e);
        let _ = node.teardown_link(link_id.0);
        return None;
    }

    let accepted = tokio::time::timeout(AUTH_TIMEOUT, async {
        while let Some(event) = rx.recv().await {
            match event {
                ProxyEvent::LinkData { link_id: id, data } if id == link_id => {
                    return data == Frame::new(FrameType::AuthOk, 0, Vec::new()).encode();
                }
                ProxyEvent::LinkClosed { link_id: id, .. } if id == link_id => return false,
                _ => {}
            }
        }
        false
    })
    .await;
    if !matches!(accepted, Ok(true)) {
        error!("Server did not authorize link {}", link_id);
        let _ = node.teardown_link(link_id.0);
        return None;
    }
    mux.set_link_id(link_id);
    Some(link_id)
}

/// Event dispatch loop with automatic reconnection.
///
/// Reads RNS events, dispatches channel messages to sessions, and when the
/// link is lost, waits briefly and re-establishes it.
async fn dispatch_and_reconnect(
    mux: MuxHandle,
    node: Arc<RnsNode>,
    dest_hash: [u8; 16],
    identity: Identity,
    mut active_link: LinkId,
    mut rx: mpsc::UnboundedReceiver<ProxyEvent>,
    reconnect_notify: Arc<Notify>,
) {
    loop {
        // --- Dispatch phase: forward channel messages to sessions ---
        loop {
            let event = match rx.recv().await {
                Some(e) => e,
                None => {
                    error!("Event channel closed, shutting down");
                    return;
                }
            };

            match event {
                ProxyEvent::LinkData { link_id, data } if link_id == active_link => {
                    for frame in mux.receive_data(&data) {
                        mux.dispatch(frame);
                    }
                }
                ProxyEvent::LinkClosed { link_id, reason } if link_id == active_link => {
                    warn!("Connection lost (link={}, reason={:?})", link_id, reason);
                    mux.reset();
                    break; // Exit dispatch loop to reconnect
                }
                _ => {}
            }
        }

        // --- Reconnection phase ---
        let mut delay = 1u64;

        loop {
            info!("Reconnecting in {}s...", delay);
            tokio::time::sleep(Duration::from_secs(delay)).await;

            // Make sure path is still valid
            if !ensure_path(&node, &dest_hash, 15).await {
                warn!("Path not found, will retry...");
                delay = (delay * 2).min(30);
                continue;
            }

            // Refresh signing public key — it may have changed if the server
            // was restarted and re-announced with a new identity.
            let sig_pub_bytes = match recall_sig_pub(&node, &dest_hash) {
                Some(sig_pub) => sig_pub,
                None => {
                    warn!("Failed to recall identity, will retry...");
                    delay = (delay * 2).min(30);
                    continue;
                }
            };

            if let Some(link_id) =
                establish_link(&node, &mux, &dest_hash, sig_pub_bytes, &identity, &mut rx).await
            {
                active_link = link_id;
                info!("Reconnected successfully");
                reconnect_notify.notify_one();
                break; // Back to dispatch phase
            }

            warn!("Reconnection failed, will retry...");
            delay = (delay * 2).min(30);
        }
    }
}

/// Handle a single SOCKS5 client session using fast-socks5.
async fn handle_socks5_session(
    sid: u32,
    stream: tokio::net::TcpStream,
    mux: MuxHandle,
    mut session_rx: mpsc::UnboundedReceiver<Frame>,
) {
    let local_ip = stream
        .local_addr()
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

    // --- SOCKS5 handshake via fast-socks5 ---
    let proto = match Socks5ServerProtocol::accept_no_auth(stream).await {
        Ok(p) => p,
        Err(e) => {
            debug!("[{}] SOCKS5 auth handshake failed: {}", sid, e);
            return;
        }
    };

    let (proto, cmd, target_addr) = match proto.read_command().await {
        Ok(result) => result,
        Err(e) => {
            debug!("[{}] SOCKS5 read_command failed: {}", sid, e);
            return;
        }
    };

    match cmd {
        Socks5Command::TCPConnect => {
            // Extract host and port from TargetAddr
            let (host, port) = target_addr.into_string_and_port();

            info!("[{}] TCP CONNECT -> {}:{}", sid, host, port);

            // Send CONNECT frame through RNS (is_udp = false)
            let connect_payload = encode_connect_payload(&host, port, false);
            mux.send(FrameType::Connect, sid, connect_payload).await;

            // Wait for CONN_OK or CONN_ERR with timeout
            let connect_result = tokio::time::timeout(Duration::from_secs(15), async {
                while let Some(frame) = session_rx.recv().await {
                    match frame.frame_type {
                        FrameType::ConnectOk => return Ok(()),
                        FrameType::ConnectErr => {
                            let reason = String::from_utf8_lossy(&frame.payload).to_string();
                            return Err(reason);
                        }
                        _ => continue,
                    }
                }
                Err("channel closed".to_string())
            })
            .await;

            // Reply to SOCKS5 client based on RNS connection result
            let dummy_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 0);

            let stream = match connect_result {
                Ok(Ok(())) => {
                    // Connection succeeded -- send SOCKS5 success reply
                    match proto.reply_success(dummy_addr).await {
                        Ok(s) => s,
                        Err(e) => {
                            debug!("[{}] Failed to send SOCKS5 reply: {}", sid, e);
                            mux.send(FrameType::Close, sid, Vec::new()).await;
                            mux.drop_session(sid);
                            return;
                        }
                    }
                }
                Ok(Err(reason)) => {
                    warn!("[{}] Remote connect failed: {}", sid, reason);
                    let _ = proto.reply_error(&ReplyError::GeneralFailure).await;
                    mux.drop_session(sid);
                    return;
                }
                Err(_) => {
                    warn!("[{}] Connect timeout", sid);
                    let _ = proto.reply_error(&ReplyError::TtlExpired).await;
                    mux.drop_session(sid);
                    return;
                }
            };

            // Data relay (shared implementation)
            relay_bidirectional(sid, stream, mux, session_rx).await;
        }
        Socks5Command::UDPAssociate => {
            let (host, port) = target_addr.into_string_and_port();

            info!("[{}] UDP ASSOCIATE requested ({}:{})", sid, host, port);

            let bind_ip = if local_ip.is_unspecified() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                local_ip
            };

            let udp_socket = match tokio::net::UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await {
                Ok(s) => s,
                Err(e) => {
                    error!(
                        "[{}] Failed to bind UDP relay socket on {}: {}",
                        sid, bind_ip, e
                    );
                    let _ = proto.reply_error(&ReplyError::GeneralFailure).await;
                    mux.drop_session(sid);
                    return;
                }
            };

            let relay_port = match udp_socket.local_addr() {
                Ok(a) => a.port(),
                Err(e) => {
                    error!("[{}] Failed to get UDP local port: {}", sid, e);
                    let _ = proto.reply_error(&ReplyError::GeneralFailure).await;
                    mux.drop_session(sid);
                    return;
                }
            };
            let relay_addr = SocketAddr::new(bind_ip, relay_port);

            // Send CONNECT frame through RNS (is_udp = true)
            let connect_payload = encode_connect_payload(&host, port, true);
            mux.send(FrameType::Connect, sid, connect_payload).await;

            // Wait for CONN_OK or CONN_ERR with timeout
            let connect_result = tokio::time::timeout(Duration::from_secs(15), async {
                while let Some(frame) = session_rx.recv().await {
                    match frame.frame_type {
                        FrameType::ConnectOk => return Ok(()),
                        FrameType::ConnectErr => {
                            let reason = String::from_utf8_lossy(&frame.payload).to_string();
                            return Err(reason);
                        }
                        _ => continue,
                    }
                }
                Err("channel closed".to_string())
            })
            .await;

            let stream = match connect_result {
                Ok(Ok(())) => match proto.reply_success(relay_addr).await {
                    Ok(s) => s,
                    Err(e) => {
                        debug!("[{}] Failed to send SOCKS5 UDP reply: {}", sid, e);
                        mux.send(FrameType::Close, sid, Vec::new()).await;
                        mux.drop_session(sid);
                        return;
                    }
                },
                Ok(Err(reason)) => {
                    warn!("[{}] Remote UDP associate failed: {}", sid, reason);
                    let _ = proto.reply_error(&ReplyError::GeneralFailure).await;
                    mux.drop_session(sid);
                    return;
                }
                Err(_) => {
                    warn!("[{}] UDP associate timeout", sid);
                    let _ = proto.reply_error(&ReplyError::TtlExpired).await;
                    mux.drop_session(sid);
                    return;
                }
            };

            info!("[{}] UDP ASSOCIATE ready on {}", sid, relay_addr);
            relay_udp_client(sid, udp_socket, stream, mux, session_rx).await;
        }
        _ => {
            let _ = proto.reply_error(&ReplyError::CommandNotSupported).await;
            mux.drop_session(sid);
        }
    }
}

/// Wait for a path to the server, then recall the identity and return sig_pub_bytes.
async fn wait_for_path(node: &RnsNode, dest_hash: &[u8; 16]) -> [u8; 32] {
    loop {
        if !ensure_path(node, dest_hash, 30).await {
            warn!("Path not found, requesting again...");
            continue;
        }
        if let Some(sig_pub) = recall_sig_pub(node, dest_hash) {
            info!("Path found, identity recalled");
            return sig_pub;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}
