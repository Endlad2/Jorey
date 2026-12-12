// KCP wire format, with a byte-stream adapter for SOCKS5 over loopback UDP.
use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use anyhow::{ensure, Result};
use tokio::{
    io::{self, AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::mpsc,
    time::{self, Instant},
};

use crate::{session::Client, socks};

const PUSH: u8 = 81;
const ACK: u8 = 82;
const ASK: u8 = 83;
const TELL: u8 = 84;
const HEADER: usize = 24;
const MTU: usize = 1400;
const WINDOW: u16 = 64;
const IDLE: Duration = Duration::from_secs(90);

struct Header {
    conv: u32,
    cmd: u8,
    wnd: u16,
    ts: u32,
    sn: u32,
    una: u32,
    length: usize,
}

impl Header {
    fn parse(packet: &[u8]) -> Result<Self> {
        ensure!(packet.len() >= HEADER, "truncated KCP header");
        let u32_at = |offset| u32::from_le_bytes(packet[offset..offset + 4].try_into().unwrap());
        Ok(Self {
            conv: u32_at(0),
            cmd: packet[4],
            wnd: u16::from_le_bytes(packet[6..8].try_into()?),
            ts: u32_at(8),
            sn: u32_at(12),
            una: u32_at(16),
            length: u32_at(20) as usize,
        })
    }

    fn encode(&self, payload: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER + payload.len());
        bytes.extend(self.conv.to_le_bytes());
        bytes.extend([self.cmd, 0]); // Each outgoing PUSH is one complete KCP message.
        bytes.extend(self.wnd.to_le_bytes());
        bytes.extend(self.ts.to_le_bytes());
        bytes.extend(self.sn.to_le_bytes());
        bytes.extend(self.una.to_le_bytes());
        bytes.extend((payload.len() as u32).to_le_bytes());
        bytes.extend(payload);
        bytes
    }
}

fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

struct Sent {
    payload: Vec<u8>,
    last: u32,
    attempts: u8,
}

struct State {
    conv: u32,
    next_send: u32,
    next_read: u32,
    max_remote: u16,
    receiving: BTreeMap<u32, Vec<u8>>,
    pending: BTreeMap<u32, Sent>,
    last_probe: u32,
}

impl State {
    fn new(conv: u32) -> Self {
        Self {
            conv,
            next_send: 0,
            next_read: 0,
            max_remote: WINDOW,
            receiving: BTreeMap::new(),
            pending: BTreeMap::new(),
            last_probe: 0,
        }
    }

    fn packet(&self, cmd: u8, sn: u32, ts: u32, data: &[u8]) -> Vec<u8> {
        Header {
            conv: self.conv,
            cmd,
            wnd: WINDOW - self.receiving.len() as u16,
            ts,
            sn,
            una: self.next_read,
            length: data.len(),
        }
        .encode(data)
    }

    fn input(&mut self, mut datagram: &[u8]) -> Result<Vec<Vec<u8>>> {
        let mut replies = Vec::new();
        while !datagram.is_empty() {
            let header = Header::parse(datagram)?;
            ensure!(
                header.conv == self.conv
                    && header.length <= MTU - HEADER
                    && datagram.len() >= HEADER + header.length,
                "invalid KCP segment"
            );
            let (segment, rest) = datagram.split_at(HEADER + header.length);
            datagram = rest;
            self.max_remote = header.wnd;
            if !before(self.next_send, header.una) {
                self.pending.retain(|sn, _| !before(*sn, header.una));
            }
            match header.cmd {
                PUSH => {
                    let distance = header.sn.wrapping_sub(self.next_read);
                    if distance < u32::from(WINDOW) {
                        self.receiving
                            .entry(header.sn)
                            .or_insert_with(|| segment[HEADER..].to_vec());
                    }
                    if distance < u32::from(WINDOW) || before(header.sn, self.next_read) {
                        replies.push(self.packet(ACK, header.sn, header.ts, &[]));
                    }
                }
                ACK => {
                    self.pending.remove(&header.sn);
                }
                ASK => replies.push(self.packet(TELL, 0, 0, &[])),
                TELL => {}
                _ => anyhow::bail!("unknown KCP opcode"),
            }
        }
        Ok(replies)
    }

    fn receive(&mut self) -> Option<Vec<u8>> {
        let payload = self.receiving.remove(&self.next_read)?;
        self.next_read = self.next_read.wrapping_add(1);
        Some(payload)
    }

    fn can_send(&self) -> bool {
        self.pending.len() < usize::from(WINDOW.min(self.max_remote))
            && self
                .pending
                .keys()
                .all(|sequence| self.next_send.wrapping_sub(*sequence) < u32::from(WINDOW))
    }

    fn send(&mut self, data: &[u8], now: u32) -> Vec<u8> {
        let sequence = self.next_send;
        self.next_send = sequence.wrapping_add(1);
        self.pending.insert(
            sequence,
            Sent {
                payload: data.to_vec(),
                last: now,
                attempts: 0,
            },
        );
        self.packet(PUSH, sequence, now, data)
    }

    fn tick(&mut self, now: u32) -> Result<Vec<Vec<u8>>> {
        let mut outgoing = Vec::new();
        if self.max_remote == 0 && now.wrapping_sub(self.last_probe) >= 1_000 {
            self.last_probe = now;
            outgoing.push(self.packet(ASK, 0, 0, &[]));
        }
        let conv = self.conv;
        let wnd = WINDOW - self.receiving.len() as u16;
        let una = self.next_read;
        for (&sn, sent) in &mut self.pending {
            if now.wrapping_sub(sent.last) >= (200 << sent.attempts.min(3)) {
                ensure!(sent.attempts < 12, "KCP peer stopped acknowledging");
                sent.attempts += 1;
                sent.last = now;
                outgoing.push(
                    Header {
                        conv,
                        cmd: PUSH,
                        wnd,
                        ts: now,
                        sn,
                        una,
                        length: sent.payload.len(),
                    }
                    .encode(&sent.payload),
                );
            }
        }
        Ok(outgoing)
    }
}

async fn peer(
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    conv: u32,
    mut packets: mpsc::Receiver<Vec<u8>>,
    client: Client,
) -> Result<()> {
    let (pipe, socks_pipe) = io::duplex(128 * 1024);
    let serve = tokio::spawn(async move { socks::serve(Box::new(socks_pipe), client).await });
    let _abort_on_exit = AbortOnDrop(serve.abort_handle());
    let mut pipe = pipe;
    let mut kcp = State::new(conv);
    let start = Instant::now();
    let mut last_input = start;
    let mut tick = time::interval(Duration::from_millis(20));
    tick.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
    let mut buffer = [0; MTU - HEADER];
    let mut eof = false;
    loop {
        if eof && kcp.pending.is_empty() {
            return Ok(());
        }
        let now = || start.elapsed().as_millis() as u32;
        tokio::select! {
            item = packets.recv() => {
                let Some(packet) = item else { return Ok(()) };
                let replies = kcp.input(&packet)?;
                last_input = Instant::now();
                for reply in replies {
                    socket.send_to(&reply, peer).await?;
                }
                let had_data = kcp.receiving.contains_key(&kcp.next_read);
                while let Some(data) = kcp.receive() {
                    time::timeout(Duration::from_secs(25), pipe.write_all(&data)).await??;
                }
                if had_data {
                    socket.send_to(&kcp.packet(TELL, 0, 0, &[]), peer).await?;
                }
            }
            result = pipe.read(&mut buffer), if !eof && kcp.can_send() => {
                let size = result?;
                eof = size == 0;
                if !eof {
                    let packet = kcp.send(&buffer[..size], now());
                    socket.send_to(&packet, peer).await?;
                }
            }
            _ = tick.tick() => {
                ensure!(last_input.elapsed() < IDLE, "KCP peer timed out");
                for datagram in kcp.tick(now())? {
                    socket.send_to(&datagram, peer).await?;
                }
            }
        }
    }
}

struct AbortOnDrop(tokio::task::AbortHandle);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub async fn listen(socket: UdpSocket, client: Client) -> Result<()> {
    let socket = Arc::new(socket);
    let mut sessions = HashMap::<(SocketAddr, u32), mpsc::Sender<Vec<u8>>>::new();
    let mut buffer = [0; MTU + 1];
    loop {
        let (size, address) = socket.recv_from(&mut buffer).await?;
        if !address.ip().is_loopback() || size > MTU {
            continue;
        }
        let bytes = &buffer[..size];
        let Ok(header) = Header::parse(bytes) else {
            continue;
        };
        let key = (address, header.conv);
        if sessions.get(&key).is_some_and(|sender| sender.is_closed()) {
            sessions.remove(&key);
        }
        if let Some(sender) = sessions.get(&key) {
            let _ = sender.try_send(bytes.to_vec());
            continue;
        }
        if header.cmd != PUSH || header.sn != 0 || header.length == 0 {
            continue;
        }
        if sessions.len() >= 128 {
            sessions.retain(|_, sender| !sender.is_closed());
            if sessions.len() >= 128 {
                continue;
            }
        }
        let (sender, receiver) = mpsc::channel(128);
        sender.try_send(bytes.to_vec())?;
        sessions.insert(key, sender);
        let socket = Arc::clone(&socket);
        let client = client.clone();
        tokio::spawn(async move {
            if let Err(error) = peer(socket, address, header.conv, receiver, client).await {
                eprintln!("KCP session ended: {error:#}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reorder_retransmit_and_discard_duplicates() {
        let (mut client, mut server) = (State::new(54), State::new(54));
        let dropped = client.send(b"hello", 0);
        let other = client.send(b"world", 1);
        for ack in server.input(&other).unwrap() {
            client.input(&ack).unwrap();
        }
        assert!(server.receive().is_none());
        let resends = client.tick(250).unwrap();
        assert_eq!(resends.len(), 1);
        for ack in server.input(&resends[0]).unwrap() {
            client.input(&ack).unwrap();
        }
        assert_eq!(server.receive().unwrap(), b"hello");
        assert_eq!(server.receive().unwrap(), b"world");
        server.input(&dropped).unwrap();
        assert!(server.receive().is_none());
        assert!(client.pending.is_empty());
    }
}
