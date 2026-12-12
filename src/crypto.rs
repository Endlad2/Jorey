use anyhow::{anyhow, ensure, Result};
use ring::{
    aead, hmac,
    rand::{SecureRandom, SystemRandom},
};

pub type Secret = [u8; 32];
pub const CONNECT: u8 = 1;
pub const READY: u8 = 2;
pub const DATA: u8 = 3;
pub const FIN: u8 = 4;
pub const REJECT: u8 = 5;

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow!("OS RNG failed"))?;
    Ok(bytes)
}

pub fn derive(psk: &Secret, label: &[u8], server: &Secret, client: &Secret) -> Secret {
    let key = hmac::Key::new(hmac::HMAC_SHA256, psk);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(b"jorey/v1/");
    ctx.update(label);
    ctx.update(server);
    ctx.update(client);
    ctx.sign().as_ref().try_into().expect("SHA256 tag length")
}

pub struct Cipher {
    key: aead::LessSafeKey,
    sequence: u64,
    magic: [u8; 4],
    padding: usize,
}

impl Cipher {
    pub fn new(key: Secret, magic: [u8; 4], padding: usize) -> Self {
        Self {
            key: aead::LessSafeKey::new(
                aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &key)
                    .expect("32-byte ChaCha20 key"),
            ),
            sequence: 0,
            magic,
            padding,
        }
    }

    fn nonce(&self) -> aead::Nonce {
        let mut bytes = [0; 12];
        bytes[4..].copy_from_slice(&self.sequence.to_be_bytes());
        aead::Nonce::assume_unique_for_key(bytes)
    }

    pub fn seal(&mut self, kind: u8, data: &[u8]) -> Result<Vec<u8>> {
        ensure!(self.sequence != u64::MAX, "send sequence exhausted");
        let length = u16::try_from(data.len())?;
        let mut payload = Vec::with_capacity(data.len() + self.padding + 23);
        payload.push(kind);
        payload.extend(length.to_be_bytes());
        payload.extend(data);
        if self.padding != 0 {
            let rounded = payload.len().next_multiple_of(self.padding);
            let start = payload.len();
            payload.resize(rounded, 0);
            SystemRandom::new()
                .fill(&mut payload[start..])
                .map_err(|_| anyhow!("OS RNG failed"))?;
        }
        self.key
            .seal_in_place_append_tag(self.nonce(), aead::Aad::from(self.magic), &mut payload)
            .map_err(|_| anyhow!("cannot encrypt record"))?;
        self.sequence += 1;
        let mut record = self.magic.to_vec();
        record.extend(payload);
        Ok(record)
    }

    pub fn open<'a>(&mut self, record: &'a mut [u8]) -> Result<(u8, &'a [u8])> {
        ensure!(
            self.sequence != u64::MAX && record.starts_with(&self.magic),
            "invalid record prefix"
        );
        let plain = self
            .key
            .open_in_place(self.nonce(), aead::Aad::from(self.magic), &mut record[4..])
            .map_err(|_| anyhow!("invalid record authentication"))?;
        self.sequence += 1;
        let [kind, hi, lo, ..] = plain else {
            anyhow::bail!("truncated record")
        };
        let length = usize::from(u16::from_be_bytes([*hi, *lo]));
        let kind = *kind;
        Ok((
            kind,
            plain
                .get(3..3 + length)
                .ok_or_else(|| anyhow!("invalid data size"))?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_tampering_wrong_key_and_replay() {
        let marker = *b"test";
        let mut tx = Cipher::new([1; 32], marker, 64);
        let mut rx = Cipher::new([1; 32], marker, 64);
        let mut wrong = Cipher::new([2; 32], marker, 64);
        let packet = tx.seal(DATA, b"example").unwrap();
        let mut tampered = packet.clone();
        tampered[6] ^= 1;
        assert!(wrong.open(&mut packet.clone()).is_err());
        assert!(rx.open(&mut tampered).is_err());
        assert_eq!(
            rx.open(&mut packet.clone()).unwrap(),
            (DATA, &b"example"[..])
        );
        assert!(rx.open(&mut packet.clone()).is_err());
    }
}
