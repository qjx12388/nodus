use bytes::{BufMut, BytesMut};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::io::{Read, Write};

use crate::error::{MoshError, Result};
use crate::ocb3::{ocb3_decrypt, ocb3_encrypt};

pub const DIRECTION_TO_SERVER: u64 = 0;
pub const DIRECTION_TO_CLIENT: u64 = 1 << 63;
const SEQ_MASK: u64 = (1u64 << 63) - 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoshPacketHeader {
    pub from_server: bool,
    pub seq: u64,
    pub timestamp_ms: u16,
    pub timestamp_reply_ms: u16,
}

/// Pure-Rust wire-compatible `TransportInstruction` (Mosh `transportinstruction.proto`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TransportInstruction {
    pub protocol_version: Option<u32>,
    pub old_num: Option<u64>,
    pub new_num: Option<u64>,
    pub ack_num: Option<u64>,
    pub throwaway_num: Option<u64>,
    pub diff: Option<Vec<u8>>,
    pub chaff: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserAction {
    Keystroke(Vec<u8>),
    Resize { cols: u32, rows: u32 },
}

pub fn encode_user_message(actions: &[UserAction]) -> Vec<u8> {
    // Mosh ClientBuffers::UserMessage: repeated Instruction instruction = 1;
    // Instruction: optional Keystroke keystroke = 2; optional ResizeMessage resize = 3;
    let mut out = Vec::new();
    for action in actions {
        let mut instr = Vec::new();
        match action {
            UserAction::Keystroke(bytes) => {
                // Keystroke: optional bytes keys = 4
                let mut ks = Vec::new();
                write_bytes_field(&mut ks, 4, bytes);
                write_bytes_field(&mut instr, 2, &ks);
            }
            UserAction::Resize { cols, rows } => {
                // ResizeMessage: optional int32 width = 5; optional int32 height = 6;
                let mut rs = Vec::new();
                write_varint_field(&mut rs, 5, *cols as u64);
                write_varint_field(&mut rs, 6, *rows as u64);
                write_bytes_field(&mut instr, 3, &rs);
            }
        }
        write_bytes_field(&mut out, 1, &instr);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedHostMessage {
    pub bytes: Option<Vec<u8>>,
    pub resize: Option<(u32, u32)>,
}

pub fn decode_host_message(data: &[u8]) -> Result<Vec<DecodedHostMessage>> {
    // HostMessage: repeated Instruction instruction = 1;
    // Instruction: HostBytes (field 2: optional bytes hoststring = 4), ResizeMessage (field 3: width=5, height=6)
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let (field, wire) = read_tag(data, &mut pos)?;
        if field == 1 && wire == 2 {
            let instr = read_bytes(data, &mut pos)?;
            let mut ipos = 0;
            let mut hostbytes = None;
            let mut resize = None;
            while ipos < instr.len() {
                let (f2, w2) = read_tag(instr, &mut ipos)?;
                match (f2, w2) {
                    (2, 2) => {
                        let hb = read_bytes(instr, &mut ipos)?;
                        let mut hp = 0;
                        while hp < hb.len() {
                            let (hf, hw) = read_tag(hb, &mut hp)?;
                            if hf == 4 && hw == 2 {
                                hostbytes = Some(read_bytes(hb, &mut hp)?.to_vec());
                            } else {
                                skip_field(hb, &mut hp, hw)?;
                            }
                        }
                    }
                    (3, 2) => {
                        let rs = read_bytes(instr, &mut ipos)?;
                        let mut rp = 0;
                        let (mut w, mut h) = (0u32, 0u32);
                        while rp < rs.len() {
                            let (rf, rw) = read_tag(rs, &mut rp)?;
                            if rf == 5 && rw == 0 {
                                w = read_varint(rs, &mut rp)? as u32;
                            } else if rf == 6 && rw == 0 {
                                h = read_varint(rs, &mut rp)? as u32;
                            } else {
                                skip_field(rs, &mut rp, rw)?;
                            }
                        }
                        resize = Some((w, h));
                    }
                    _ => skip_field(instr, &mut ipos, w2)?,
                }
            }
            out.push(DecodedHostMessage {
                bytes: hostbytes,
                resize,
            });
        } else {
            skip_field(data, &mut pos, wire)?;
        }
    }
    Ok(out)
}

pub fn encode_host_message_bytes(payload: &[u8]) -> Vec<u8> {
    let mut hb = Vec::new();
    write_bytes_field(&mut hb, 4, payload);
    let mut instr = Vec::new();
    write_bytes_field(&mut instr, 2, &hb);
    let mut out = Vec::new();
    write_bytes_field(&mut out, 1, &instr);
    out
}

impl TransportInstruction {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(v) = self.protocol_version {
            write_varint_field(&mut out, 1, v as u64);
        }
        if let Some(v) = self.old_num {
            write_varint_field(&mut out, 2, v);
        }
        if let Some(v) = self.new_num {
            write_varint_field(&mut out, 3, v);
        }
        if let Some(v) = self.ack_num {
            write_varint_field(&mut out, 4, v);
        }
        if let Some(v) = self.throwaway_num {
            write_varint_field(&mut out, 5, v);
        }
        if let Some(d) = &self.diff {
            write_bytes_field(&mut out, 6, d);
        }
        if let Some(c) = &self.chaff {
            write_bytes_field(&mut out, 7, c);
        }
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut instr = Self::default();
        let mut pos = 0;
        while pos < data.len() {
            let (field, wire) = read_tag(data, &mut pos)?;
            match (field, wire) {
                (1, 0) => instr.protocol_version = Some(read_varint(data, &mut pos)? as u32),
                (2, 0) => instr.old_num = Some(read_varint(data, &mut pos)?),
                (3, 0) => instr.new_num = Some(read_varint(data, &mut pos)?),
                (4, 0) => instr.ack_num = Some(read_varint(data, &mut pos)?),
                (5, 0) => instr.throwaway_num = Some(read_varint(data, &mut pos)?),
                (6, 2) => instr.diff = Some(read_bytes(data, &mut pos)?.to_vec()),
                (7, 2) => instr.chaff = Some(read_bytes(data, &mut pos)?.to_vec()),
                _ => skip_field(data, &mut pos, wire)?,
            }
        }
        Ok(instr)
    }
}

pub fn seal_mosh_datagram(
    key: &[u8; 16],
    from_server: bool,
    seq: u64,
    timestamp_ms: u16,
    timestamp_reply_ms: u16,
    instr: &TransportInstruction,
) -> Result<Vec<u8>> {
    let dir_seq = (seq & SEQ_MASK)
        | if from_server {
            DIRECTION_TO_CLIENT
        } else {
            DIRECTION_TO_SERVER
        };

    // 12-byte OCB nonce: [0,0,0,0] || big-endian dir_seq (8 bytes)
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&dir_seq.to_be_bytes());

    let encoded_instr = instr.encode();
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(&encoded_instr)?;
    let compressed = encoder.finish()?;

    let mut fragment = Vec::with_capacity(4 + compressed.len());
    fragment.extend_from_slice(&timestamp_ms.to_be_bytes());
    fragment.extend_from_slice(&timestamp_reply_ms.to_be_bytes());
    fragment.extend_from_slice(&compressed);

    let ct = ocb3_encrypt(key, &nonce, &[], &fragment)?;

    let mut packet = BytesMut::with_capacity(8 + ct.len());
    packet.put_u64(dir_seq);
    packet.extend_from_slice(&ct);
    Ok(packet.to_vec())
}

pub fn open_mosh_datagram(
    key: &[u8; 16],
    packet: &[u8],
) -> Result<(MoshPacketHeader, TransportInstruction)> {
    if packet.len() < 8 + 16 + 4 {
        return Err(MoshError::Protocol("packet too short".into()));
    }
    let dir_seq = u64::from_be_bytes(packet[..8].try_into().expect("8 bytes"));
    let from_server = (dir_seq & DIRECTION_TO_CLIENT) != 0;
    let seq = dir_seq & SEQ_MASK;

    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&dir_seq.to_be_bytes());

    let fragment = ocb3_decrypt(key, &nonce, &[], &packet[8..])?;
    if fragment.len() < 4 {
        return Err(MoshError::Protocol("fragment missing timestamps".into()));
    }
    let timestamp_ms = u16::from_be_bytes([fragment[0], fragment[1]]);
    let timestamp_reply_ms = u16::from_be_bytes([fragment[2], fragment[3]]);

    let mut decoder = ZlibDecoder::new(&fragment[4..]);
    let mut uncompressed = Vec::new();
    decoder.read_to_end(&mut uncompressed)?;
    let instr = TransportInstruction::decode(&uncompressed)?;

    Ok((
        MoshPacketHeader {
            from_server,
            seq,
            timestamp_ms,
            timestamp_reply_ms,
        },
        instr,
    ))
}

fn write_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let byte = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            out.push(byte);
            break;
        } else {
            out.push(byte | 0x80);
        }
    }
}

fn write_varint_field(out: &mut Vec<u8>, field: u32, val: u64) {
    write_varint(out, (field << 3) as u64);
    write_varint(out, val);
}

fn write_bytes_field(out: &mut Vec<u8>, field: u32, data: &[u8]) {
    write_varint(out, ((field << 3) | 2) as u64);
    write_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= data.len() || shift >= 64 {
            return Err(MoshError::Protocol("truncated varint".into()));
        }
        let b = data[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

fn read_tag(data: &[u8], pos: &mut usize) -> Result<(u32, u8)> {
    let v = read_varint(data, pos)?;
    Ok(((v >> 3) as u32, (v & 0x07) as u8))
}

fn read_bytes<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let len = read_varint(data, pos)? as usize;
    if *pos + len > data.len() {
        return Err(MoshError::Protocol("truncated bytes field".into()));
    }
    let slice = &data[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

fn skip_field(data: &[u8], pos: &mut usize, wire: u8) -> Result<()> {
    match wire {
        0 => {
            read_varint(data, pos)?;
            Ok(())
        }
        1 => {
            if *pos + 8 > data.len() {
                return Err(MoshError::Protocol("truncated 64-bit field".into()));
            }
            *pos += 8;
            Ok(())
        }
        2 => {
            read_bytes(data, pos)?;
            Ok(())
        }
        5 => {
            if *pos + 4 > data.len() {
                return Err(MoshError::Protocol("truncated 32-bit field".into()));
            }
            *pos += 4;
            Ok(())
        }
        _ => Err(MoshError::Protocol(format!("unsupported wire type {wire}"))),
    }
}
