use crate::{ProtoError, WireMessage};

/// Strict maximum frame payload size (2 MiB) to bound memory allocation per connection.
pub const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// Encodes a wire message into `(len_be_4bytes, payload_bytes)` without copying the payload
/// into a second heap buffer.
pub fn encode_frame_parts(msg: &WireMessage) -> Result<([u8; 4], Vec<u8>), ProtoError> {
    let payload = serde_json::to_vec(msg).map_err(|e| ProtoError::Json(e.to_string()))?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge {
            len: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| ProtoError::FrameTooLarge {
        len: payload.len(),
        max: MAX_FRAME_BYTES,
    })?;
    Ok((len_u32.to_be_bytes(), payload))
}

pub fn encode_frame(msg: &WireMessage) -> Result<Vec<u8>, ProtoError> {
    let (hdr, payload) = encode_frame_parts(msg)?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&hdr);
    frame.extend_from_slice(&payload);
    Ok(frame)
}

pub fn decode_frame_body(payload: &[u8]) -> Result<WireMessage, ProtoError> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge {
            len: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    serde_json::from_slice(payload).map_err(|e| ProtoError::InvalidFrame(e.to_string()))
}
