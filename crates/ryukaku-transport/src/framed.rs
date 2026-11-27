use ryukaku_proto::{
    MAX_FRAME_BYTES, ProtoError, WireMessage, decode_frame_body, encode_frame_parts,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};

use crate::TransportError;

/// Bounded length-prefixed JSON frame reader (rejects frames > 2 MiB before allocation).
#[derive(Debug)]
pub struct FramedReader<R> {
    inner: R,
}

impl<R: AsyncRead + Unpin> FramedReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner }
    }

    pub async fn recv(&mut self) -> Result<Option<WireMessage>, TransportError> {
        recv_frame(&mut self.inner).await
    }
}

/// Bounded length-prefixed JSON frame writer (writes header + payload without double-copying).
#[derive(Debug)]
pub struct FramedWriter<W> {
    inner: W,
}

impl<W: AsyncWrite + Unpin> FramedWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner }
    }

    pub async fn send(&mut self, msg: &WireMessage) -> Result<(), TransportError> {
        send_frame(&mut self.inner, msg).await
    }
}

/// Bounded length-prefixed JSON frame reader/writer (rejects frames > 2 MiB before allocation).
#[derive(Debug)]
pub struct FramedStream<S> {
    inner: S,
}

impl<S> FramedStream<S> {
    pub fn new(inner: S) -> Self {
        Self { inner }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S> FramedStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pub fn split(self) -> (FramedReader<ReadHalf<S>>, FramedWriter<WriteHalf<S>>) {
        let (r, w) = tokio::io::split(self.inner);
        (FramedReader::new(r), FramedWriter::new(w))
    }

    pub async fn send(&mut self, msg: &WireMessage) -> Result<(), TransportError> {
        send_frame(&mut self.inner, msg).await
    }

    pub async fn recv(&mut self) -> Result<Option<WireMessage>, TransportError> {
        recv_frame(&mut self.inner).await
    }
}

async fn send_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &WireMessage,
) -> Result<(), TransportError> {
    let (hdr, payload) = encode_frame_parts(msg)?;
    writer.write_all(&hdr).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

async fn recv_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<WireMessage>, TransportError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(TransportError::Io(e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(TransportError::Proto(ProtoError::InvalidFrame(
            "zero-length frame".to_owned(),
        )));
    }
    if len > MAX_FRAME_BYTES {
        return Err(TransportError::Proto(ProtoError::FrameTooLarge {
            len,
            max: MAX_FRAME_BYTES,
        }));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    let msg = decode_frame_body(&body)?;
    Ok(Some(msg))
}
