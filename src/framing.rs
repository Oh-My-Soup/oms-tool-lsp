//! Exact LSP 3.17 `Content-Length: <N>\r\n\r\n<UTF-8 JSON>` wire framing with strict
//! pre-allocation size enforcement so oversized frames never cause OOM.

use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::LspError;

/// Default hard cap on an LSP header block prior to `\r\n\r\n` (16 KiB).
pub const DEFAULT_MAX_HEADER_BYTES: usize = 16 * 1024;

/// Default hard cap on an LSP JSON-RPC body payload (16 MiB), checked BEFORE allocation.
pub const DEFAULT_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Encode a JSON value as a complete `Content-Length: <N>\r\n\r\n<UTF-8 JSON>` frame.
pub fn encode_lsp_frame(message: &Value, max_frame_bytes: usize) -> Result<Vec<u8>, LspError> {
    let body = serde_json::to_vec(message).map_err(|error| {
        LspError::Framing(format!("failed serializing JSON-RPC payload: {error}"))
    })?;
    if body.len() > max_frame_bytes {
        return Err(LspError::FrameTooLarge {
            content_length: body.len() as u64,
            max_frame_bytes,
        });
    }
    let header = format!("Content-Length: {}\r\n\r\n", body.len());
    let mut frame = Vec::with_capacity(header.len() + body.len());
    frame.extend_from_slice(header.as_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Write a single `Content-Length`-framed JSON-RPC message to `writer` and flush.
pub async fn write_lsp_frame<W>(
    writer: &mut W,
    message: &Value,
    max_frame_bytes: usize,
) -> Result<(), LspError>
where
    W: AsyncWrite + Unpin,
{
    let frame = encode_lsp_frame(message, max_frame_bytes)?;
    write_encoded_frame(writer, &frame).await
}

/// Write and flush a frame from [`encode_lsp_frame`].
pub(crate) async fn write_encoded_frame<W>(writer: &mut W, frame: &[u8]) -> Result<(), LspError>
where
    W: AsyncWrite + Unpin,
{
    writer
        .write_all(frame)
        .await
        .map_err(|error| LspError::Io(format!("failed writing LSP frame: {error}")))?;
    writer
        .flush()
        .await
        .map_err(|error| LspError::Io(format!("failed flushing LSP frame: {error}")))?;
    Ok(())
}

/// Read a single `Content-Length`-framed JSON-RPC message from `reader`.
///
/// Returns `Ok(None)` strictly on clean EOF before any header bytes of a new frame.
/// Enforces `max_header_bytes` while scanning for `\r\n\r\n` and validates
/// `Content-Length <= max_frame_bytes` **before** allocating the payload buffer.
pub async fn read_lsp_frame<R>(
    reader: &mut R,
    max_header_bytes: usize,
    max_frame_bytes: usize,
) -> Result<Option<Value>, LspError>
where
    R: AsyncBufRead + Unpin,
{
    let Some(header_bytes) = read_header_block(reader, max_header_bytes).await? else {
        return Ok(None);
    };

    let header_str = std::str::from_utf8(&header_bytes)
        .map_err(|error| LspError::Framing(format!("non-UTF-8 LSP header block: {error}")))?;

    let content_length = parse_content_length(header_str)?;

    // CRITICAL: Check frame cap BEFORE converting to usize or allocating any buffer!
    if content_length > max_frame_bytes as u64 {
        return Err(LspError::FrameTooLarge {
            content_length,
            max_frame_bytes,
        });
    }

    let body_len = usize::try_from(content_length).map_err(|_| LspError::FrameTooLarge {
        content_length,
        max_frame_bytes,
    })?;

    let mut body = vec![0u8; body_len];
    reader.read_exact(&mut body).await.map_err(|error| {
        LspError::TransportClosed(format!(
            "EOF or I/O error while reading {body_len}-byte LSP body: {error}"
        ))
    })?;

    let value: Value = serde_json::from_slice(&body).map_err(|error| {
        LspError::Framing(format!("invalid UTF-8 JSON in LSP frame body: {error}"))
    })?;
    Ok(Some(value))
}

/// Read header bytes up to `\r\n\r\n`, returning the header block (excluding the trailing
/// `\r\n\r\n`). Fails closed with [`LspError::HeaderTooLarge`] if `max_header_bytes` is exceeded.
async fn read_header_block<R>(
    reader: &mut R,
    max_header_bytes: usize,
) -> Result<Option<Vec<u8>>, LspError>
where
    R: AsyncBufRead + Unpin,
{
    let mut buf = Vec::with_capacity(64);
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|error| LspError::Io(format!("failed reading LSP stdout: {error}")))?;

        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(LspError::TransportClosed(
                "unexpected EOF inside incomplete LSP frame header".to_owned(),
            ));
        }

        for (idx, &byte) in available.iter().enumerate() {
            if buf.len() >= max_header_bytes {
                reader.consume(idx + 1);
                return Err(LspError::HeaderTooLarge { max_header_bytes });
            }
            buf.push(byte);
            if buf.ends_with(b"\r\n\r\n") {
                reader.consume(idx + 1);
                buf.truncate(buf.len() - 4);
                return Ok(Some(buf));
            }
        }

        let consumed = available.len();
        reader.consume(consumed);
    }
}

/// Parse `Content-Length` from an LSP header block, rejecting missing, duplicate,
/// negative, or malformed values.
pub fn parse_content_length(header_block: &str) -> Result<u64, LspError> {
    let mut found: Option<u64> = None;

    for raw_line in header_block.split("\r\n") {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(LspError::Framing(format!(
                "malformed LSP header line `{line}`"
            )));
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            if found.is_some() {
                return Err(LspError::Framing(
                    "duplicate Content-Length header in LSP frame".to_owned(),
                ));
            }
            let digits = value.trim();
            if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(LspError::Framing(format!(
                    "invalid Content-Length value `{digits}`"
                )));
            }
            // If number overflows u64, return u64::MAX so caller classifies it as FrameTooLarge!
            let parsed = digits.parse::<u64>().unwrap_or(u64::MAX);
            found = Some(parsed);
        }
    }

    found.ok_or_else(|| LspError::Framing("missing Content-Length header in LSP frame".to_owned()))
}

#[cfg(test)]
mod tests {
    use tokio::io::BufReader;

    use super::*;

    #[tokio::test]
    async fn roundtrips_valid_frame_and_rejects_oversize_before_alloc() {
        let msg = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "hello": "world" }
        });
        let encoded = encode_lsp_frame(&msg, 1024).expect("encode");
        assert!(encoded.starts_with(b"Content-Length: "));

        let mut reader = BufReader::new(&encoded[..]);
        let decoded = read_lsp_frame(&mut reader, 1024, 1024)
            .await
            .expect("decode")
            .expect("some");
        assert_eq!(decoded, msg);

        // Oversized frame advertising 1 TiB must fail immediately without OOM or body read.
        let huge = b"Content-Length: 1099511627776\r\n\r\n{}";
        let mut huge_reader = BufReader::new(&huge[..]);
        let err = read_lsp_frame(&mut huge_reader, 1024, 16 * 1024 * 1024)
            .await
            .expect_err("oversized Content-Length must fail closed");
        assert!(matches!(
            err,
            LspError::FrameTooLarge {
                content_length: 1_099_511_627_776,
                max_frame_bytes: 16_777_216
            }
        ));
    }
}
