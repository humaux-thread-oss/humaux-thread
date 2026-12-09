//! `worker::sandbox::frame` — Bounded transport for one length-prefixed CBOR body per process.
//! Depends-on: crates=[]; services=[]; env=[]; modules=[]
//! Called-by: [worker::sandbox, worker::sandbox::limits, worker::scan]
//! Invariants: [64 MiB ceiling; exactly one frame]
//! Spec: Baseline §4.3

use std::io::{self, Read, Write};

pub(super) const MAX_FRAME: u32 = 64 * 1024 * 1024;

pub(super) fn read(mut source: impl Read, cap: u32) -> io::Result<Vec<u8>> {
    let mut header = [0; 4];
    source.read_exact(&mut header)?;
    let len = u32::from_be_bytes(header);
    if len > cap.min(MAX_FRAME) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = Vec::new();
    (&mut source).take(u64::from(len)).read_to_end(&mut body)?;
    if body.len() != len as usize || source.read(&mut [0])? != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(body)
}

pub(super) fn write(mut sink: impl Write, body: &[u8], cap: u32) -> io::Result<()> {
    let len = u32::try_from(body.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    if len > cap.min(MAX_FRAME) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    sink.write_all(&len.to_be_bytes())?;
    sink.write_all(body)?;
    sink.flush()
}
