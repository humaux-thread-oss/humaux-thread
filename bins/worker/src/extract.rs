//! `worker::extract` — Local single-image PNG processing.
//! Depends-on: crates=[ciborium, png]; services=[]; env=[]; modules=[]
//! Called-by: [worker::sandbox]
//! Invariants: [one complete PNG is decoded inside the sandbox; the reply contains only dimensions]
//! Spec: ADR-0115 D-E; ADR-0119 D-A/D-B; M17-12

use ciborium::value::Value;
use std::io::Cursor;

const MAX_IMAGE_PIXELS: u64 = 40_000_000;

// C-M17-3: one CBOR byte string in, one CBOR [width, height] out.
pub(super) fn decode_png(frame: &[u8]) -> Option<Vec<u8>> {
    let mut input = Cursor::new(frame);
    let Value::Bytes(png) = ciborium::from_reader(&mut input).ok()? else {
        return None;
    };
    if input.position() != frame.len() as u64 {
        return None;
    }

    let mut decoder = png::Decoder::new(Cursor::new(png));
    decoder.set_ignore_text_chunk(true);
    decoder.set_ignore_iccp_chunk(true);
    let header = decoder.read_header_info().ok()?;
    let (width, height) = (header.width, header.height);
    if width == 0 || height == 0 || u64::from(width) * u64::from(height) > MAX_IMAGE_PIXELS {
        return None;
    }

    let mut reader = decoder.read_info().ok()?;
    if reader.info().animation_control.is_some() {
        return None;
    }
    // Reading rows validates the pixel stream without allocating a complete raster.
    reader.next_interlaced_row().ok()??;
    while reader.next_interlaced_row().ok()?.is_some() {}
    reader.finish().ok()?;

    let mut reply = Vec::new();
    ciborium::into_writer(&[width, height], &mut reply).ok()?;
    Some(reply)
}
