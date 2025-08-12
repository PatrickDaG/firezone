use aya_ebpf::{
    cty::c_void,
    helpers::{bpf_xdp_adjust_tail, bpf_xdp_load_bytes, bpf_xdp_store_bytes},
    programs::XdpContext,
};
use network_types::{
    eth::EthHdr,
    ip::{Ipv4Hdr, Ipv6Hdr},
    udp::UdpHdr,
};

use crate::{channel_data::CdHdr, error::Error};

/// Public wrappers
#[inline(always)]
pub fn add_channel_data_header_ipv4(ctx: &XdpContext, header: CdHdr) -> Result<(), Error> {
    move_payload::<{ Ipv4Hdr::LEN }, { -(CdHdr::LEN as i32) }>(ctx, Some(&header))
}

#[inline(always)]
pub fn add_channel_data_header_ipv6(ctx: &XdpContext, header: CdHdr) -> Result<(), Error> {
    move_payload::<{ Ipv6Hdr::LEN }, { -(CdHdr::LEN as i32) }>(ctx, Some(&header))
}

#[inline(always)]
pub fn remove_channel_data_header_ipv4(ctx: &XdpContext) -> Result<(), Error> {
    move_payload::<{ Ipv4Hdr::LEN }, { CdHdr::LEN as i32 }>(ctx, None)
}

#[inline(always)]
pub fn remove_channel_data_header_ipv6(ctx: &XdpContext) -> Result<(), Error> {
    move_payload::<{ Ipv6Hdr::LEN }, { CdHdr::LEN as i32 }>(ctx, None)
}

/// Single entry point to add/remove bytes at the start of the UDP payload using only adjust_tail.
/// - `delta < 0`: add `-delta` bytes (extend tail, slide payload toward tail, optionally write header)
/// - `delta > 0`: remove `delta` bytes (slide payload toward head, then shrink tail)
#[inline(always)]
pub fn move_payload<const IP_HEADER_LEN: usize, const DELTA: i32>(
    ctx: &XdpContext,
    header: Option<&CdHdr>,
) -> Result<(), Error> {
    if DELTA < 0 {
        slide_backward_and_extend::<IP_HEADER_LEN, DELTA>(ctx, header)
    } else {
        slide_forward_and_shrink::<IP_HEADER_LEN, DELTA>(ctx)
    }
}

/* -------------------- Implementation Helpers -------------------- */

#[inline(always)]
fn payload_offset<const IP_HEADER_LEN: usize>() -> usize {
    EthHdr::LEN + IP_HEADER_LEN + UdpHdr::LEN
}

/// Small, stack-safe copy: N must be <= 64 (kept out-of-line to avoid stack blow-up).
#[inline(never)]
fn copy_n<const N: usize>(ctx: &XdpContext, src: usize, dst: usize) -> Result<(), Error> {
    let mut buf = [0u8; N];
    let p = buf.as_mut_ptr() as *mut c_void;

    let r1 = unsafe { bpf_xdp_load_bytes(ctx.ctx, src as u32, p, N as u32) };
    if r1 < 0 {
        return Err(Error::XdpLoadBytesFailed(r1));
    }
    let r2 = unsafe { bpf_xdp_store_bytes(ctx.ctx, dst as u32, p, N as u32) };
    if r2 < 0 {
        return Err(Error::XdpStoreBytesFailed(r2));
    }
    Ok(())
}

/// Copy fixed 64-byte chunks (out-of-line to avoid stack blow-up).
#[inline(never)]
fn copy_64(ctx: &XdpContext, src: usize, dst: usize) -> Result<(), Error> {
    copy_n::<64>(ctx, src, dst)
}

/// Copy any remaining bytes after 64-byte chunks using greedy fixed sizes.
#[inline(never)]
fn copy_remainder(
    ctx: &XdpContext,
    src: usize,
    dst: usize,
    n: usize,
) -> Result<(), Error> {
    let mut src = src;
    let mut dst = dst;
    let mut remaining = n;
    
    if remaining >= 32 {
        copy_n::<32>(ctx, src, dst)?;
        src += 32;
        dst += 32;
        remaining -= 32;
    }
    if remaining >= 16 {
        copy_n::<16>(ctx, src, dst)?;
        src += 16;
        dst += 16;
        remaining -= 16;
    }
    if remaining >= 8 {
        copy_n::<8>(ctx, src, dst)?;
        src += 8;
        dst += 8;
        remaining -= 8;
    }
    if remaining >= 4 {
        copy_n::<4>(ctx, src, dst)?;
        src += 4;
        dst += 4;
        remaining -= 4;
    }
    if remaining >= 2 {
        copy_n::<2>(ctx, src, dst)?;
        src += 2;
        dst += 2;
        remaining -= 2;
    }
    if remaining >= 1 {
        copy_n::<1>(ctx, src, dst)?;
    }
    Ok(())
}

/* -------------------- ADD path (delta < 0) -------------------- */

/// Extend tail by `add`, slide payload toward tail by `add`, and optionally write `header`.
#[inline(never)]
fn slide_backward_and_extend<const IP_HEADER_LEN: usize, const DELTA: i32>(
    ctx: &XdpContext,
    header: Option<&CdHdr>,
) -> Result<(), Error> {
    const MTU: usize = 1500;
    let data_start = ctx.data();
    let data_end = ctx.data_end();
    let off = payload_offset::<IP_HEADER_LEN>();
    let payload_len = data_end - data_start - off;

    // DELTA is negative for add, so negate it to get the positive add value
    let add = (-DELTA) as usize;

    // Sanity/bounds for verifier
    if data_start + off > data_end {
        return Err(Error::PacketTooLong);
    }

    // Extend the packet to make room at the tail
    let ret = unsafe { bpf_xdp_adjust_tail(ctx.ctx, -DELTA) };
    if ret < 0 {
        return Err(Error::XdpAdjustTailFailed(ret));
    }

    // Slide payload toward tail (copy descending to avoid overlap overwrite)
    let mut remaining = payload_len;
    let mut loops = 0usize;
    let max_loops = (MTU - off) / 64 + 2;  // Conservative bound based on 64-byte chunks

    // Copy 64-byte chunks first
    while remaining >= 64 && loops <= max_loops {
        let src = off + remaining - 64;
        let dst = src + add;
        copy_64(ctx, src, dst)?;
        remaining -= 64;
        loops += 1;
    }

    // Copy any remaining bytes
    if remaining > 0 && loops <= max_loops {
        let src = off;
        let dst = src + add;
        copy_remainder(ctx, src, dst, remaining)?;
    }

    // Write header if requested
    if let Some(h) = header {
        let p = h as *const _ as *mut c_void;
        let r = unsafe { bpf_xdp_store_bytes(ctx.ctx, off as u32, p, CdHdr::LEN as u32) };
        if r < 0 {
            return Err(Error::XdpStoreBytesFailed(r));
        }
    }

    Ok(())
}

/* -------------------- REMOVE path (delta > 0) -------------------- */

/// Slide payload toward head by `delta` and shrink tail by `delta`.
#[inline(never)]
fn slide_forward_and_shrink<const IP_HEADER_LEN: usize, const DELTA: i32>(
    ctx: &XdpContext,
) -> Result<(), Error> {
    const MTU: usize = 1500;

    let data_start = ctx.data();
    let data_end = ctx.data_end();
    let data_len = data_end - data_start;

    let off = payload_offset::<IP_HEADER_LEN>();

    // DELTA is positive for remove
    let delta = DELTA as usize;

    // Bounds: must have `delta` bytes available at payload start
    if data_start + off + delta > data_end {
        return Err(Error::PacketTooLong);
    }

    let total_payload = data_len - off;
    let mut moved = 0usize;
    let mut remaining = total_payload - delta;

    // Constant loop bound helps the verifier
    let max_loops = (MTU - off) / 64 + 2;  // Conservative bound based on 64-byte chunks
    let mut loops = 0usize;

    // Copy ascending: dst < src (memmove-safe overlap)
    // Copy 64-byte chunks first
    while remaining >= 64 && loops <= max_loops {
        let src = off + delta + moved;
        let dst = off + moved;
        copy_64(ctx, src, dst)?;
        moved += 64;
        remaining -= 64;
        loops += 1;
    }

    // Copy any remaining bytes
    if remaining > 0 && loops <= max_loops {
        let src = off + delta + moved;
        let dst = off + moved;
        copy_remainder(ctx, src, dst, remaining)?;
    }

    // Trim the now-unused bytes from the tail
    let ret = unsafe { bpf_xdp_adjust_tail(ctx.ctx, -DELTA) };
    if ret < 0 {
        return Err(Error::XdpAdjustTailFailed(ret));
    }

    Ok(())
}
