use aya_ebpf::{
    cty::c_void,
    helpers::{bpf_xdp_adjust_tail, bpf_xdp_load_bytes, bpf_xdp_store_bytes},
    programs::XdpContext,
};
use aya_log_ebpf::*;
use network_types::{
    eth::EthHdr,
    ip::{Ipv4Hdr, Ipv6Hdr},
    udp::UdpHdr,
};

use crate::{channel_data::CdHdr, error::Error};

// We only process packets from the Internet
const MTU: usize = 1500;

// How many bytes at a time to shift the payload when adding / removing channel data headers
const CHUNK_SIZE: usize = 32;

#[inline(always)]
pub fn add_channel_data_header_ipv4(ctx: &XdpContext, header: CdHdr) -> Result<(), Error> {
    add_channel_data_header::<{ Ipv4Hdr::LEN }>(ctx, header)
}

#[inline(always)]
pub fn add_channel_data_header_ipv6(ctx: &XdpContext, header: CdHdr) -> Result<(), Error> {
    add_channel_data_header::<{ Ipv6Hdr::LEN }>(ctx, header)
}

#[inline(always)]
pub fn remove_channel_data_header_ipv4(ctx: &XdpContext) -> Result<(), Error> {
    remove_channel_data_header::<{ Ipv4Hdr::LEN }>(ctx)
}

#[inline(always)]
pub fn remove_channel_data_header_ipv6(ctx: &XdpContext) -> Result<(), Error> {
    remove_channel_data_header::<{ Ipv6Hdr::LEN }>(ctx)
}

/// Adds a channel data header to the UDP payload by extending the packet at the tail
/// and shifting the UDP payload backwards in 32-byte chunks (plus a small tail).
#[inline(always)]
fn add_channel_data_header<const IP_HEADER_LEN: usize>(
    ctx: &XdpContext,
    header: CdHdr,
) -> Result<(), Error> {
    let data_start = ctx.data();
    let data_end = ctx.data_end();
    let payload_offset = EthHdr::LEN + IP_HEADER_LEN + UdpHdr::LEN;
    let payload_len = data_end - data_start - payload_offset;

    // Sanity check to help verifier
    if data_start + payload_offset > data_end {
        return Err(Error::PacketTooLong);
    }

    // Constant loop bound to help verifier
    let max_iterations = (MTU - payload_offset) / CHUNK_SIZE + 1;

    // Extend the packet to make room for the header
    let ret = unsafe { bpf_xdp_adjust_tail(ctx.ctx, CdHdr::LEN as i32) };
    if ret < 0 {
        return Err(Error::XdpAdjustTailFailed(ret));
    }

    // Move full 32-byte blocks from end to start
    let mut remaining = payload_len;
    let mut loop_count = 0;

    while remaining >= CHUNK_SIZE && loop_count <= max_iterations {
        let src = payload_offset + remaining - CHUNK_SIZE;
        let dst = src + CdHdr::LEN;

        copy_n::<32>(ctx, src, dst)?;

        remaining -= CHUNK_SIZE;
        loop_count += 1;
    }

    // Tail: move remaining 1..31 bytes using fixed constants {16,8,4,2,1}
    if remaining > 0 && loop_count < max_iterations {
        let mut src = payload_offset;
        let mut dst = src + CdHdr::LEN;

        tail_copy(ctx, &mut src, &mut dst, remaining)?;
    }

    // Write the channel data header at the start of the UDP payload
    write_header_at_offset(ctx, &header, payload_offset as u32)
}

/// Removes a channel data header from the UDP payload by shifting the payload forward
/// in 32-byte chunks (plus a small tail) and then shrinking the packet at the tail.
#[inline(always)]
fn remove_channel_data_header<const IP_HEADER_LEN: usize>(ctx: &XdpContext) -> Result<(), Error> {
    let data_start = ctx.data();
    let data_end = ctx.data_end();
    let payload_offset = EthHdr::LEN + IP_HEADER_LEN + UdpHdr::LEN;
    let payload_len = data_end - data_start - payload_offset;

    // Sanity check to help verifier
    if data_start + payload_offset > data_end {
        return Err(Error::PacketTooLong);
    }

    // Constant loop bound to help verifier
    let max_iterations = (MTU / payload_offset) / CHUNK_SIZE + 1;

    // Copy forward over the header space
    let mut processed = 0;
    let mut loop_count = 0;

    // Full 32-byte blocks
    while (processed + CHUNK_SIZE) <= payload_len && loop_count <= max_iterations {
        let src = payload_offset + CdHdr::LEN + processed;
        let dst = src - CdHdr::LEN;

        copy_n::<32>(ctx, src, dst)?;

        processed += CHUNK_SIZE;
        loop_count += 1;
    }

    // Tail 1..31 bytes
    let remaining = payload_len - processed;
    if remaining > 0 && loop_count < max_iterations {
        let mut src = payload_offset + CdHdr::LEN + processed;
        let mut dst = src - CdHdr::LEN;

        tail_copy(ctx, &mut src, &mut dst, remaining)?;
    }

    // Shrink the packet to remove the now-unused space
    let ret = unsafe { bpf_xdp_adjust_tail(ctx.ctx, -(CdHdr::LEN as i32)) };
    if ret < 0 {
        return Err(Error::XdpAdjustTailFailed(ret));
    }

    Ok(())
}

/// Copy N bytes (N is a compile-time constant) from `src` to `dst`.
#[inline(always)]
fn copy_n<const N: usize>(ctx: &XdpContext, src: usize, dst: usize) -> Result<(), Error> {
    // Buffer for moving bytes
    let mut buf = [0u8; N];
    let p = buf.as_mut_ptr() as *mut c_void;

    // Helpers with constant lengths; verifier sees N as an immediate
    let ret = unsafe { bpf_xdp_load_bytes(ctx.ctx, src as u32, p, N as u32) };
    if ret < 0 {
        return Err(Error::XdpLoadBytesFailed(ret));
    }

    let ret = unsafe { bpf_xdp_store_bytes(ctx.ctx, dst as u32, p, N as u32) };
    if ret < 0 {
        return Err(Error::XdpStoreBytesFailed(ret));
    }

    Ok(())
}

/// Copy a tail of 1..31 bytes using a greedy set of constant-sized moves.
/// This guarantees every helper sees len ∈ {16,8,4,2,1} (never 0) to appease the verifier.
#[inline(always)]
fn tail_copy(
    ctx: &XdpContext,
    src: &mut usize,
    dst: &mut usize,
    mut n: usize,
) -> Result<(), Error> {
    if n >= 16 {
        copy_n::<16>(ctx, *src, *dst)?;
        *src += 16;
        *dst += 16;
        n -= 16;
    }
    if n >= 8 {
        copy_n::<8>(ctx, *src, *dst)?;
        *src += 8;
        *dst += 8;
        n -= 8;
    }
    if n >= 4 {
        copy_n::<4>(ctx, *src, *dst)?;
        *src += 4;
        *dst += 4;
        n -= 4;
    }
    if n >= 2 {
        copy_n::<2>(ctx, *src, *dst)?;
        *src += 2;
        *dst += 2;
        n -= 2;
    }
    if n >= 1 {
        copy_n::<1>(ctx, *src, *dst)?;
        // *src += 1; *dst += 1; n -= 1; // not needed after final step
    }
    Ok(())
}

/// Helper function to write a channel data header at a specific offset
#[inline(always)]
fn write_header_at_offset(ctx: &XdpContext, header: &CdHdr, offset: u32) -> Result<(), Error> {
    let header_ptr = header as *const _ as *mut c_void;

    let ret = unsafe { bpf_xdp_store_bytes(ctx.ctx, offset, header_ptr, CdHdr::LEN as u32) };
    if ret < 0 {
        return Err(Error::XdpStoreBytesFailed(ret));
    }

    Ok(())
}
