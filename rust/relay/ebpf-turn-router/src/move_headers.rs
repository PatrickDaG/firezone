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
/// and shifting the UDP payload backwards in CHUNK_SIZE chunks.
#[inline(always)]
fn add_channel_data_header<const IP_HEADER_LEN: usize>(
    ctx: &XdpContext,
    header: CdHdr,
) -> Result<(), Error> {
    let headers_len = EthHdr::LEN + IP_HEADER_LEN + UdpHdr::LEN;
    let max_payload = MTU - headers_len;
    let payload_start = ctx.data() + headers_len;
    let payload_len = ctx.data_end() - payload_start;

    // Sanity check: keep verifier happy
    if payload_len > max_payload {
        return Err(Error::PacketTooLong);
    }

    // Need an upper bound for the verifier that isn't dependent on variable inputs like payload
    let max_iterations = (MTU - headers_len) / CHUNK_SIZE + 2;

    // Extend the packet at the tail to make room for the header
    let ret = unsafe { bpf_xdp_adjust_tail(ctx.ctx, CdHdr::LEN as i32) };
    if ret < 0 {
        return Err(Error::XdpAdjustTailFailed(ret));
    }

    // Shift the UDP payload backwards by CdHdr::LEN bytes in CHUNK_SIZE chunks (starting from the end)
    // If the payload is 0, we'll skip this and go directly to writing the header
    let mut remaining_payload = payload_len;
    let mut loop_count = 0;

    while remaining_payload > 0 && loop_count < max_iterations {
        // Clamp the chunk size to the remaining_payload
        let chunk_size = if remaining_payload < CHUNK_SIZE {
            remaining_payload
        } else {
            CHUNK_SIZE
        };

        let src_offset = payload_start + remaining_payload - chunk_size;
        let dst_offset = src_offset + CdHdr::LEN;

        shift_chunk(ctx, src_offset, dst_offset, chunk_size)?;

        remaining_payload -= chunk_size;
        loop_count += 1;
    }

    // Write the channel data header at the start of the UDP payload
    write_header_at_offset(ctx, &header, payload_start as u32)
}

/// Removes a channel data header from the UDP payload by shifting the payload forward
/// in 4-byte chunks and shrinking the packet at the tail.
#[inline(always)]
fn remove_channel_data_header<const IP_HEADER_LEN: usize>(ctx: &XdpContext) -> Result<(), Error> {
    let headers_len = EthHdr::LEN + IP_HEADER_LEN + UdpHdr::LEN;
    let max_payload = MTU - headers_len;
    let payload_start = ctx.data() + headers_len;
    let payload_len = ctx.data_end() - payload_start;

    if payload_len > max_payload {
        return Err(Error::PacketTooLong);
    }

    // Need an upper bound for the verifier that isn't dependent on variable inputs like payload
    let max_iterations = (MTU - headers_len) / CHUNK_SIZE + 2;

    // Shift the payload after the channel data header forward (overwriting the header) in 4-byte chunks
    let mut bytes_processed = 0;
    let mut loop_count = 0;

    while bytes_processed < payload_len && loop_count < max_iterations {
        let remaining_payload = payload_len - bytes_processed;

        let chunk_size = if remaining_payload < CHUNK_SIZE {
            remaining_payload
        } else {
            CHUNK_SIZE
        };

        let src_offset = payload_start + bytes_processed + chunk_size;
        let dst_offset = src_offset - chunk_size;

        shift_chunk(ctx, src_offset, dst_offset, chunk_size)?;
        bytes_processed += chunk_size;
        loop_count += 1;
    }

    // Shrink the packet at the tail to remove the now-unused space
    let ret = unsafe { bpf_xdp_adjust_tail(ctx.ctx, -(CdHdr::LEN as i32)) };
    if ret < 0 {
        return Err(Error::XdpAdjustTailFailed(ret));
    }

    Ok(())
}

/// Helper function to shift a chunk of data from src_offset to dst_offset
#[inline(always)]
fn shift_chunk(
    ctx: &XdpContext,
    src_offset: usize,
    dst_offset: usize,
    chunk_size: usize,
) -> Result<(), Error> {
    // Use fixed 4-byte buffer - verifier friendly
    let mut chunk = [0u8; 4];
    let chunk_ptr = chunk.as_mut_ptr() as *mut c_void;

    // Keep verifier happy
    let size = match chunk_size {
        0 => {
            return Err(Error::PacketTooShort);
        }
        _ => chunk_size,
    } as u32;

    // Load chunk from source
    let ret = unsafe { bpf_xdp_load_bytes(ctx.ctx, src_offset as u32, chunk_ptr, size) };
    if ret < 0 {
        return Err(Error::XdpLoadBytesFailed(ret));
    }

    // Store chunk at destination
    let ret = unsafe { bpf_xdp_store_bytes(ctx.ctx, dst_offset as u32, chunk_ptr, size) };
    if ret < 0 {
        return Err(Error::XdpStoreBytesFailed(ret));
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
