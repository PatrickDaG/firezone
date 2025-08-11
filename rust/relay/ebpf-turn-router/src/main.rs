#![cfg_attr(target_arch = "bpf", no_std)]
#![cfg_attr(target_arch = "bpf", no_main)]

use crate::error::Error;
use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, xdp},
    maps::HashMap,
    programs::XdpContext,
};
use aya_log_ebpf::*;
use channel_data::{CdHdr, ChannelData};
use core::net::Ipv6Addr;
use ebpf_shared::{ClientAndChannelV4, ClientAndChannelV6, PortAndPeerV4, PortAndPeerV6};
use error::{SupportedChannel, UnsupportedChannel};
use eth::Eth;
use ip4::Ip4;
use ip6::Ip6;
use move_headers::{
    add_channel_data_header_ipv4, add_channel_data_header_ipv6, remove_channel_data_header_ipv4,
    remove_channel_data_header_ipv6,
};
use network_types::{
    eth::EtherType,
    ip::{IpProto, Ipv4Hdr, Ipv6Hdr},
    udp::UdpHdr,
};
use udp::Udp;

mod channel_data;
mod checksum;
mod config;
mod error;
mod eth;
mod ip4;
mod ip6;
mod move_headers;
mod ref_mut_at;
mod stats;
mod udp;

const NUM_ENTRIES: u32 = 0x10000;

// TODO: Update flags to `BPF_F_NO_PREALLOC` to guarantee atomicity? Needs research.

#[map]
static CHAN_TO_UDP_44: HashMap<ClientAndChannelV4, PortAndPeerV4> =
    HashMap::with_max_entries(NUM_ENTRIES, 0);
#[map]
static UDP_TO_CHAN_44: HashMap<PortAndPeerV4, ClientAndChannelV4> =
    HashMap::with_max_entries(NUM_ENTRIES, 0);
#[map]
static CHAN_TO_UDP_66: HashMap<ClientAndChannelV6, PortAndPeerV6> =
    HashMap::with_max_entries(NUM_ENTRIES, 0);
#[map]
static UDP_TO_CHAN_66: HashMap<PortAndPeerV6, ClientAndChannelV6> =
    HashMap::with_max_entries(NUM_ENTRIES, 0);
#[map]
static CHAN_TO_UDP_46: HashMap<ClientAndChannelV4, PortAndPeerV6> =
    HashMap::with_max_entries(NUM_ENTRIES, 0);
#[map]
static UDP_TO_CHAN_46: HashMap<PortAndPeerV4, ClientAndChannelV6> =
    HashMap::with_max_entries(NUM_ENTRIES, 0);
#[map]
static CHAN_TO_UDP_64: HashMap<ClientAndChannelV6, PortAndPeerV4> =
    HashMap::with_max_entries(NUM_ENTRIES, 0);
#[map]
static UDP_TO_CHAN_64: HashMap<PortAndPeerV6, ClientAndChannelV4> =
    HashMap::with_max_entries(NUM_ENTRIES, 0);

#[xdp]
pub fn handle_turn(ctx: XdpContext) -> u32 {
    trace!(
        &ctx,
        "udp-checksumming = {}, allocation-range = {}..={}",
        if config::udp_checksum_enabled() {
            "true"
        } else {
            "false"
        },
        *config::allocation_range().start(),
        *config::allocation_range().end(),
    );

    try_handle_turn(&ctx).unwrap_or_else(|e| match e {
        Error::NotIp | Error::NotUdp => xdp_action::XDP_PASS,

        Error::PacketTooLong
        | Error::PacketTooShort
        | Error::NotTurn
        | Error::NotAChannelDataMessage
        | Error::Ipv4PacketWithOptions
        | Error::NoMacAddress
        | Error::UnsupportedChannel(_)
        | Error::NoEntry(_) => {
            debug!(&ctx, "Passing packet to userspace: {}", e);
            xdp_action::XDP_PASS
        }

        Error::BadChannelDataLength
        | Error::XdpStoreBytesFailed(_)
        | Error::XdpAdjustTailFailed(_)
        | Error::XdpLoadBytesFailed(_) => {
            warn!(&ctx, "Dropping packet: {}", e);
            xdp_action::XDP_DROP
        }
    })
}

fn try_handle_turn(ctx: &XdpContext) -> Result<u32, Error> {
    // Early bounds check - minimum UDP packet is 42 bytes (IPv4) or 62 bytes (IPv6)
    if ctx.data_end() - ctx.data() < 42 {
        return Err(Error::PacketTooShort);
    }

    // Safety: This is the only instance of `Eth`.
    let eth = unsafe { Eth::parse(ctx) }?;

    match eth.ether_type() {
        EtherType::Ipv4 => try_handle_turn_ipv4(ctx, eth)?,
        EtherType::Ipv6 => {
            // IPv6 packets need to be at least 62 bytes
            if ctx.data_end() - ctx.data() < 62 {
                return Err(Error::PacketTooShort);
            }
            try_handle_turn_ipv6(ctx, eth)?
        }
        _ => return Err(Error::NotIp),
    };

    // If we get to here, we modified the packet and need to send it back out again.

    Ok(xdp_action::XDP_TX)
}

fn try_handle_turn_ipv4(ctx: &XdpContext, eth: Eth) -> Result<(), Error> {
    // Safety: This is the only instance of `Ip4`.
    let ipv4 = unsafe { Ip4::parse(ctx) }?;

    if ipv4.protocol() != IpProto::Udp {
        return Err(Error::NotUdp);
    }

    // Safety: This is the only instance of `Udp` in this scope.
    let udp = unsafe { Udp::parse(ctx, Ipv4Hdr::LEN) }?;

    // Early port filtering
    let dst_port = udp.dst();
    if dst_port != 3478 && !config::allocation_range().contains(&dst_port) {
        return Err(Error::NotTurn);
    }

    // Save MAC addresses only after confirming we'll process the packet
    eth::save_mac_for_ipv4(ipv4.src(), eth.src());
    eth::save_mac_for_ipv4(ipv4.dst(), eth.dst());

    let udp_payload_len = udp.len() - UdpHdr::LEN as u16;

    if config::allocation_range().contains(&dst_port) {
        try_handle_ipv4_udp_to_channel_data(ctx, eth, ipv4, udp)?;
        stats::emit_data_relayed(ctx, udp_payload_len);
    } else {
        try_handle_ipv4_channel_data_to_udp(ctx, eth, ipv4, udp)?;
        stats::emit_data_relayed(ctx, udp_payload_len - CdHdr::LEN as u16);
    }

    Ok(())
}

fn try_handle_ipv4_channel_data_to_udp(
    ctx: &XdpContext,
    eth: Eth,
    ipv4: Ip4,
    udp: Udp,
) -> Result<(), Error> {
    // Safety: This is the only instance of `ChannelData` in this scope.
    let cd = unsafe { ChannelData::parse(ctx, Ipv4Hdr::LEN) }?;

    let key = ClientAndChannelV4::new(ipv4.src(), udp.src(), cd.number());

    let port_and_peer = unsafe { CHAN_TO_UDP_44.get(&key) }.ok_or_else(|| {
        if unsafe { CHAN_TO_UDP_46.get(&key) }.is_some() {
            return Error::UnsupportedChannel(UnsupportedChannel::ChanToUdp46);
        }
        Error::NoEntry(SupportedChannel::ChanToUdp44)
    })?;

    let peer_ip = port_and_peer.peer_ip();
    let old_dst = ipv4.dst();
    let old_total_len = ipv4.total_len();
    let old_udp_len = udp.len();

    eth.update(peer_ip)?;

    let pseudo_header = ipv4.update(old_dst, peer_ip, old_total_len - CdHdr::LEN as u16);

    debug!(
        ctx,
        "UDP update: {}:{} -> {}:{}, len {} -> {}",
        udp.src(),
        udp.dst(),
        port_and_peer.allocation_port(),
        port_and_peer.peer_port(),
        old_udp_len,
        old_udp_len - CdHdr::LEN as u16
    );

    udp.update(
        pseudo_header,
        port_and_peer.allocation_port(),
        port_and_peer.peer_port(),
        old_udp_len - CdHdr::LEN as u16,
    );

    remove_channel_data_header_ipv4(ctx)?;
    Ok(())
}

fn try_handle_ipv4_udp_to_channel_data(
    ctx: &XdpContext,
    eth: Eth,
    ipv4: Ip4,
    udp: Udp,
) -> Result<(), Error> {
    let key = PortAndPeerV4::new(ipv4.src(), udp.dst(), udp.src());

    let client_and_channel = unsafe { UDP_TO_CHAN_44.get(&key) }.ok_or_else(|| {
        if unsafe { UDP_TO_CHAN_46.get(&key) }.is_some() {
            return Error::UnsupportedChannel(UnsupportedChannel::UdpToChan46);
        }
        Error::NoEntry(SupportedChannel::UdpToChan44)
    })?;

    let client_ip = client_and_channel.client_ip();
    let old_dst = ipv4.dst();
    let old_total_len = ipv4.total_len();

    eth.update(client_ip)?;

    let pseudo_header = ipv4.update(old_dst, client_ip, old_total_len + CdHdr::LEN as u16);

    let udp_len = udp.len();

    debug!(
        ctx,
        "UDP update: {}:{} -> {}:{}, len {} -> {}",
        udp.src(),
        udp.dst(),
        3478,
        client_and_channel.client_port(),
        udp_len,
        udp_len + CdHdr::LEN as u16
    );

    udp.update(
        pseudo_header,
        3478,
        client_and_channel.client_port(),
        udp_len + CdHdr::LEN as u16,
    );

    add_channel_data_header_ipv4(
        ctx,
        CdHdr {
            number: client_and_channel.channel().to_be_bytes(),
            length: (udp_len - UdpHdr::LEN as u16).to_be_bytes(),
        },
    )?;

    Ok(())
}

fn try_handle_turn_ipv6(ctx: &XdpContext, eth: Eth) -> Result<(), Error> {
    // Safety: This is the only instance of `Ip6` in this scope.
    let ipv6 = unsafe { Ip6::parse(ctx) }?;

    if ipv6.protocol() != IpProto::Udp {
        return Err(Error::NotUdp);
    }

    // Safety: This is the only instance of `Udp` in this scope.
    let udp = unsafe { Udp::parse(ctx, Ipv6Hdr::LEN) }?;

    // Early port filtering
    let dst_port = udp.dst();
    if dst_port != 3478 && !config::allocation_range().contains(&dst_port) {
        return Err(Error::NotTurn);
    }

    // Save MAC addresses only after confirming we'll process the packet
    eth::save_mac_for_ipv6(ipv6.src(), eth.src());
    eth::save_mac_for_ipv6(ipv6.dst(), eth.dst());

    let udp_payload_len = udp.len() - UdpHdr::LEN as u16;

    if config::allocation_range().contains(&dst_port) {
        try_handle_ipv6_udp_to_channel_data(ctx, eth, ipv6, udp)?;
        stats::emit_data_relayed(ctx, udp_payload_len);
    } else {
        try_handle_ipv6_channel_data_to_udp(ctx, eth, ipv6, udp)?;
        stats::emit_data_relayed(ctx, udp_payload_len - CdHdr::LEN as u16);
    }

    Ok(())
}

fn try_handle_ipv6_udp_to_channel_data(
    ctx: &XdpContext,
    eth: Eth,
    mut ipv6: Ip6,
    udp: Udp,
) -> Result<(), Error> {
    let key = PortAndPeerV6::new(ipv6.src(), udp.dst(), udp.src());

    let client_and_channel = unsafe { UDP_TO_CHAN_66.get(&key) }.ok_or_else(|| {
        if unsafe { UDP_TO_CHAN_64.get(&key) }.is_some() {
            return Error::UnsupportedChannel(UnsupportedChannel::UdpToChan64);
        }
        Error::NoEntry(SupportedChannel::UdpToChan66)
    })?;

    let client_ip = client_and_channel.client_ip();
    eth.update(client_ip)?;

    let old_dst_bits = ipv6.dst().to_bits();
    let old_payload_len = ipv6.payload_len();

    // Update payload length first, then addresses to avoid too many arguments
    ipv6.update_payload_len(old_payload_len + CdHdr::LEN as u16);
    debug!(
        ctx,
        "IPv6 address update: {} -> {}, {} -> {}",
        ipv6.src(),
        Ipv6Addr::from_bits(old_dst_bits),
        ipv6.dst(),
        client_ip
    );

    let pseudo_header = ipv6.update_addresses(old_dst_bits, client_ip.to_bits());

    let udp_len = udp.len();

    debug!(
        ctx,
        "UDP update: {}:{} -> {}:{}, len {} -> {}",
        udp.src(),
        udp.dst(),
        3478,
        client_and_channel.client_port(),
        udp_len,
        udp_len + CdHdr::LEN as u16
    );

    udp.update(
        pseudo_header,
        3478,
        client_and_channel.client_port(),
        udp_len + CdHdr::LEN as u16,
    );

    add_channel_data_header_ipv6(
        ctx,
        CdHdr {
            number: client_and_channel.channel().to_be_bytes(),
            length: (udp_len - UdpHdr::LEN as u16).to_be_bytes(),
        },
    )?;

    Ok(())
}

fn try_handle_ipv6_channel_data_to_udp(
    ctx: &XdpContext,
    eth: Eth,
    mut ipv6: Ip6,
    udp: Udp,
) -> Result<(), Error> {
    // Safety: This is the only instance of `ChannelData` in this scope.
    let cd = unsafe { ChannelData::parse(ctx, Ipv6Hdr::LEN) }?;

    let key = ClientAndChannelV6::new(ipv6.src(), udp.src(), cd.number());

    let port_and_peer = unsafe { CHAN_TO_UDP_66.get(&key) }.ok_or_else(|| {
        if unsafe { CHAN_TO_UDP_64.get(&key) }.is_some() {
            return Error::UnsupportedChannel(UnsupportedChannel::ChanToUdp64);
        }
        Error::NoEntry(SupportedChannel::ChanToUdp66)
    })?;

    let peer_ip = port_and_peer.peer_ip();
    eth.update(peer_ip)?;

    let old_dst_bits = ipv6.dst().to_bits();
    let old_payload_len = ipv6.payload_len();
    let old_udp_len = udp.len();

    // Update payload length first, then addresses to avoid too many arguments
    ipv6.update_payload_len(old_payload_len - CdHdr::LEN as u16);
    debug!(
        ctx,
        "IPv6 address update: {} -> {}, {} -> {}",
        ipv6.src(),
        Ipv6Addr::from_bits(old_dst_bits),
        ipv6.dst(),
        peer_ip
    );

    let pseudo_header = ipv6.update_addresses(old_dst_bits, peer_ip.to_bits());

    debug!(
        ctx,
        "UDP update: {}:{} -> {}:{}, len {} -> {}",
        udp.src(),
        udp.dst(),
        port_and_peer.allocation_port(),
        port_and_peer.peer_port(),
        old_udp_len,
        old_udp_len - CdHdr::LEN as u16
    );

    udp.update(
        pseudo_header,
        port_and_peer.allocation_port(),
        port_and_peer.peer_port(),
        old_udp_len - CdHdr::LEN as u16,
    );

    remove_channel_data_header_ipv6(ctx)?;
    Ok(())
}

/// Defines our panic handler.
///
/// This doesn't do anything because we can never actually panic in eBPF.
/// Attempting to link a program that wants to abort fails at compile time anyway.
#[cfg(target_arch = "bpf")]
#[panic_handler]
fn on_panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(not(target_arch = "bpf"))]
fn main() {
    panic!("This program is meant to be compiled as an eBPF program.");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Memory overhead of an eBPF map.
    ///
    /// Determined empirically.
    const HASH_MAP_OVERHEAD: f32 = 1.5;

    #[test]
    fn hashmaps_are_less_than_11_mb() {
        let ipv4_datatypes =
            core::mem::size_of::<PortAndPeerV4>() + core::mem::size_of::<ClientAndChannelV4>();
        let ipv6_datatypes =
            core::mem::size_of::<PortAndPeerV6>() + core::mem::size_of::<ClientAndChannelV6>();

        let ipv4_map_size = ipv4_datatypes as f32 * NUM_ENTRIES as f32 * HASH_MAP_OVERHEAD;
        let ipv6_map_size = ipv6_datatypes as f32 * NUM_ENTRIES as f32 * HASH_MAP_OVERHEAD;

        let total_map_size = (ipv4_map_size + ipv6_map_size) * 2_f32;
        let total_map_size_mb = total_map_size / 1024_f32 / 1024_f32;

        assert!(
            total_map_size_mb < 11_f32,
            "Total map size = {total_map_size_mb} MB"
        );
    }
}
