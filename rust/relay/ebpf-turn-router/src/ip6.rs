use core::net::Ipv6Addr;

use crate::{Error, checksum::ChecksumUpdate, ref_mut_at::ref_mut_at};
use aya_ebpf::programs::XdpContext;
use network_types::{
    eth::EthHdr,
    ip::{IpProto, Ipv6Hdr},
};

/// Represents an IPv6 header within our packet.
pub struct Ip6<'a> {
    inner: &'a mut Ipv6Hdr,
}

impl<'a> Ip6<'a> {
    /// # SAFETY
    ///
    /// You must not create multiple [`Ip6`] structs at same time.
    #[inline(always)]
    pub unsafe fn parse(ctx: &'a XdpContext) -> Result<Self, Error> {
        Ok(Self {
            // Safety: We are forwarding the constraint.
            inner: unsafe { ref_mut_at::<Ipv6Hdr>(ctx, EthHdr::LEN) }?,
        })
    }

    pub fn src(&self) -> Ipv6Addr {
        self.inner.src_addr.into()
    }

    pub fn dst(&self) -> Ipv6Addr {
        self.inner.dst_addr.into()
    }

    pub fn protocol(&self) -> IpProto {
        self.inner.next_hdr
    }

    pub fn payload_len(&self) -> u16 {
        u16::from_be_bytes(self.inner.payload_len)
    }

    /// Update payload length only - call before update_addresses
    pub fn update_payload_len(&mut self, new_len: u16) {
        self.inner.payload_len = new_len.to_be_bytes();
    }

    /// Update addresses and return checksum update. Call update_payload_len first.
    pub fn update_addresses(self, new_src_bits: u128, new_dst_bits: u128) -> ChecksumUpdate {
        let src_bits = self.src().to_bits();
        let dst_bits = self.dst().to_bits();

        self.inner.src_addr = Ipv6Addr::from_bits(new_src_bits).octets();
        self.inner.dst_addr = Ipv6Addr::from_bits(new_dst_bits).octets();

        let result = ChecksumUpdate::default()
            .remove_u128(src_bits)
            .add_u128(new_src_bits)
            .remove_u128(dst_bits)
            .add_u128(new_dst_bits);

        // Debug logging handled in calling functions to avoid eBPF argument limits

        result
    }
}
