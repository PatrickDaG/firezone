use core::num::NonZeroUsize;

// Helper function to map Linux/eBPF error codes to human-readable strings
// This avoids integer formatting which can cause pointer arithmetic verifier issues
#[inline(always)]
fn errno_to_str(errno: i64) -> &'static str {
    match errno {
        -1 => "EPERM (Operation not permitted)",
        -2 => "ENOENT (No such file or directory)",
        -3 => "ESRCH (No such process)",
        -4 => "EINTR (Interrupted system call)",
        -5 => "EIO (I/O error)",
        -6 => "ENXIO (No such device or address)",
        -7 => "E2BIG (Argument list too long)",
        -8 => "ENOEXEC (Exec format error)",
        -9 => "EBADF (Bad file number)",
        -10 => "ECHILD (No child processes)",
        -11 => "EAGAIN (Try again)",
        -12 => "ENOMEM (Out of memory)",
        -13 => "EACCES (Permission denied)",
        -14 => "EFAULT (Bad address)",
        -16 => "EBUSY (Device or resource busy)",
        -17 => "EEXIST (File exists)",
        -19 => "ENODEV (No such device)",
        -22 => "EINVAL (Invalid argument)",
        -24 => "EMFILE (Too many open files)",
        -28 => "ENOSPC (No space left on device)",
        -32 => "EPIPE (Broken pipe)",
        -34 => "ERANGE (Math result not representable)",
        -61 => "ENODATA (No data available)",
        -75 => "EOVERFLOW (Value too large for defined data type)",
        -84 => "EILSEQ (Illegal byte sequence)",
        -90 => "EMSGSIZE (Message too long)",
        -95 => "ENOTSUP (Operation not supported)",
        -105 => "ENOBUFS (No buffer space available)",
        _ => "Unknown error",
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Error {
    PacketTooLong,
    PacketTooShort,
    NotUdp,
    NotTurn,
    NotIp,
    NoMacAddress,
    Ipv4PacketWithOptions,
    NotAChannelDataMessage,
    BadChannelDataLength,
    NoEntry(SupportedChannel),
    UnsupportedChannel(UnsupportedChannel),
    XdpLoadBytesFailed(i64),
    XdpAdjustTailFailed(i64),
    XdpStoreBytesFailed(i64),
}

#[derive(Debug, Clone, Copy)]
pub enum SupportedChannel {
    UdpToChan44,
    ChanToUdp44,
    UdpToChan66,
    ChanToUdp66,
}

#[derive(Debug, Clone, Copy)]
pub enum UnsupportedChannel {
    UdpToChan46,
    ChanToUdp46,
    UdpToChan64,
    ChanToUdp64,
}

impl aya_log_ebpf::WriteToBuf for Error {
    #[inline(always)]
    fn write(self, buf: &mut [u8]) -> Option<NonZeroUsize> {
        match self {
            Error::PacketTooLong => "Packet is too long".write(buf),
            Error::PacketTooShort => "Packet is too short".write(buf),
            Error::NotUdp => "Not a UDP packet".write(buf),
            Error::NotTurn => "Not TURN traffic".write(buf),
            Error::NotIp => "Not an IP packet".write(buf),
            Error::NoMacAddress => "No MAC address".write(buf),
            Error::Ipv4PacketWithOptions => "IPv4 packet has options".write(buf),
            Error::NotAChannelDataMessage => "Not a channel data message".write(buf),
            Error::BadChannelDataLength => {
                "Channel data length does not match packet length".write(buf)
            }
            Error::NoEntry(SupportedChannel::UdpToChan44) => {
                "No entry in UDPv4 to channel IPv4 map".write(buf)
            }
            Error::NoEntry(SupportedChannel::ChanToUdp44) => {
                "No entry in channel IPv4 to UDPv4 map".write(buf)
            }
            Error::NoEntry(SupportedChannel::UdpToChan66) => {
                "No entry in UDPv6 to channel IPv6 map".write(buf)
            }
            Error::NoEntry(SupportedChannel::ChanToUdp66) => {
                "No entry in channel IPv6 to UDPv6 map".write(buf)
            }
            Error::UnsupportedChannel(UnsupportedChannel::UdpToChan46) => {
                "Relaying UDPv4 to channel IPv6 is not supported".write(buf)
            }
            Error::UnsupportedChannel(UnsupportedChannel::ChanToUdp46) => {
                "Relaying channel IPv4 to UDPv6 is not supported".write(buf)
            }
            Error::UnsupportedChannel(UnsupportedChannel::UdpToChan64) => {
                "Relaying UDPv6 to channel IPv4 is not supported".write(buf)
            }
            Error::UnsupportedChannel(UnsupportedChannel::ChanToUdp64) => {
                "Relaying channel IPv6 to UDPv4 is not supported".write(buf)
            }
            Error::XdpLoadBytesFailed(ret) => {
                let mut written = 0;
                written += "XDP load bytes failed: ".write(buf)?.get();
                written += errno_to_str(ret).write(buf)?.get();
                NonZeroUsize::new(written)
            }
            Error::XdpAdjustTailFailed(ret) => {
                let mut written = 0;
                written += "XDP adjust tail failed: ".write(buf)?.get();
                written += errno_to_str(ret).write(buf)?.get();
                NonZeroUsize::new(written)
            }
            Error::XdpStoreBytesFailed(ret) => {
                let mut written = 0;
                written += "XDP store bytes failed: ".write(buf)?.get();
                written += errno_to_str(ret).write(buf)?.get();
                NonZeroUsize::new(written)
            }
        }
    }
}

impl aya_log_ebpf::macro_support::DefaultFormatter for Error {}
