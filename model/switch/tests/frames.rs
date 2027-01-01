//! Frames, byte by byte.

pub(super) const A: [u8; 6] = [2, 0, 0, 0, 0, 0xa];
pub(super) const B: [u8; 6] = [2, 0, 0, 0, 0, 0xb];
pub(super) const TCP: u8 = 6;
pub(super) const UDP: u8 = 17;

pub(super) fn ethernet(dst: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    [
        &dst[..],
        &[2, 0, 0, 0, 0, 0xee],
        &ethertype.to_be_bytes(),
        payload,
    ]
    .concat()
}

/// UDP from 10.0.0.2:4000, with `options` words of IPv4 options, its flags and
/// fragment offset `frag`.
pub(super) fn udp_with(dst: [u8; 4], port: u16, options: u8, frag: u16) -> Vec<u8> {
    let mut ip = vec![0x45 + options, 0, 0, 0, 0, 0];
    ip.extend(frag.to_be_bytes());
    ip.extend([64, UDP, 0, 0, 10, 0, 0, 2]);
    ip.extend(dst);
    ip.extend(vec![0; 4 * usize::from(options)]);
    ip.extend([0x0f, 0xa0]);
    ip.extend(port.to_be_bytes());
    ip.extend([0, 16, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
    ethernet(A, 0x0800, &ip)
}

pub(super) fn udp(dst: [u8; 4], port: u16) -> Vec<u8> {
    udp_with(dst, port, 0, 0)
}

/// `f` in VLAN `vid`.
pub(super) fn tagged(f: &[u8], vid: u16) -> Vec<u8> {
    [&f[..12], &[0x81, 0], &vid.to_be_bytes(), &f[12..]].concat()
}

/// `f`, of IPv4 at byte 14, with its header's checksum right.
pub(super) fn summed(mut f: Vec<u8>) -> Vec<u8> {
    f[24..26].fill(0);
    let end = 14 + 4 * usize::from(f[14] & 0xf);
    let words = f[14..end]
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])));
    let mut sum: u32 = words.sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    f[24..26].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    f
}

/// A connection's direction: its protocol, addresses and ports, as the table
/// has them.
#[derive(Clone, Copy)]
pub(super) struct Flow {
    pub(super) protocol: u8,
    pub(super) src: ([u8; 4], u16),
    pub(super) dst: ([u8; 4], u16),
}

/// From the host's first function to the uplink.
pub(super) const FLOW: Flow = Flow {
    protocol: UDP,
    src: ([10, 0, 0, 2], 4000),
    dst: ([10, 0, 0, 1], 53),
};

impl Flow {
    pub(super) const fn reverse(self) -> Self {
        Self {
            src: self.dst,
            dst: self.src,
            ..self
        }
    }

    /// One of many, each of its own.
    pub(super) const fn number(i: u16) -> Self {
        let [hi, lo] = i.to_be_bytes();
        Self {
            src: ([10, 1, hi, lo], 1024 + i.wrapping_mul(7)),
            ..FLOW
        }
    }

    pub(super) fn value(&self) -> Vec<u8> {
        let ports = [self.src.1.to_be_bytes(), self.dst.1.to_be_bytes()].concat();
        [&[self.protocol], &self.src.0[..], &self.dst.0, &ports].concat()
    }

    /// A frame of it, with these TCP flags if it is TCP.
    pub(super) fn frame(&self, flags: u8) -> Vec<u8> {
        let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, self.protocol, 0, 0];
        ip.extend(&self.value()[1..]);
        if self.protocol == TCP {
            ip.extend([0, 0, 0, 1, 0, 0, 0, 1, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        } else {
            ip.extend([0, 12, 0, 0]);
        }
        ip.extend([7; 20]);
        ethernet(A, 0x0800, &ip)
    }
}
