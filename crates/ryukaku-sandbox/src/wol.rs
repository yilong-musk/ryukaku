//! Pure-`std` Wake-on-LAN (WoL) magic packet relay (zero external crates).
//! Only sends to targets pre-validated and sealed inside `ryukaku-policy::ApprovedExecution`.

use std::net::{SocketAddr, UdpSocket};

use ryukaku_policy::{WolTarget, parse_mac_address};
use ryukaku_proto::ActionResult;

use crate::SandboxError;

/// Builds a standard 102-byte Wake-on-LAN magic packet (`6x 0xFF` + `16x MAC`).
pub fn build_magic_packet(mac: [u8; 6]) -> [u8; 102] {
    let mut packet = [0u8; 102];
    packet[..6].fill(0xff);
    for i in 0..16 {
        let start = 6 + i * 6;
        packet[start..start + 6].copy_from_slice(&mac);
    }
    packet
}

pub fn send_wol_packet(target: &WolTarget) -> Result<ActionResult, SandboxError> {
    let mac =
        parse_mac_address(&target.mac).map_err(|e| SandboxError::PolicyViolation(e.to_string()))?;
    let broadcast_addr: SocketAddr = target.broadcast.parse().map_err(|_| {
        SandboxError::PolicyViolation(format!("invalid WoL broadcast `{}`", target.broadcast))
    })?;
    let packet = build_magic_packet(mac);

    let bind_addr = if broadcast_addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr)
        .map_err(|e| SandboxError::Io(format!("bind UDP socket for WoL failed: {e}")))?;
    sock.set_broadcast(true)
        .map_err(|e| SandboxError::Io(format!("enable SO_BROADCAST failed: {e}")))?;
    sock.send_to(&packet, broadcast_addr)
        .map_err(|e| SandboxError::Io(format!("send WoL magic packet failed: {e}")))?;

    Ok(ActionResult::WakeOnLanSent {
        target_name: target.name.clone(),
        broadcast_addr: broadcast_addr.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_102_byte_magic_packet_and_transmits_udp() -> Result<(), String> {
        let mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let pkt = build_magic_packet(mac);
        assert_eq!(&pkt[..6], &[0xFF; 6]);
        for i in 0..16 {
            assert_eq!(&pkt[6 + i * 6..12 + i * 6], &mac);
        }

        // Verify actual UDP send to loopback receiver
        let rx = UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let rx_addr = rx.local_addr().map_err(|e| e.to_string())?;
        let target = WolTarget {
            name: "home-4090".to_owned(),
            mac: "AA:BB:CC:DD:EE:FF".to_owned(),
            broadcast: rx_addr.to_string(),
        };
        let res = send_wol_packet(&target).map_err(|e| e.to_string())?;
        assert!(matches!(res, ActionResult::WakeOnLanSent { .. }));

        let mut buf = [0u8; 128];
        let (n, _) = rx.recv_from(&mut buf).map_err(|e| e.to_string())?;
        assert_eq!(n, 102);
        assert_eq!(&buf[..102], &pkt);
        Ok(())
    }
}
