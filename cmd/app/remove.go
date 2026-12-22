package main

import (
	"errors"
	"net"
	"net/netip"
	"slices"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// wgctrl splits a bigger list over several netlink messages
const maxWriteIPs = 256

// toPrefix returns the form the kernel stores an AllowedIP in.
func toPrefix(n net.IPNet) netip.Prefix {
	addr, _ := netip.AddrFromSlice(n.IP)
	ones, bits := n.Mask.Size()
	if bits == 8*net.IPv4len {
		addr = addr.Unmap()
	}
	return netip.PrefixFrom(addr, ones).Masked()
}

// discard removes AllowedIPs by moving them to a temporary peer which is deleted
// in the same netlink message. Replacing the list of the peer instead drops its
// traffic while the kernel refills it.
func (c *converter) discard(ips []net.IPNet) error {
	for chunk := range slices.Chunk(ips, maxWriteIPs) {
		key, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return err
		}
		temporary := key.PublicKey()
		deletion := wgtypes.PeerConfig{PublicKey: temporary, Remove: true}
		err = c.wg.ConfigureDevice(c.iface, wgtypes.Config{Peers: []wgtypes.PeerConfig{
			{PublicKey: temporary, AllowedIPs: chunk},
			deletion,
		}})
		if err != nil {
			// The peer must not stay behind with the AllowedIPs
			return errors.Join(err, c.wg.ConfigureDevice(c.iface, wgtypes.Config{Peers: []wgtypes.PeerConfig{deletion}}))
		}
	}
	return nil
}
