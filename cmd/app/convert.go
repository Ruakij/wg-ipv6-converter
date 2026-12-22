package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// links is the part of netlink.Handle the converter uses, so tests can replace it.
type links interface {
	LinkByName(name string) (netlink.Link, error)
	AddrList(link netlink.Link, family int) ([]netlink.Addr, error)
	AddrAdd(link netlink.Link, addr *netlink.Addr) error
}

// wireguard is the part of wgctrl.Client the converter uses, so tests can replace it.
type wireguard interface {
	Device(name string) (*wgtypes.Device, error)
	ConfigureDevice(name string, cfg wgtypes.Config) error
}

// converter adds the IPv6 form of the IPv4 addresses and AllowedIPs of a WireGuard interface.
type converter struct {
	iface        string
	ipv6Format   string
	filterPrefix string
	links        links
	wg           wireguard

	// added holds the AllowedIPs set by the converter, only those are removed again.
	// The value tells if the last pass found no source for one. linkIndex is the
	// interface they belong to.
	added     map[peerPrefix]bool
	linkIndex int
}

type peerPrefix struct {
	peer   wgtypes.Key
	prefix netip.Prefix
}

// convert runs one pass over the interface.
func (c *converter) convert() error {
	// The interface can be recreated, so it is resolved again every time
	link, err := c.links.LinkByName(c.iface)
	if err != nil {
		return fmt.Errorf("couldn't get interface '%s': %w", c.iface, err)
	}

	// A recreated interface holds nothing the converter has set
	if index := link.Attrs().Index; index != c.linkIndex {
		c.added, c.linkIndex = nil, index
	}

	// Get the IPv4 addresses of the interface
	addrs, err := c.links.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return err
	}
	processedCount := 0
	filteredCount := 0
	for _, addr := range addrs {
		// Check filter
		if !strings.HasPrefix(addr.String(), c.filterPrefix) {
			filteredCount++
			continue
		}

		// Add the IPv6 address to the interface
		ipv6Str := *convertIPv4ToIPv6(&c.ipv6Format, addr.IPNet)
		ipv6, err := netlink.ParseAddr(ipv6Str)
		if err != nil {
			logger.Warn.Printf("failed parsing converted %s -> %s : %s", addr.IPNet.String(), ipv6Str, err)
			continue
		}

		logger.Info.Printf("Adding converted %s -> %s to interface", addr.IPNet.String(), ipv6Str)
		err = c.links.AddrAdd(link, ipv6)
		if err != nil {
			switch {
			case os.IsExist(err):
				logger.Warn.Println("Address is already set on interface")
			default:
				return fmt.Errorf("failed to set address on interface: %w", err)
			}
		}
		processedCount++
	}
	if processedCount != len(addrs) {
		logger.Warn.Printf("Not all Interface-Addresses were processed. Summary: %d processed, %d filtered, %d failed", processedCount, filteredCount, len(addrs)-processedCount-filteredCount)
	}

	// Get the WireGuard peers on the interface
	wgDevice, err := c.wg.Device(c.iface)
	if err != nil {
		return fmt.Errorf("getting WireGuard device from interface '%s' failed: %w", c.iface, err)
	}

	var wgConfig wgtypes.Config
	wgConfig.Peers = make([]wgtypes.PeerConfig, 0, len(wgDevice.Peers))

	holder := make(map[netip.Prefix]wgtypes.Key)
	for _, peer := range wgDevice.Peers {
		for _, allowedIP := range peer.AllowedIPs {
			holder[toPrefix(allowedIP)] = peer.PublicKey
		}
	}
	added := make(map[peerPrefix]bool)
	adding := make(map[netip.Prefix]bool)
	var obsolete []peerPrefix

	for _, peer := range wgDevice.Peers {
		// Create slice for 1 expected addition
		addAllowedIPs := make([]net.IPNet, 0, 1)
		wanted := make(map[netip.Prefix]bool)

		// Loop through the allowed-ips and add the ones starting with 100.100
		for _, allowedIP := range peer.AllowedIPs {
			if strings.HasPrefix(allowedIP.String(), c.filterPrefix) {
				// Convert the IPv4 allowed-ip to an IPv6 address
				ipv6Str := *convertIPv4ToIPv6(&c.ipv6Format, &allowedIP)
				logger.Info.Printf("AllowedIP %s -> %s to peer %s", allowedIP.String(), ipv6Str, peer.PublicKey)
				ipv6, err := netlink.ParseIPNet(ipv6Str)
				if err != nil {
					logger.Warn.Printf("Couldnt parse IPv6 address %s of peer %s: %s", ipv6Str, peer.PublicKey, err)
					continue
				}

				// Several allowed-ips can convert to the same one
				prefix := toPrefix(*ipv6)
				if wanted[prefix] {
					continue
				}
				wanted[prefix] = true

				// Check if already set
				current, held := holder[prefix]
				if held && current == peer.PublicKey {
					continue
				}
				// One taken from another peer is only ours if we have set it there
				if _, ours := c.added[peerPrefix{current, prefix}]; !held || ours {
					added[peerPrefix{peer.PublicKey, prefix}] = false
				}

				// Add the IPv6 allowed-ip to the peer
				addAllowedIPs = append(addAllowedIPs, *ipv6)
				adding[prefix] = true
			}
		}

		for _, allowedIP := range peer.AllowedIPs {
			own := peerPrefix{peer.PublicKey, toPrefix(allowedIP)}
			unsourced, ours := c.added[own]
			switch {
			case !ours:
			case wanted[own.prefix]:
				added[own] = false
			case unsourced:
				obsolete = append(obsolete, own)
			default:
				// A flapping route must not cost the IPv6 form, so it stays one pass longer
				added[own] = true
			}
		}

		if len(addAllowedIPs) > 0 {
			// Create peer-config
			peerConfig := wgtypes.PeerConfig{
				PublicKey:  peer.PublicKey,
				UpdateOnly: true, // never recreate a peer removed in the meantime
				AllowedIPs: addAllowedIPs,
			}

			// Add entry
			wgConfig.Peers = append(wgConfig.Peers, peerConfig)
		}
	}

	var remove []net.IPNet
	for _, o := range obsolete {
		// Adding it to another peer takes it away from this one. It stays ours here,
		// as that peer can be gone before the write.
		if adding[o.prefix] {
			added[o] = true
			continue
		}
		logger.Info.Printf("Removing AllowedIP %s from peer %s", o.prefix, o.peer)
		remove = append(remove, net.IPNet{IP: o.prefix.Addr().AsSlice(), Mask: net.CIDRMask(o.prefix.Bits(), o.prefix.Addr().BitLen())})
	}

	if len(wgConfig.Peers) == 0 && len(remove) == 0 {
		logger.Info.Println("No changes, skipping")
	}
	if len(wgConfig.Peers) > 0 {
		if err := c.wg.ConfigureDevice(c.iface, wgConfig); err != nil {
			return fmt.Errorf("error configuring wg-device '%s': %w", c.iface, err)
		}
	}
	if err := c.discard(remove); err != nil {
		return fmt.Errorf("error removing AllowedIPs from wg-device '%s': %w", c.iface, err)
	}
	c.added = added
	return nil
}

func convertIPv4ToIPv6(ipv6Format *string, ipv4 *net.IPNet) *string {
	// Check if this is a default route (0.0.0.0/0)
	if ipv4.IP.Equal(net.IPv4zero) {
		if ones, _ := ipv4.Mask.Size(); ones == 0 {
			defaultRoute := "::/0"
			return &defaultRoute
		}
	}

	CIDR, _ := ipv4.Mask.Size()
	// Run format
	ipv6Str := fmt.Sprintf(*ipv6Format, ipv4.IP[0], ipv4.IP[1], ipv4.IP[2], ipv4.IP[3], net.IPv6len*8-(net.IPv4len*8-CIDR))
	return &ipv6Str
}
