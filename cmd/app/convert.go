package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"slices"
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
}

// convert runs one pass over the interface.
func (c *converter) convert() error {
	// The interface can be recreated, so it is resolved again every time
	link, err := c.links.LinkByName(c.iface)
	if err != nil {
		return fmt.Errorf("couldn't get interface '%s': %w", c.iface, err)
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

	for _, peer := range wgDevice.Peers {
		// Create slice for 1 expected addition
		addAllowedIPs := make([]net.IPNet, 0, 1)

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

				// Check if already set
				if slices.ContainsFunc(peer.AllowedIPs, func(n net.IPNet) bool {
					return n.IP.Equal(ipv6.IP) && bytes.Equal(n.Mask, ipv6.Mask)
				}) {
					continue
				}

				// Add the IPv6 allowed-ip to the peer
				addAllowedIPs = append(addAllowedIPs, *ipv6)
			}
		}

		if len(addAllowedIPs) > 0 {
			// Create peer-config
			peerConfig := wgtypes.PeerConfig{
				PublicKey:  peer.PublicKey,
				UpdateOnly: true, // never recreate a peer removed in the meantime
				AllowedIPs: append(peer.AllowedIPs, addAllowedIPs...),
			}

			// Add entry
			wgConfig.Peers = append(wgConfig.Peers, peerConfig)
		}
	}

	if len(wgConfig.Peers) == 0 {
		logger.Info.Println("No changes, skipping")
		return nil
	}
	if err := c.wg.ConfigureDevice(c.iface, wgConfig); err != nil {
		return fmt.Errorf("error configuring wg-device '%s': %w", c.iface, err)
	}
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
