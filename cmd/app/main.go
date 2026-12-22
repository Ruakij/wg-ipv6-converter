package main

import (
	"net"
	"os"
	"time"

	envChecks "git.ruekov.eu/ruakij/routingtabletowg/lib/environmentchecks"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
)

var envRequired = []string{
	"INTERFACE",
}

var envDefaults = map[string]string{
	"IPV6_FORMAT":      "fc12::%02x%02x:%02x%02x/%d",
	"FILTER_PREFIX":    "100.100",
	"RECHECK_INTERVAL": "5m",
}

func main() {
	// Environment-vars
	for _, env := range envRequired {
		if _, isSet := os.LookupEnv(env); !isSet {
			logger.Error.Fatalf("env '%s' required, but not set", env)
		}
	}
	envChecks.HandleDefaults(envDefaults)

	// Get the network interface object
	iface := os.Getenv("INTERFACE")
	netInterface, err := netlink.LinkByName(iface)
	if err != nil {
		logger.Error.Fatal(err)
	}

	ipv6Format := os.Getenv("IPV6_FORMAT")
	ipv6TestStr := *convertIPv4ToIPv6(&ipv6Format, &net.IPNet{IP: net.IPv4(1, 1, 1, 1), Mask: net.CIDRMask(24, net.IPv4len)})
	_, err = netlink.ParseIPNet(ipv6TestStr)
	if err != nil {
		logger.Error.Fatalf("IPV6_FORMAT is invalid: %s", err)
	}

	filterPrefix := os.Getenv("FILTER_PREFIX")

	checkIntervalStr := os.Getenv("RECHECK_INTERVAL")
	checkInterval, err := time.ParseDuration(checkIntervalStr)
	if err != nil {
		logger.Error.Fatalf("Couldn't parse RECHECK_INTERVAL '%s': %s", checkIntervalStr, err)
	}

	// Create a WireGuard client
	client, err := wgctrl.New()
	if err != nil {
		logger.Error.Fatal(err)
	}
	defer client.Close()

	c := &converter{
		iface:        iface,
		link:         netInterface,
		ipv6Format:   ipv6Format,
		filterPrefix: filterPrefix,
		links:        &netlink.Handle{},
		wg:           client,
	}

	// Loop indefinitely
	for {
		if err := c.convert(); err != nil {
			logger.Error.Fatal(err)
		}

		// Sleep for x seconds before running the loop again
		time.Sleep(checkInterval)
	}
}
