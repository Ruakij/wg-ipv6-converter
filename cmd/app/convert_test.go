package main

import (
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var (
	keyA = wgtypes.Key{1}
	keyB = wgtypes.Key{2}
)

// fakeSystem is an interface with addresses and one WireGuard device. It records the writes.
type fakeSystem struct {
	index int
	addrs []string
	peers []wgtypes.Peer

	added   []string
	addedTo []int
	configs []wgtypes.Config

	// failWrite is the number of the write which fails, 0 for none
	failWrite int
	// beforeWrite changes the device between the next read and write
	beforeWrite func()
}

func (f *fakeSystem) LinkByName(string) (netlink.Link, error) {
	return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: f.index}}, nil
}

func (f *fakeSystem) AddrList(netlink.Link, int) ([]netlink.Addr, error) {
	var out []netlink.Addr
	for _, s := range f.addrs {
		addr, err := netlink.ParseAddr(s)
		if err != nil {
			return nil, err
		}
		addr.IP = addr.IP.To4() // as the kernel reports it
		out = append(out, *addr)
	}
	return out, nil
}

func (f *fakeSystem) AddrAdd(link netlink.Link, addr *netlink.Addr) error {
	f.addedTo = append(f.addedTo, link.Attrs().Index)
	f.added = append(f.added, addr.IPNet.String())
	return nil
}

func (f *fakeSystem) Device(string) (*wgtypes.Device, error) {
	peers := slices.Clone(f.peers)
	for i := range peers {
		peers[i].AllowedIPs = slices.Clone(peers[i].AllowedIPs)
	}
	return &wgtypes.Device{Peers: peers}, nil
}

// ConfigureDevice applies the write like the kernel does.
func (f *fakeSystem) ConfigureDevice(_ string, cfg wgtypes.Config) error {
	if f.beforeWrite != nil {
		f.beforeWrite()
		f.beforeWrite = nil
	}
	f.configs = append(f.configs, cfg)
	if f.failWrite == len(f.configs) {
		return errors.New("rejected")
	}
	for _, change := range cfg.Peers {
		i := slices.IndexFunc(f.peers, func(p wgtypes.Peer) bool { return p.PublicKey == change.PublicKey })
		switch {
		case change.Remove:
			if i >= 0 {
				f.peers = slices.Delete(f.peers, i, i+1)
			}
			continue
		case i < 0 && change.UpdateOnly:
			continue
		case i < 0:
			i = len(f.peers)
			f.peers = append(f.peers, wgtypes.Peer{PublicKey: change.PublicKey})
		}
		if change.ReplaceAllowedIPs {
			f.peers[i].AllowedIPs = nil
		}
		// An AllowedIP is on one peer only, adding it moves it
		for _, n := range change.AllowedIPs {
			for j := range f.peers {
				f.peers[j].AllowedIPs = slices.DeleteFunc(f.peers[j].AllowedIPs, func(o net.IPNet) bool { return o.String() == n.String() })
			}
			f.peers[i].AllowedIPs = append(f.peers[i].AllowedIPs, n)
		}
	}
	return nil
}

func ipNets(t *testing.T, list ...string) []net.IPNet {
	t.Helper()
	var out []net.IPNet
	for _, s := range list {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, *n)
	}
	return out
}

func newTestConverter(f *fakeSystem, filterPrefix string) *converter {
	return &converter{
		iface:        "wt0",
		ipv6Format:   envDefaults["IPV6_FORMAT"],
		filterPrefix: filterPrefix,
		links:        f,
		wg:           f,
	}
}

// written returns the AllowedIPs sent for the peer over all writes.
func (f *fakeSystem) written(key wgtypes.Key) []string {
	var out []string
	for _, cfg := range f.configs {
		for _, peer := range cfg.Peers {
			if peer.PublicKey == key {
				for _, n := range peer.AllowedIPs {
					out = append(out, n.String())
				}
			}
		}
	}
	return out
}

func TestConvertIPv4ToIPv6(t *testing.T) {
	format := envDefaults["IPV6_FORMAT"]
	for in, want := range map[string]string{
		"10.0.100.5/16":  "fc12::0a00:6405/112",
		"100.100.0.2/32": "fc12::6464:0002/128",
		"0.0.0.0/0":      "::/0",
	} {
		ip, ipNet, err := net.ParseCIDR(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := *convertIPv4ToIPv6(&format, &net.IPNet{IP: ip.To4(), Mask: ipNet.Mask}); got != want {
			t.Errorf("convert(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestConvertAddsAddressAndAllowedIPs(t *testing.T) {
	f := &fakeSystem{
		addrs: []string{"100.100.5.6/16", "192.168.100.1/24"},
		peers: []wgtypes.Peer{{PublicKey: keyA, AllowedIPs: ipNets(t, "100.100.0.2/32", "192.168.101.0/24")}},
	}
	if err := newTestConverter(f, "100.100").convert(); err != nil {
		t.Fatal(err)
	}

	if want := []string{"fc12::6464:506/112"}; !slices.Equal(f.added, want) {
		t.Errorf("added addresses %v, want %v", f.added, want)
	}
	if got := f.written(keyA); !slices.Contains(got, "fc12::6464:2/128") {
		t.Errorf("written AllowedIPs %v", got)
	}
}

func TestConvertWritesNothingIfAllPresent(t *testing.T) {
	f := &fakeSystem{peers: []wgtypes.Peer{{PublicKey: keyA, AllowedIPs: ipNets(t, "100.100.0.2/32", "fc12::6464:2/128")}}}
	if err := newTestConverter(f, "100.100").convert(); err != nil {
		t.Fatal(err)
	}
	if len(f.configs) != 0 {
		t.Errorf("wrote %+v", f.configs)
	}
}

// An address or AllowedIP can be shorter as text than the filter prefix.
func TestConvertFilterPrefixLongerThanAddress(t *testing.T) {
	f := &fakeSystem{
		addrs: []string{"10.1.1.1/8"},
		peers: []wgtypes.Peer{{PublicKey: keyA, AllowedIPs: ipNets(t, "::/0")}},
	}
	if err := newTestConverter(f, "100.100.100.").convert(); err != nil {
		t.Fatal(err)
	}
	if len(f.added) != 0 || len(f.configs) != 0 {
		t.Errorf("wrote %v %+v", f.added, f.configs)
	}
}

// A recreated interface has another index, the address has to be set on the new one.
func TestConvertFollowsRecreatedInterface(t *testing.T) {
	f := &fakeSystem{index: 3, addrs: []string{"100.100.5.6/16"}}
	c := newTestConverter(f, "100.100")
	for _, index := range []int{3, 4} {
		f.index = index
		if err := c.convert(); err != nil {
			t.Fatal(err)
		}
	}
	if want := []int{3, 4}; !slices.Equal(f.addedTo, want) {
		t.Errorf("address added to links %v, want %v", f.addedTo, want)
	}
}

// Without UpdateOnly a peer removed during a pass is created again.
func TestConvertDoesNotCreatePeers(t *testing.T) {
	f := &fakeSystem{peers: []wgtypes.Peer{{PublicKey: keyA, AllowedIPs: ipNets(t, "100.100.0.2/32")}}}
	if err := newTestConverter(f, "100.100").convert(); err != nil {
		t.Fatal(err)
	}
	if len(f.configs) != 1 || len(f.configs[0].Peers) != 1 || !f.configs[0].Peers[0].UpdateOnly {
		t.Errorf("want one update-only write, got %+v", f.configs)
	}
}

// Writing present entries back fails on an IPv4-mapped one and undoes removals made meanwhile.
func TestConvertSendsOnlyAdditions(t *testing.T) {
	f := &fakeSystem{peers: []wgtypes.Peer{{PublicKey: keyA, AllowedIPs: ipNets(t, "100.100.0.2/32", "::ffff:10.0.0.0/104")}}}
	if err := newTestConverter(f, "100.100").convert(); err != nil {
		t.Fatal(err)
	}
	if got, want := f.written(keyA), []string{"fc12::6464:2/128"}; !slices.Equal(got, want) {
		t.Errorf("written %v, want %v", got, want)
	}
	if len(f.configs) != 1 || f.configs[0].Peers[0].ReplaceAllowedIPs {
		t.Errorf("the list must not be replaced: %+v", f.configs)
	}
}

func TestParseInterval(t *testing.T) {
	if got, err := parseInterval("5m"); err != nil || got != 5*time.Minute {
		t.Errorf("parseInterval(5m) = %v, %v", got, err)
	}
	for _, in := range []string{"0", "-1s", "5"} {
		if got, err := parseInterval(in); err == nil {
			t.Errorf("parseInterval(%s) = %v, want an error", in, got)
		}
	}
}
