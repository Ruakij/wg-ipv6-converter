package main

import (
	"fmt"
	"slices"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func peer(t *testing.T, key wgtypes.Key, allowed ...string) wgtypes.Peer {
	t.Helper()
	return wgtypes.Peer{PublicKey: key, AllowedIPs: ipNets(t, allowed...)}
}

func pass(t *testing.T, c *converter) {
	t.Helper()
	if err := c.convert(); err != nil {
		t.Fatal(err)
	}
}

// passTwice runs the two passes it takes to remove what has no source anymore.
func passTwice(t *testing.T, c *converter) {
	t.Helper()
	pass(t, c)
	pass(t, c)
}

// expect compares the peers of the device and their AllowedIPs, order aside.
func (f *fakeSystem) expect(t *testing.T, want map[wgtypes.Key][]string) {
	t.Helper()
	got := make(map[wgtypes.Key][]string)
	for _, p := range f.peers {
		got[p.PublicKey] = []string{}
		for _, n := range p.AllowedIPs {
			got[p.PublicKey] = append(got[p.PublicKey], n.String())
		}
		slices.Sort(got[p.PublicKey])
	}
	for _, list := range want {
		slices.Sort(list)
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("peers:\n got %v\nwant %v", got, want)
	}
}

func TestRemovesConvertedWithItsSource(t *testing.T) {
	f := &fakeSystem{peers: []wgtypes.Peer{peer(t, keyA, "100.100.0.2/32", "100.100.9.0/24", "192.168.0.0/24")}}
	c := newTestConverter(f, "100.100")
	pass(t, c)

	f.peers[0] = peer(t, keyA, "100.100.0.2/32", "192.168.0.0/24", "fc12::6464:2/128", "fc12::6464:900/120")
	passTwice(t, c)
	f.expect(t, map[wgtypes.Key][]string{keyA: {"100.100.0.2/32", "192.168.0.0/24", "fc12::6464:2/128"}})

	// Replacing the list of a peer drops its traffic while the kernel refills it
	for _, cfg := range f.configs {
		for _, p := range cfg.Peers {
			if p.ReplaceAllowedIPs || (p.PublicKey == keyA && p.Remove) {
				t.Errorf("wrote %+v", cfg)
			}
		}
	}
}

func TestKeepsConvertedPresentBeforeStart(t *testing.T) {
	f := &fakeSystem{peers: []wgtypes.Peer{peer(t, keyA, "100.100.9.0/24", "fc12::6464:900/120", "fc12::6464:700/120")}}
	c := newTestConverter(f, "100.100")
	pass(t, c)

	f.peers[0] = peer(t, keyA, "fc12::6464:900/120", "fc12::6464:700/120")
	passTwice(t, c)
	f.expect(t, map[wgtypes.Key][]string{keyA: {"fc12::6464:900/120", "fc12::6464:700/120"}})
}

func TestKeepsSharedConvertedUntilAllSourcesAreGone(t *testing.T) {
	f := &fakeSystem{peers: []wgtypes.Peer{peer(t, keyA, "100.100.0.2/32", "100.100.0.3/32")}}
	c := newTestConverter(f, "100.100")
	// Leaves out the last octet, so both convert to fc12::6464:0/128
	c.ipv6Format = "fc12::%02x%02x:%02x00/%[5]d"
	pass(t, c)

	f.peers[0] = peer(t, keyA, "100.100.0.3/32", "fc12::6464:0/128")
	passTwice(t, c)
	f.expect(t, map[wgtypes.Key][]string{keyA: {"100.100.0.3/32", "fc12::6464:0/128"}})

	f.peers[0] = peer(t, keyA, "fc12::6464:0/128")
	passTwice(t, c)
	f.expect(t, map[wgtypes.Key][]string{keyA: {}})
}

func TestForgetsRemovedPeer(t *testing.T) {
	f := &fakeSystem{peers: []wgtypes.Peer{peer(t, keyA, "100.100.0.2/32")}}
	c := newTestConverter(f, "100.100")
	pass(t, c)

	f.peers = nil
	pass(t, c)

	// Set by someone else this time
	f.peers = []wgtypes.Peer{peer(t, keyA, "fc12::6464:2/128")}
	passTwice(t, c)
	f.expect(t, map[wgtypes.Key][]string{keyA: {"fc12::6464:2/128"}})
}

func TestForgetsConvertedRemovedByOthers(t *testing.T) {
	f := &fakeSystem{peers: []wgtypes.Peer{peer(t, keyA, "100.100.0.2/32")}}
	c := newTestConverter(f, "100.100")
	pass(t, c)

	f.peers[0] = peer(t, keyA)
	pass(t, c)

	f.peers[0] = peer(t, keyA, "fc12::6464:2/128")
	passTwice(t, c)
	f.expect(t, map[wgtypes.Key][]string{keyA: {"fc12::6464:2/128"}})
}

func TestForgetsRecreatedInterface(t *testing.T) {
	f := &fakeSystem{index: 3, peers: []wgtypes.Peer{peer(t, keyA, "100.100.0.2/32")}}
	c := newTestConverter(f, "100.100")
	pass(t, c)

	f.index = 4
	f.peers = []wgtypes.Peer{peer(t, keyA, "fc12::6464:2/128")}
	passTwice(t, c)
	f.expect(t, map[wgtypes.Key][]string{keyA: {"fc12::6464:2/128"}})
}

func TestConvertedFollowsItsSourceToAnotherPeer(t *testing.T) {
	f := &fakeSystem{peers: []wgtypes.Peer{peer(t, keyA, "100.100.9.0/24"), peer(t, keyB)}}
	c := newTestConverter(f, "100.100")
	pass(t, c)

	f.peers = []wgtypes.Peer{peer(t, keyA, "fc12::6464:900/120"), peer(t, keyB, "100.100.9.0/24")}
	pass(t, c)
	f.expect(t, map[wgtypes.Key][]string{keyA: {}, keyB: {"100.100.9.0/24", "fc12::6464:900/120"}})

	f.peers[1] = peer(t, keyB, "fc12::6464:900/120")
	passTwice(t, c)
	f.expect(t, map[wgtypes.Key][]string{keyA: {}, keyB: {}})
}

func TestDoesNotOwnPrefixTakenFromAnotherPeer(t *testing.T) {
	// The one of B is set by hand, converting the source of A moves it there
	f := &fakeSystem{peers: []wgtypes.Peer{peer(t, keyA, "100.100.9.0/24"), peer(t, keyB, "fc12::6464:900/120")}}
	c := newTestConverter(f, "100.100")
	pass(t, c)

	f.peers[0] = peer(t, keyA, "fc12::6464:900/120")
	passTwice(t, c)
	f.expect(t, map[wgtypes.Key][]string{keyA: {"fc12::6464:900/120"}, keyB: {}})
}

func TestKeepsConvertedWhileItsSourceIsGoneForOnePass(t *testing.T) {
	f := &fakeSystem{peers: []wgtypes.Peer{peer(t, keyA, "100.100.9.0/24")}}
	c := newTestConverter(f, "100.100")
	pass(t, c)
	both := []string{"100.100.9.0/24", "fc12::6464:900/120"}

	for range 2 {
		f.peers[0] = peer(t, keyA, "fc12::6464:900/120")
		pass(t, c)
		f.expect(t, map[wgtypes.Key][]string{keyA: {"fc12::6464:900/120"}})

		f.peers[0] = peer(t, keyA, both...)
		pass(t, c)
		f.expect(t, map[wgtypes.Key][]string{keyA: both})
	}
}

func TestRemovesConvertedWhenTheNewPeerOfItsSourceIsDeleted(t *testing.T) {
	// The source can have been gone for a pass before it shows up at the other peer
	for name, gone := range map[string]bool{"moved": false, "moved after a pass without": true} {
		t.Run(name, func(t *testing.T) {
			f := &fakeSystem{peers: []wgtypes.Peer{peer(t, keyA, "100.100.9.0/24"), peer(t, keyB)}}
			c := newTestConverter(f, "100.100")
			pass(t, c)

			f.peers = []wgtypes.Peer{peer(t, keyA, "fc12::6464:900/120"), peer(t, keyB)}
			if gone {
				pass(t, c)
			}
			f.peers[1] = peer(t, keyB, "100.100.9.0/24")
			f.beforeWrite = func() { f.peers = f.peers[:1] }
			pass(t, c)
			f.expect(t, map[wgtypes.Key][]string{keyA: {"fc12::6464:900/120"}})

			passTwice(t, c)
			f.expect(t, map[wgtypes.Key][]string{keyA: {}})
		})
	}
}

// Every write has to be a single netlink message, which wgctrl splits above 256 AllowedIPs.
func TestRemovesManyInSingleMessages(t *testing.T) {
	var sources []string
	for i := range 300 {
		sources = append(sources, fmt.Sprintf("100.100.%d.%d/32", i/256, i%256))
	}
	f := &fakeSystem{peers: []wgtypes.Peer{peer(t, keyA, sources...)}}
	c := newTestConverter(f, "100.100")
	pass(t, c)

	f.peers[0].AllowedIPs = f.peers[0].AllowedIPs[300:]
	f.configs = nil
	passTwice(t, c)
	f.expect(t, map[wgtypes.Key][]string{keyA: {}})

	for _, cfg := range f.configs {
		if len(cfg.Peers) != 2 || len(cfg.Peers[0].AllowedIPs) > 256 || !cfg.Peers[1].Remove {
			t.Errorf("want a temporary peer and its removal, got %d entries", len(cfg.Peers))
		}
	}
	if len(f.configs) != 2 {
		t.Errorf("want 2 writes, got %d", len(f.configs))
	}
}

func TestDeletesTemporaryPeerAfterFailure(t *testing.T) {
	f := &fakeSystem{peers: []wgtypes.Peer{peer(t, keyA, "100.100.0.2/32")}}
	c := newTestConverter(f, "100.100")
	pass(t, c)

	f.peers[0] = peer(t, keyA, "fc12::6464:2/128")
	pass(t, c)
	f.failWrite = len(f.configs) + 1
	if err := c.convert(); err == nil {
		t.Fatal("want the error of the write")
	}
	last := f.configs[len(f.configs)-1]
	if len(last.Peers) != 1 || !last.Peers[0].Remove || last.Peers[0].PublicKey == keyA {
		t.Errorf("temporary peer is not deleted: %+v", last)
	}
}
