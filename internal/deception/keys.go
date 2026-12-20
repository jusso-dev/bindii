package deception

import (
	"net/netip"

	"github.com/jusso-dev/bindii/internal/scoring"
)

type netipAddr = netip.Addr

func keyIP(keys []scoring.Key) (netip.Addr, bool) {
	for _, k := range keys {
		if k.Kind == scoring.KeyIP {
			a, err := netip.ParseAddr(k.Val)
			return a, err == nil
		}
	}
	return netip.Addr{}, false
}
