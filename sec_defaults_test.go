package format

import "testing"

// TestDefaultSecParamsRequirement04: the defaults the agent compiles for a
// module without a row follow next/docs/04_sec_requirements.md.
func TestDefaultSecParamsRequirement04(t *testing.T) {
	p := DefaultSecParams()
	if p.Global.AggV4Prefix != 24 || p.Global.AggV6Prefix != 64 {
		t.Errorf("aggregation prefixes %d %d, want 24 64", p.Global.AggV4Prefix, p.Global.AggV6Prefix)
	}
	if p.DDoS.IP != (SecDDoSLevel{100, 100, 100, 100}) {
		t.Errorf("Dos defaults %+v", p.DDoS.IP)
	}
	if p.DDoS.Subnet != (SecDDoSLevel{1000, 1000, 100, 1000}) {
		t.Errorf("DDos defaults %+v", p.DDoS.Subnet)
	}
	if g := p.DomainGuard; g.UntrustedConcurrent != 100 || g.DomainConcurrent != 0 || g.DomainRequests != 0 {
		t.Errorf("domain guard defaults %d %d %d", g.UntrustedConcurrent, g.DomainConcurrent, g.DomainRequests)
	}
	if p.FailRcode.Limit != 50 {
		t.Errorf("response status threshold %d, want 50", p.FailRcode.Limit)
	}
	if p.Global.EventLogMask != 0 {
		t.Errorf("event log mask %#x, want 0 (both logs off)", p.Global.EventLogMask)
	}
	if p.Global.AttackMode != AttackModeOff {
		t.Errorf("attack mode %d, want off", p.Global.AttackMode)
	}
	if p.Gray.DenyUntrusted != 0 || p.Gray.WindowLimit != 10 || p.Gray.DailyLimit != 100 {
		t.Errorf("gray defaults %+v", p.Gray)
	}
	if p.Tunnel.LTMinResponses != 25 || p.Tunnel.LTRatioMilli != 800 {
		t.Errorf("tunnel low TTL defaults %d %d", p.Tunnel.LTMinResponses, p.Tunnel.LTRatioMilli)
	}
	for name, a := range map[string]SecAction{"ddos": p.DDoS.Act, "tunnel": p.Tunnel.Act,
		"domain guard": p.DomainGuard.Act, "fail rcode": p.FailRcode.Act, "cache": p.Cache.Act} {
		if a.DenyAction != DenyNODATA || a.BanEnable != 0 || a.BanSubnet != 0 || a.BanMode != BanDeny ||
			a.BanViolations != 10 || a.BanSeconds != 600 || a.QosLimit != 10 {
			t.Errorf("%s linked ban defaults %+v", name, a)
		}
	}
}
