package engine

// resetSeed is a factory reset's seed: the kept management LAN is a bridge over a VLAN.
const resetSeed = `{"version":1,"lan":{"kind":"lan-closure","schemaVersion":1,"management":{"segment":"seg_00000000-0000-4000-8000-000000000002"},
"links":[{"id":"lnk_00000000-0000-4000-8000-000000000005","name":"lan-bridge","kind":"bridge","mtu":1500,"enabled":true,"members":["lnk_00000000-0000-4000-8000-000000000004"]},
{"id":"lnk_00000000-0000-4000-8000-000000000004","name":"lan-vlan","kind":"vlan","mtu":1500,"enabled":true,"parent":"lnk_00000000-0000-4000-8000-000000000001","vlanId":10},
{"id":"lnk_00000000-0000-4000-8000-000000000001","name":"lan0","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"52:54:00:aa:bb:01"}],
"segments":[{"id":"seg_00000000-0000-4000-8000-000000000002","name":"lan","link":"lnk_00000000-0000-4000-8000-000000000005","zone":"zon_00000000-0000-4000-8000-000000000002",
"addressing":{"ipv4":{"mode":"static","addresses":["192.0.2.7/24"]},"ipv6":{"mode":"none"}}}],"zones":[{"id":"zon_00000000-0000-4000-8000-000000000002","name":"lan"}],"addresses":[]},
"dhcp":{"enabled":true,"first":"192.0.2.10","last":"192.0.2.20"},
"reset":{"at":"2026-12-19T12:00:00Z","actor":{"kind":"account","id":"11111111-1111-4111-8111-111111111111"},"source":"192.0.2.50","backup":true},
"adminPasswordHash":"$argon2id$v=19$m=65536,t=3,p=1$fgKoxi0znklwPs3MOg7xMQ$ivchNjfh9HjMrBaRY2xhfn48o24Z/6K5PGXp8jZXZa0",
"adminConsoleHash":"$6$rounds=500000$qTzkW4jn36Xn2mkG$xI3oXgqsi0A6Culc2zf/DhK4pxs9KqSfuedg/V2fTxxp0W0gjkyvr843kLHTA1guzbLmx97aUkXSBH9sZreb2/"}`
