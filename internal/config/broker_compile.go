package config

// CompiledBroker is the runtime form of a `broker` block. Body is owned
// by the broker plugin.
type CompiledBroker struct {
	Name string
	Type string
	Body any
}

func compileBrokers(cp *CompiledPolicy, p *Policy) {
	if cp == nil || p == nil || len(p.Brokers) == 0 {
		return
	}
	add := func(name string) {
		if _, done := cp.BrokersByName[name]; done {
			return
		}
		ent, ok := p.Brokers[name]
		if !ok || ent == nil || ent.Plugin == nil {
			return
		}
		b := &CompiledBroker{Name: name, Type: ent.Plugin.Type, Body: ent.Body}
		cp.Brokers = append(cp.Brokers, b)
		cp.BrokersByName[name] = b
	}
	for _, name := range p.Order {
		add(name)
	}
	for name := range p.Brokers {
		add(name)
	}
}
