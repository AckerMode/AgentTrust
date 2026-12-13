package schemas

import _ "embed"

// NeuroSANNetworkSchema holds the pinned Draft 2020-12 Neuro SAN Agent Network JSON Schema.
//
//go:embed agent_network.schema.json
var NeuroSANNetworkSchema []byte
