package manifest

import "testing"

func TestResolveTargetAndSelectNetworks(t *testing.T) {
	r1, err := ResolveTarget("https://peer.example/agents/transit")
	if err != nil {
		t.Fatal(err)
	}
	if r1.ManifestURL != "https://peer.example/agents/agent-manifest.json" || r1.RequestedNetwork != "transit" {
		t.Fatalf("unexpected resolution: %+v", r1)
	}

	r2, err := ResolveTarget("https://peer.example/agent-manifest.json")
	if err != nil || r2.RequestedNetwork != "" || r2.SiteBaseURL != "https://peer.example" {
		t.Fatalf("unexpected root manifest resolution: %+v err=%v", r2, err)
	}

	raw := []byte(`{"networks":[{"name":"a","front_man":"fa","hocon":"./a.json"},{"name":"b","front_man":"fb","hocon":"./b.json"}]}`)
	m, err := ParseManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	sel, _, err := SelectNetworks(m, "b", false)
	if err != nil || len(sel) != 1 || sel[0].Name != "b" {
		t.Fatalf("exact match failed: %+v err=%v", sel, err)
	}
	if _, _, err := SelectNetworks(m, "missing", false); err == nil {
		t.Fatal("expected error when requested network does not exist")
	}
	if _, _, err := SelectNetworks(m, "", false); err == nil {
		t.Fatal("expected ambiguity error when multiple networks exist and allowMultiple=false")
	}

	lm, err := ParseLinks([]byte(`{"version":1,"networks":{"a":{"transit":"https://peer.example/transit"}}}`))
	if err != nil || lm.Networks["a"]["transit"] != "https://peer.example/transit" {
		t.Fatalf("links parse failed: %+v err=%v", lm, err)
	}
}
