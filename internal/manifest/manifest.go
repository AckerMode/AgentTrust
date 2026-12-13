package manifest

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
)

// Manifest represents a parsed Open Agentic Web agent-manifest.json.
type Manifest struct {
	Brand        string         `json:"brand,omitempty"`
	Networks     []NetworkEntry `json:"networks"`
	LLMRouter    *LLMRouter     `json:"llm_router,omitempty"`
	AllowedPeers []string       `json:"allowed_peers,omitempty"`
	PeerPolicy   *PeerPolicy    `json:"peer_policy,omitempty"`
	AgentMCP     map[string]any `json:"agent_mcp,omitempty"`
	Theme        map[string]any `json:"theme,omitempty"`
	Linking      map[string]any `json:"linking,omitempty"`
	Deployment   map[string]any `json:"deployment,omitempty"`
	Actions      *ActionsMeta   `json:"actions,omitempty"`
	CodedTools   map[string]any `json:"coded_tools,omitempty"`
	Raw          map[string]any `json:"-"`
}

type NetworkEntry struct {
	Name          string         `json:"name"`
	FrontMan      string         `json:"front_man"`
	Hocon         string         `json:"hocon"`
	Description   string         `json:"description,omitempty"`
	Tags          []string       `json:"tags,omitempty"`
	SampleQueries []string       `json:"sample_queries,omitempty"`
	Raw           map[string]any `json:"-"`
}

type LLMRouter struct {
	BaseURL         string `json:"base_url,omitempty"`
	Mock            bool   `json:"mock,omitempty"`
	BYOKRouter      string `json:"byok_router,omitempty"`
	PublisherFunded bool   `json:"publisher_funded,omitempty"`
}

type PeerPolicy struct {
	Mode        string   `json:"mode,omitempty"`
	DenyOrigins []string `json:"deny_origins,omitempty"`
	Note        string   `json:"note,omitempty"`
}

type ActionsMeta struct {
	Version    int      `json:"version,omitempty"`
	Module     string   `json:"module,omitempty"`
	Bridge     string   `json:"bridge,omitempty"`
	AgentTools []string `json:"agentTools,omitempty"`
}

// LinksMap represents links.json peer bindings.
type LinksMap struct {
	Version  int                          `json:"version"`
	Networks map[string]map[string]string `json:"networks"`
	Raw      map[string]any               `json:"-"`
}

// TargetResolution decomposes a user-supplied URL into manifest URL, site base, and requested network name.
type TargetResolution struct {
	OriginalURL      string
	SiteBaseURL      string
	ManifestURL      string
	LinksURL         string
	TargetOrigin     string
	RequestedNetwork string // empty when user gave site root or /agent-manifest.json
}

// ResolveTarget computes the manifest URL and optional requested network name per Open Agentic Web MVP Spec 3.2.
func ResolveTarget(rawURL string) (TargetResolution, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return TargetResolution{}, fmt.Errorf("invalid target URL %q", rawURL)
	}
	origin := strings.ToLower(u.Scheme) + "://" + u.Host
	p := u.Path

	var basePath, reqNet string
	switch {
	case strings.HasSuffix(p, "/agent-manifest.json"):
		basePath = strings.TrimSuffix(p, "/agent-manifest.json")
	case p == "" || p == "/" || strings.HasSuffix(p, "/"):
		basePath = strings.TrimRight(p, "/")
	default:
		// Final path component is the requested network name; preceding path is site base.
		dir := path.Dir(p)
		if dir == "." || dir == "/" {
			basePath = ""
		} else {
			basePath = strings.TrimRight(dir, "/")
		}
		seg := path.Base(p)
		if decoded, err := url.PathUnescape(seg); err == nil {
			reqNet = decoded
		} else {
			reqNet = seg
		}
	}

	siteBase := origin + basePath
	return TargetResolution{
		OriginalURL:      rawURL,
		SiteBaseURL:      siteBase,
		ManifestURL:      siteBase + "/agent-manifest.json",
		LinksURL:         siteBase + "/links.json",
		TargetOrigin:     origin,
		RequestedNetwork: reqNet,
	}, nil
}

// ParseManifest parses agent-manifest.json bytes into a typed Manifest preserving Raw fields.
func ParseManifest(data []byte) (*Manifest, error) {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("malformed manifest JSON: %w", err)
	}
	if raw == nil {
		return nil, errors.New("manifest must be a JSON object")
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("invalid manifest structure: %w", err)
	}
	m.Raw = raw
	if rawNets, ok := raw["networks"].([]any); ok {
		for i, item := range rawNets {
			if i < len(m.Networks) {
				if obj, ok := item.(map[string]any); ok {
					m.Networks[i].Raw = obj
				}
			}
		}
	}
	return &m, nil
}

// SelectNetworks returns the exact requested network (rejecting duplicates or missing names),
// or all networks if requestedName is empty (rejecting ambiguous selection when >1 if caller demands single).
func SelectNetworks(m *Manifest, requestedName string, allowMultiple bool) ([]NetworkEntry, []string, error) {
	if len(m.Networks) == 0 {
		return nil, nil, errors.New("manifest declares no networks")
	}
	counts := make(map[string]int, len(m.Networks))
	var duplicates []string
	for _, n := range m.Networks {
		if n.Name == "" {
			continue
		}
		counts[n.Name]++
		if counts[n.Name] == 2 {
			duplicates = append(duplicates, n.Name)
		}
	}
	if requestedName != "" {
		var matches []NetworkEntry
		for _, n := range m.Networks {
			if n.Name == requestedName {
				matches = append(matches, n)
			}
		}
		if len(matches) == 0 {
			return nil, duplicates, fmt.Errorf("requested network %q not found in manifest", requestedName)
		}
		if len(matches) > 1 {
			return nil, duplicates, fmt.Errorf("ambiguous network selection: %q appears %d times in manifest", requestedName, len(matches))
		}
		return matches, duplicates, nil
	}
	if len(m.Networks) > 1 && !allowMultiple {
		return nil, duplicates, fmt.Errorf("ambiguous network selection: manifest publishes %d networks and no network name was specified", len(m.Networks))
	}
	return m.Networks, duplicates, nil
}

// ResolveRef resolves a relative or absolute artifact reference against siteBaseURL.
func ResolveRef(siteBaseURL, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", errors.New("empty artifact reference")
	}
	base, err := url.Parse(strings.TrimRight(siteBaseURL, "/") + "/")
	if err != nil {
		return "", fmt.Errorf("invalid site base %q: %w", siteBaseURL, err)
	}
	rel, err := url.Parse(ref)
	if err != nil {
		return "", fmt.Errorf("invalid reference %q: %w", ref, err)
	}
	return base.ResolveReference(rel).String(), nil
}

// ParseLinks parses links.json into a structured LinksMap.
func ParseLinks(data []byte) (*LinksMap, error) {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("malformed links.json: %w", err)
	}
	if raw == nil {
		return nil, errors.New("links.json must be a JSON object")
	}
	var lm LinksMap
	if err := json.Unmarshal(data, &lm); err != nil {
		return nil, fmt.Errorf("invalid links.json structure: %w", err)
	}
	lm.Raw = raw
	return &lm, nil
}
