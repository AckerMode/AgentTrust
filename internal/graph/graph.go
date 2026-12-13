package graph

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/agenttrust/agenttrust/internal/manifest"
	"github.com/agenttrust/agenttrust/internal/model"
)

// BuildResult returns the constructed graph along with any extraction limit warnings or cycles.
type BuildResult struct {
	Graph          model.NormalizedGraph
	Cycles         [][]string
	MaxDepth       int
	LimitExceeded  bool
	LimitReason    string
	UnresolvedRefs []string
}

// Build constructs the normalized capability and delegation graph from parsed networks.
func Build(scanID string, nets []model.AgentNetwork, m *manifest.Manifest, siteOrigin string, maxAgents, maxEdges int) BuildResult {
	res := BuildResult{}
	nodeMap := make(map[string]model.GraphNode)
	var edgeList []model.GraphEdge

	addNode := func(n model.GraphNode) {
		if _, exists := nodeMap[n.ID]; !exists {
			nodeMap[n.ID] = n
		}
	}

	addEdge := func(e model.GraphEdge) {
		if maxEdges > 0 && len(edgeList) >= maxEdges {
			res.LimitExceeded = true
			res.LimitReason = fmt.Sprintf("graph edge count exceeded limit (%d)", maxEdges)
			return
		}
		edgeList = append(edgeList, e)
	}

	for _, net := range nets {
		if maxAgents > 0 && len(net.Agents) > maxAgents {
			res.LimitExceeded = true
			res.LimitReason = fmt.Sprintf("network %q agent count (%d) exceeded limit (%d)", net.Name, len(net.Agents), maxAgents)
		}

		agentByName := make(map[string]model.Agent, len(net.Agents))
		for _, ag := range net.Agents {
			agentByName[ag.AgentName] = ag
			nType := ag.NodeType
			if nType == "" {
				nType = "agent"
			}
			inSchema, outSchema := extractSchemas(ag.FunctionSchemaJSON)
			addNode(model.GraphNode{
				ID:               nodeID(net.Name, ag.AgentName),
				Label:            ag.AgentName,
				NodeType:         nType,
				NetworkName:      net.Name,
				Origin:           siteOrigin,
				Description:      ag.Description,
				InputSchemaJSON:  inSchema,
				OutputSchemaJSON: outSchema,
				SourceArtifact:   net.SourceURL,
				SourcePointer:    ag.SourcePointer,
			})
		}

		actionSet := make(map[string]struct{}, len(net.ActionTools))
		for _, at := range net.ActionTools {
			actionSet[at] = struct{}{}
		}

		for _, ag := range net.Agents {
			srcID := nodeID(net.Name, ag.AgentName)
			for idx, tref := range ag.Tools {
				ptr := fmt.Sprintf("%s/tools/%d", ag.SourcePointer, idx)
				switch tv := tref.(type) {
				case map[string]any:
					mcpURL, _ := tv["url"].(string)
					ori := originOf(mcpURL, siteOrigin)
					dstID := "mcp:" + mcpURL
					addNode(model.GraphNode{
						ID:             dstID,
						Label:          mcpURL,
						NodeType:       "mcp_server",
						Origin:         ori,
						SourceArtifact: net.SourceURL,
						SourcePointer:  ptr,
					})
					addEdge(model.GraphEdge{
						ID:              fmt.Sprintf("%s:e%d", scanID, len(edgeList)+1),
						ScanID:          scanID,
						SourceNode:      srcID,
						DestinationNode: dstID,
						EdgeType:        "mcp_capability",
						SourceArtifact:  net.SourceURL,
						SourcePointer:   ptr,
						Capability:      mcpToolsSummary(tv),
						IsExternal:      ori != "" && ori != siteOrigin,
						ResolvedStatus:  "untested",
						TargetOrigin:    ori,
					})
				case string:
					if isMCPString(tv) {
						ori := originOf(tv, siteOrigin)
						dstID := "mcp:" + tv
						addNode(model.GraphNode{
							ID:             dstID,
							Label:          tv,
							NodeType:       "mcp_server",
							Origin:         ori,
							SourceArtifact: net.SourceURL,
							SourcePointer:  ptr,
						})
						addEdge(model.GraphEdge{
							ID:              fmt.Sprintf("%s:e%d", scanID, len(edgeList)+1),
							ScanID:          scanID,
							SourceNode:      srcID,
							DestinationNode: dstID,
							EdgeType:        "mcp_capability",
							SourceArtifact:  net.SourceURL,
							SourcePointer:   ptr,
							Capability:      "mcp",
							IsExternal:      ori != "" && ori != siteOrigin,
							ResolvedStatus:  "untested",
							TargetOrigin:    ori,
						})
					} else if isExternalString(tv) {
						ori := originOf(tv, siteOrigin)
						dstID := "peer:" + tv
						addNode(model.GraphNode{
							ID:             dstID,
							Label:          tv,
							NodeType:       "external_peer",
							Origin:         ori,
							SourceArtifact: net.SourceURL,
							SourcePointer:  ptr,
						})
						status := "untested"
						if !isPeerAllowed(ori, siteOrigin, m) {
							status = "unavailable"
						}
						addEdge(model.GraphEdge{
							ID:              fmt.Sprintf("%s:e%d", scanID, len(edgeList)+1),
							ScanID:          scanID,
							SourceNode:      srcID,
							DestinationNode: dstID,
							EdgeType:        "external_delegation",
							SourceArtifact:  net.SourceURL,
							SourcePointer:   ptr,
							Capability:      tv,
							IsExternal:      ori != siteOrigin,
							ResolvedStatus:  status,
							TargetOrigin:    ori,
						})
					} else if strings.HasPrefix(tv, "website_") {
						act := strings.TrimPrefix(tv, "website_")
						dstID := "action:" + act
						_, listedInManifest := actionSet[act]
						status := "verified"
						if !listedInManifest {
							status = "unresolved"
							res.UnresolvedRefs = append(res.UnresolvedRefs, tv)
						}
						addNode(model.GraphNode{
							ID:             dstID,
							Label:          tv,
							NodeType:       "site_action",
							Origin:         siteOrigin,
							SourceArtifact: net.SourceURL,
							SourcePointer:  ptr,
						})
						addEdge(model.GraphEdge{
							ID:              fmt.Sprintf("%s:e%d", scanID, len(edgeList)+1),
							ScanID:          scanID,
							SourceNode:      srcID,
							DestinationNode: dstID,
							EdgeType:        "site_action",
							SourceArtifact:  net.SourceURL,
							SourcePointer:   ptr,
							Capability:      act,
							IsExternal:      false,
							ResolvedStatus:  status,
							TargetOrigin:    siteOrigin,
						})
					} else if linkTarget, ok := net.Links[tv]; ok {
						ori := originOf(linkTarget, siteOrigin)
						dstID := "peer:" + linkTarget
						addNode(model.GraphNode{
							ID:             dstID,
							Label:          tv + " -> " + linkTarget,
							NodeType:       "external_peer",
							Origin:         ori,
							SourceArtifact: net.SourceURL,
							SourcePointer:  ptr,
						})
						addEdge(model.GraphEdge{
							ID:              fmt.Sprintf("%s:e%d", scanID, len(edgeList)+1),
							ScanID:          scanID,
							SourceNode:      srcID,
							DestinationNode: dstID,
							EdgeType:        "external_delegation",
							SourceArtifact:  net.SourceURL,
							SourcePointer:   ptr,
							Capability:      tv,
							IsExternal:      ori != siteOrigin,
							ResolvedStatus:  "untested",
							TargetOrigin:    ori,
						})
					} else if targetAg, exists := agentByName[tv]; exists {
						eType := "internal_delegation"
						if targetAg.Class != "" || targetAg.Toolbox != "" {
							eType = "local_tool"
						}
						addEdge(model.GraphEdge{
							ID:              fmt.Sprintf("%s:e%d", scanID, len(edgeList)+1),
							ScanID:          scanID,
							SourceNode:      srcID,
							DestinationNode: nodeID(net.Name, tv),
							EdgeType:        eType,
							SourceArtifact:  net.SourceURL,
							SourcePointer:   ptr,
							Capability:      tv,
							IsExternal:      false,
							ResolvedStatus:  "verified",
							TargetOrigin:    siteOrigin,
						})
					} else {
						// Unresolved reference!
						dstID := "unresolved:" + tv
						res.UnresolvedRefs = append(res.UnresolvedRefs, tv)
						addNode(model.GraphNode{
							ID:             dstID,
							Label:          tv,
							NodeType:       "unresolved",
							SourceArtifact: net.SourceURL,
							SourcePointer:  ptr,
						})
						addEdge(model.GraphEdge{
							ID:              fmt.Sprintf("%s:e%d", scanID, len(edgeList)+1),
							ScanID:          scanID,
							SourceNode:      srcID,
							DestinationNode: dstID,
							EdgeType:        "unresolved_reference",
							SourceArtifact:  net.SourceURL,
							SourcePointer:   ptr,
							Capability:      tv,
							IsExternal:      false,
							ResolvedStatus:  "unresolved",
						})
					}
				}
			}

			// Extract explicit data/context forwarding edges from allow blocks.
			if ag.Allow != nil {
				for _, dir := range []string{"to_downstream", "to_upstream", "from_downstream"} {
					if blk, ok := ag.Allow[dir].(map[string]any); ok {
						if sly, exists := blk["sly_data"]; exists {
							agHasExt := agentHasExternalTarget(ag.Tools, siteOrigin)
							addEdge(model.GraphEdge{
								ID:              fmt.Sprintf("%s:e%d", scanID, len(edgeList)+1),
								ScanID:          scanID,
								SourceNode:      srcID,
								DestinationNode: "data:" + dir,
								EdgeType:        "data_forwarding",
								SourceArtifact:  net.SourceURL,
								SourcePointer:   fmt.Sprintf("%s/allow/%s/sly_data", ag.SourcePointer, dir),
								Capability:      fmt.Sprintf("%v", sly),
								IsExternal:      (dir == "to_downstream" || dir == "to_upstream") && agHasExt,
								ResolvedStatus:  "verified",
								TargetOrigin:    siteOrigin,
							})
							addNode(model.GraphNode{
								ID:             "data:" + dir,
								Label:          "sly_data (" + dir + ")",
								NodeType:       "external_tool",
								SourceArtifact: net.SourceURL,
								SourcePointer:  fmt.Sprintf("%s/allow/%s/sly_data", ag.SourcePointer, dir),
							})
						}
					}
				}
			}
		}
	}

	// Populate reachability lists on nodes.
	adj := make(map[string][]model.GraphEdge)
	for _, e := range edgeList {
		adj[e.SourceNode] = append(adj[e.SourceNode], e)
	}
	for id, n := range nodeMap {
		for _, e := range adj[id] {
			switch e.EdgeType {
			case "internal_delegation", "external_delegation":
				n.AgentsCallable = appendUnique(n.AgentsCallable, e.DestinationNode)
			default:
				n.ToolsReachable = appendUnique(n.ToolsReachable, e.DestinationNode)
			}
			if e.IsExternal && e.TargetOrigin != "" {
				n.ExternalOrigins = appendUnique(n.ExternalOrigins, e.TargetOrigin)
			}
		}
		nodeMap[id] = n
	}

	nodes := make([]model.GraphNode, 0, len(nodeMap))
	for _, n := range nodeMap {
		nodes = append(nodes, n)
	}

	res.Graph = model.NormalizedGraph{Nodes: nodes, Edges: edgeList}
	res.Cycles, res.MaxDepth = analyzeTopology(adj, nets)
	return res
}

func analyzeTopology(adj map[string][]model.GraphEdge, nets []model.AgentNetwork) ([][]string, int) {
	var cycles [][]string
	state := make(map[string]int) // 0=unvisited, 1=visiting, 2=done
	var stack []string
	maxDepth := 0

	var dfs func(u string, depth int)
	dfs = func(u string, depth int) {
		if depth > maxDepth {
			maxDepth = depth
		}
		state[u] = 1
		stack = append(stack, u)
		for _, e := range adj[u] {
			if e.EdgeType != "internal_delegation" && e.EdgeType != "external_delegation" && e.EdgeType != "local_tool" {
				continue
			}
			v := e.DestinationNode
			if state[v] == 1 {
				for i, s := range stack {
					if s == v {
						cyc := append([]string(nil), stack[i:]...)
						cyc = append(cyc, v)
						cycles = append(cycles, cyc)
						break
					}
				}
			} else if state[v] == 0 {
				dfs(v, depth+1)
			}
		}
		stack = stack[:len(stack)-1]
		state[u] = 2
	}

	for _, net := range nets {
		if net.FrontAgent != "" {
			start := nodeID(net.Name, net.FrontAgent)
			if state[start] == 0 {
				dfs(start, 1)
			}
		}
		for _, ag := range net.Agents {
			id := nodeID(net.Name, ag.AgentName)
			if state[id] == 0 {
				dfs(id, 1)
			}
		}
	}
	return cycles, maxDepth
}

func nodeID(netName, agName string) string {
	return "agent:" + netName + ":" + agName
}

func extractSchemas(fnJSON string) (string, string) {
	if fnJSON == "" || fnJSON == "null" {
		return "", ""
	}
	return fnJSON, ""
}

func mcpToolsSummary(tv map[string]any) string {
	if arr, ok := tv["tools"].([]any); ok && len(arr) > 0 {
		parts := make([]string, 0, len(arr))
		for _, t := range arr {
			parts = append(parts, fmt.Sprintf("%v", t))
		}
		return strings.Join(parts, ",")
	}
	return "all_exposed_tools"
}

func isExternalString(s string) bool {
	ls := strings.ToLower(s)
	return strings.HasPrefix(ls, "http://") || strings.HasPrefix(ls, "https://") || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../")
}

func isMCPString(s string) bool {
	ls := strings.ToLower(s)
	if !strings.HasPrefix(ls, "http://") && !strings.HasPrefix(ls, "https://") {
		return false
	}
	return strings.Contains(ls, "/mcp/") || strings.HasSuffix(ls, "/mcp") || strings.Contains(ls, "//mcp.") || strings.Contains(ls, ".mcp.")
}

func originOf(rawURL, fallback string) string {
	if strings.HasPrefix(rawURL, "/") || strings.HasPrefix(rawURL, "./") || strings.HasPrefix(rawURL, "../") {
		return fallback
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func agentHasExternalTarget(tools []any, siteOrigin string) bool {
	for _, t := range tools {
		switch tv := t.(type) {
		case map[string]any:
			if u, _ := tv["url"].(string); u != "" {
				if o := originOf(u, siteOrigin); o != "" && o != siteOrigin {
					return true
				}
			}
		case string:
			if isExternalString(tv) || isMCPString(tv) {
				if o := originOf(tv, siteOrigin); o != "" && o != siteOrigin {
					return true
				}
			}
		}
	}
	return false
}

func isPeerAllowed(origin, selfOrigin string, m *manifest.Manifest) bool {
	if origin == "" || origin == selfOrigin {
		return true
	}
	if m == nil {
		return false
	}
	if m.PeerPolicy != nil {
		for _, d := range m.PeerPolicy.DenyOrigins {
			if strings.EqualFold(strings.TrimRight(d, "/"), origin) {
				return false
			}
		}
		if strings.EqualFold(m.PeerPolicy.Mode, "open") {
			return true
		}
	}
	for _, a := range m.AllowedPeers {
		t := strings.TrimRight(strings.TrimSpace(a), "/")
		if t == "*" || strings.EqualFold(t, origin) {
			return true
		}
	}
	return false
}

func appendUnique(slice []string, item string) []string {
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
}
