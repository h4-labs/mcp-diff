package snapshot

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"strings"
	"unicode/utf8"
)

const MaxFileBytes = 32 << 20 // 32 MiB safety cap

// Format identifies which MCP snapshot format was loaded.
type Format string

const (
	FormatRegistry Format = "registry"
	FormatLocal    Format = "local"
	FormatTools    Format = "tools"
)

// Snapshot is the normalized, secret-redacted security view of a registry export,
// local MCP client config, or tools/list response.
type Snapshot struct {
	Format  Format                 `json:"format"`
	Source  string                 `json:"source,omitempty"`
	Servers map[string]ServerEntry `json:"servers,omitempty"`
	Tools   map[string]ToolEntry   `json:"tools,omitempty"`
}

// RemoteEntry captures a remote MCP endpoint and declared credential fields (names only).
type RemoteEntry struct {
	Type            string   `json:"type,omitempty"`
	URL             string   `json:"url"`
	HeaderNames     []string `json:"headerNames,omitempty"`
	InsecureHeaders []string `json:"insecureHeaders,omitempty"`
	InsecureQuery   []string `json:"insecureQuery,omitempty"`
}

// PackageEntry captures a published package reference (OCI/npm/PyPI).
type PackageEntry struct {
	RegistryType string   `json:"registryType,omitempty"`
	Identifier   string   `json:"identifier"`
	Version      string   `json:"version,omitempty"`
	PinnedDigest bool     `json:"pinnedDigest"`
	InsecureEnv  []string `json:"insecureEnv,omitempty"`
	InsecureArgs []string `json:"insecureArgs,omitempty"`
}

// ServerEntry normalizes either a registry manifest or a local stdio/HTTP server entry.
type ServerEntry struct {
	Name          string         `json:"name"`
	Version       string         `json:"version,omitempty"`
	RepositoryURL string         `json:"repositoryUrl,omitempty"`
	Remotes       []RemoteEntry  `json:"remotes,omitempty"`
	Packages      []PackageEntry `json:"packages,omitempty"`
	Command       string         `json:"command,omitempty"`
	Args          []string       `json:"args,omitempty"`
	EnvKeys       []string       `json:"envKeys,omitempty"`
	URL           string         `json:"url,omitempty"`
	HeaderKeys    []string       `json:"headerKeys,omitempty"`
}

// ToolEntry captures a single MCP tool definition and its canonical SHA-256 digest.
type ToolEntry struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	SchemaHash  string `json:"schemaHash"`
	Digest      string `json:"digest"`
}

// LoadFile reads and parses an MCP snapshot file (capped at MaxFileBytes without stat TOCTOU).
func LoadFile(path string) (*Snapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > MaxFileBytes {
		return nil, fmt.Errorf("snapshot %s exceeds %d byte cap", path, MaxFileBytes)
	}
	snap, err := ParseBytes(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	snap.Source = path
	return snap, nil
}

// ParseBytes auto-detects and parses Registry, local client config, or tools/list JSON.
func ParseBytes(data []byte) (*Snapshot, error) {
	if len(data) == 0 {
		return nil, errors.New("empty snapshot")
	}
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "[") {
		var list []rawRegistryServer
		if err := json.Unmarshal(data, &list); err != nil {
			return nil, fmt.Errorf("parse registry array: %w", err)
		}
		return fromRegistryList(list), nil
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		if utf8.Valid(data) {
			if servers := parseCodexTOML(string(data)); len(servers) > 0 {
				return &Snapshot{
					Format:  FormatLocal,
					Servers: servers,
				}, nil
			}
		}
		return nil, fmt.Errorf("parse json object: %w", err)
	}
	if raw, ok := top["servers"]; ok {
		trimmedRaw := strings.TrimSpace(string(raw))
		if strings.HasPrefix(trimmedRaw, "{") {
			return fromLocalMap(raw)
		}
		var probe []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &probe); err == nil {
			isWrapped := false
			for _, obj := range probe {
				if _, hasSrv := obj["server"]; hasSrv {
					isWrapped = true
					break
				}
			}
			if isWrapped {
				var wrapped []rawRegistryEnvelope
				if err := json.Unmarshal(raw, &wrapped); err != nil {
					return nil, fmt.Errorf("parse wrapped registry servers: %w", err)
				}
				list := make([]rawRegistryServer, 0, len(wrapped))
				for _, w := range wrapped {
					list = append(list, w.Server)
				}
				return fromRegistryList(list), nil
			}
		}
		var flat []rawRegistryServer
		if err := json.Unmarshal(raw, &flat); err == nil {
			return fromRegistryList(flat), nil
		}
		return nil, errors.New("unrecognized registry servers schema")
	}
	if raw, ok := top["tools"]; ok {
		var tools []rawTool
		if err := json.Unmarshal(raw, &tools); err != nil {
			return nil, fmt.Errorf("parse tools list: %w", err)
		}
		return fromToolsList(tools), nil
	}
	if raw, ok := top["mcpServers"]; ok {
		snap, err := fromLocalMap(raw)
		if err != nil {
			return nil, err
		}
		if projRaw, hasProj := top["projects"]; hasProj {
			mergeClaudeProjectServers(snap, projRaw)
		}
		return snap, nil
	}
	if raw, ok := top["projects"]; ok {
		snap := &Snapshot{Format: FormatLocal, Servers: map[string]ServerEntry{}}
		mergeClaudeProjectServers(snap, raw)
		if len(snap.Servers) > 0 {
			return snap, nil
		}
	}
	if raw, ok := top["context_servers"]; ok {
		return fromLocalMap(raw)
	}
	if raw, ok := top["mcp"]; ok {
		return fromLocalMap(raw)
	}
	return nil, errors.New("unrecognized MCP snapshot format (expected servers, mcpServers, context_servers, mcp, tools, or Codex TOML [mcp_servers.*])")
}

type rawRegistryEnvelope struct {
	Server rawRegistryServer `json:"server"`
}

type rawRegistryServer struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	Repository struct {
		URL string `json:"url"`
	} `json:"repository"`
	Remotes  []rawRemote  `json:"remotes"`
	Packages []rawPackage `json:"packages"`
}

type rawRemote struct {
	Type    string     `json:"type"`
	URL     string     `json:"url"`
	Headers []rawKVDef `json:"headers"`
}

type rawPackage struct {
	RegistryType         string     `json:"registryType"`
	Identifier           string     `json:"identifier"`
	Version              string     `json:"version"`
	EnvironmentVariables []rawKVDef `json:"environmentVariables"`
	PackageArguments     []rawKVDef `json:"packageArguments"`
}

type rawKVVar struct {
	IsSecret bool `json:"isSecret"`
}

type rawKVDef struct {
	Name      string              `json:"name"`
	Value     string              `json:"value"`
	IsSecret  bool                `json:"isSecret"`
	Variables map[string]rawKVVar `json:"variables"`
}

func (kv rawKVDef) isSecretFlagged() bool {
	if kv.IsSecret {
		return true
	}
	if len(kv.Variables) == 0 || kv.Value == "" {
		return false
	}
	s := kv.Value
	for {
		open := strings.IndexByte(s, '{')
		if open < 0 {
			break
		}
		rest := s[open+1:]
		closeIdx := strings.IndexByte(rest, '}')
		if closeIdx < 0 {
			break
		}
		if closeIdx > 0 {
			name := rest[:closeIdx]
			if v, ok := kv.Variables[name]; ok && v.IsSecret {
				return true
			}
		}
		s = rest[closeIdx+1:]
	}
	return false
}

type rawLocalServer struct {
	Command     json.RawMessage   `json:"command"`
	Args        []string          `json:"args"`
	Env         map[string]any    `json:"env"`
	Environment map[string]any    `json:"environment"`
	URL         string            `json:"url"`
	ServerURL   string            `json:"serverUrl"`
	HTTPURL     string            `json:"httpUrl"`
	Endpoint    string            `json:"endpoint"`
	Headers     map[string]string `json:"headers"`
	HTTPHeaders map[string]string `json:"http_headers"`
}

type rawTool struct {
	Name         string          `json:"name"`
	Description  string          `json:"description"`
	InputSchema  json.RawMessage `json:"inputSchema"`
	OutputSchema json.RawMessage `json:"outputSchema"`
	Annotations  json.RawMessage `json:"annotations"`
}

// IsSecretLikeName reports whether a header, query parameter, or env var key
// looks credential-bearing after filtering common metadata suffixes.
func IsSecretLikeName(name string) bool {
	l := strings.ToLower(strings.TrimSpace(name))
	for _, suf := range []string{"_expires", "_expiry", "_header", "_hint", "_label", "_ttl", "_enabled", "_format", "_version", "-expires", "-expiry", "-header"} {
		if strings.HasSuffix(l, suf) {
			return false
		}
	}
	for _, kw := range []string{"authorization", "token", "secret", "api_key", "apikey", "api-key", "password", "passwd", "bearer", "cookie", "credential", "x-auth"} {
		if strings.Contains(l, kw) {
			return true
		}
	}
	return false
}

func fromRegistryList(list []rawRegistryServer) *Snapshot {
	snap := &Snapshot{
		Format:  FormatRegistry,
		Servers: make(map[string]ServerEntry, len(list)),
	}
	for _, rs := range list {
		if rs.Name == "" {
			continue
		}
		se := ServerEntry{
			Name:          rs.Name,
			Version:       rs.Version,
			RepositoryURL: strings.TrimSpace(rs.Repository.URL),
		}
		for _, r := range rs.Remotes {
			re := RemoteEntry{
				Type: strings.ToLower(strings.TrimSpace(r.Type)),
				URL:  strings.TrimSpace(r.URL),
			}
			for _, h := range r.Headers {
				if h.Name != "" {
					re.HeaderNames = append(re.HeaderNames, h.Name)
				}
				if IsSecretLikeName(h.Name) && !h.isSecretFlagged() {
					re.InsecureHeaders = append(re.InsecureHeaders, h.Name)
				}
			}
			sort.Strings(re.HeaderNames)
			sort.Strings(re.InsecureHeaders)
			if u, uerr := url.Parse(re.URL); uerr == nil && u.RawQuery != "" {
				seenQ := map[string]bool{}
				for k := range u.Query() {
					if k != "" && IsSecretLikeName(k) && !seenQ[k] {
						seenQ[k] = true
						re.InsecureQuery = append(re.InsecureQuery, k)
					}
				}
				sort.Strings(re.InsecureQuery)
			}
			se.Remotes = append(se.Remotes, re)
		}
		sort.Slice(se.Remotes, func(i, j int) bool {
			return se.Remotes[i].URL < se.Remotes[j].URL
		})
		for _, p := range rs.Packages {
			pe := PackageEntry{
				RegistryType: strings.ToLower(strings.TrimSpace(p.RegistryType)),
				Identifier:   strings.TrimSpace(p.Identifier),
				Version:      strings.TrimSpace(p.Version),
				PinnedDigest: hasValidSHA256Pin(p.Identifier, p.Version),
			}
			for _, ev := range p.EnvironmentVariables {
				if IsSecretLikeName(ev.Name) && !ev.isSecretFlagged() {
					pe.InsecureEnv = append(pe.InsecureEnv, ev.Name)
				}
			}
			for _, pa := range p.PackageArguments {
				if IsSecretLikeName(pa.Name) && !pa.isSecretFlagged() {
					pe.InsecureArgs = append(pe.InsecureArgs, pa.Name)
				}
			}
			sort.Strings(pe.InsecureEnv)
			sort.Strings(pe.InsecureArgs)
			se.Packages = append(se.Packages, pe)
		}
		sort.Slice(se.Packages, func(i, j int) bool {
			return se.Packages[i].Identifier < se.Packages[j].Identifier
		})
		key := se.Name
		if prev, dup := snap.Servers[key]; dup && prev.Version != se.Version && se.Version != "" {
			key = se.Name + "@" + se.Version
		}
		snap.Servers[key] = se
	}
	return snap
}

func mergeClaudeProjectServers(snap *Snapshot, projRaw json.RawMessage) {
	var projects map[string]map[string]json.RawMessage
	if err := json.Unmarshal(projRaw, &projects); err != nil {
		return
	}
	keys := make([]string, 0, len(projects))
	for k := range projects {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, p := range keys {
		raw, ok := projects[p]["mcpServers"]
		if !ok {
			continue
		}
		sub, err := fromLocalMap(raw)
		if err != nil {
			continue
		}
		for name, entry := range sub.Servers {
			if _, exists := snap.Servers[name]; !exists {
				snap.Servers[name] = entry
			} else {
				entry.Name = p + ":" + name
				snap.Servers[entry.Name] = entry
			}
		}
	}
}

func parseCommandField(raw json.RawMessage, extraArgs []string) (string, []string, map[string]any) {
	if len(raw) == 0 {
		return "", append([]string(nil), extraArgs...), nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s), append([]string(nil), extraArgs...), nil
	}
	var arr []string
	if err := json.Unmarshal(raw, &arr); err == nil && len(arr) > 0 {
		combined := make([]string, 0, len(arr)-1+len(extraArgs))
		combined = append(combined, arr[1:]...)
		combined = append(combined, extraArgs...)
		return strings.TrimSpace(arr[0]), combined, nil
	}
	var obj struct {
		Path string         `json:"path"`
		Args []string       `json:"args"`
		Env  map[string]any `json:"env"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil && (obj.Path != "" || len(obj.Args) > 0 || len(obj.Env) > 0) {
		combined := make([]string, 0, len(obj.Args)+len(extraArgs))
		combined = append(combined, obj.Args...)
		combined = append(combined, extraArgs...)
		return strings.TrimSpace(obj.Path), combined, obj.Env
	}
	return "", append([]string(nil), extraArgs...), nil
}

func fromLocalMap(raw json.RawMessage) (*Snapshot, error) {
	var m map[string]rawLocalServer
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse local mcpServers: %w", err)
	}
	snap := &Snapshot{
		Format:  FormatLocal,
		Servers: make(map[string]ServerEntry, len(m)),
	}
	for name, ls := range m {
		cmd, args, nestedEnv := parseCommandField(ls.Command, ls.Args)
		envSet := make(map[string]bool, len(ls.Env)+len(ls.Environment)+len(nestedEnv))
		for k := range ls.Env {
			envSet[k] = true
		}
		for k := range ls.Environment {
			envSet[k] = true
		}
		for k := range nestedEnv {
			envSet[k] = true
		}
		envKeys := make([]string, 0, len(envSet))
		for k := range envSet {
			envKeys = append(envKeys, k)
		}
		sort.Strings(envKeys)

		headerSet := make(map[string]bool, len(ls.Headers)+len(ls.HTTPHeaders))
		for k := range ls.Headers {
			headerSet[k] = true
		}
		for k := range ls.HTTPHeaders {
			headerSet[k] = true
		}
		headerKeys := make([]string, 0, len(headerSet))
		for k := range headerSet {
			headerKeys = append(headerKeys, k)
		}
		sort.Strings(headerKeys)

		rawURL := ls.URL
		if strings.TrimSpace(rawURL) == "" {
			rawURL = ls.ServerURL
		}
		if strings.TrimSpace(rawURL) == "" {
			rawURL = ls.HTTPURL
		}
		if strings.TrimSpace(rawURL) == "" {
			rawURL = ls.Endpoint
		}

		snap.Servers[name] = ServerEntry{
			Name:       name,
			Command:    cmd,
			Args:       args,
			EnvKeys:    envKeys,
			URL:        strings.TrimSpace(rawURL),
			HeaderKeys: headerKeys,
		}
	}
	return snap, nil
}

func fromToolsList(tools []rawTool) *Snapshot {
	snap := &Snapshot{
		Format: FormatTools,
		Tools:  make(map[string]ToolEntry, len(tools)),
	}
	for _, t := range tools {
		if t.Name == "" {
			continue
		}
		sh := canonicalHash(t.InputSchema)
		oh := canonicalHash(t.OutputSchema)
		ah := canonicalHash(t.Annotations)
		full := sha256.Sum256([]byte(t.Name + "\x00" + t.Description + "\x00" + sh + "\x00" + oh + "\x00" + ah))
		snap.Tools[t.Name] = ToolEntry{
			Name:        t.Name,
			Description: t.Description,
			SchemaHash:  sh,
			Digest:      hex.EncodeToString(full[:]),
		}
	}
	return snap
}

func hasValidSHA256Pin(ident, ver string) bool {
	return containsSHA256Hex(ident, "@sha256:") || containsSHA256Hex(ver, "sha256:")
}

func containsSHA256Hex(s, prefix string) bool {
	idx := strings.Index(strings.ToLower(s), prefix)
	if idx < 0 {
		return false
	}
	rest := s[idx+len(prefix):]
	if len(rest) < 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := rest[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(rest) == 64 || !((rest[64] >= '0' && rest[64] <= '9') || (rest[64] >= 'a' && rest[64] <= 'f') || (rest[64] >= 'A' && rest[64] <= 'F'))
}

func canonicalHash(raw json.RawMessage) string {
	if len(raw) == 0 {
		sum := sha256.Sum256([]byte("{}"))
		return hex.EncodeToString(sum[:])
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		sum := sha256.Sum256(raw)
		return hex.EncodeToString(sum[:])
	}
	// encoding/json marshals map keys in sorted order deterministically.
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
