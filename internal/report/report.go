package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/h4-labs/mcp-diff/internal/diff"
)

// FormatMarkdown renders a concise, sober Markdown drift report.
func FormatMarkdown(rep *diff.DiffReport) string {
	var b strings.Builder
	b.WriteString("# mcp-diff Report\n\n")
	fmt.Fprintf(&b, "- **Format:** `%s`\n", rep.Format)
	if rep.BeforeSource != "" {
		fmt.Fprintf(&b, "- **Comparison:** `%s` → `%s`\n", rep.BeforeSource, rep.AfterSource)
	} else if rep.AfterSource != "" {
		fmt.Fprintf(&b, "- **Target:** `%s`\n", rep.AfterSource)
	}
	fmt.Fprintf(&b, "- **Findings:** `%d` (`CRITICAL: %d`, `HIGH: %d`, `MEDIUM: %d`, `LOW: %d`)\n\n",
		len(rep.Findings), rep.CriticalCount, rep.HighCount, rep.MediumCount, rep.LowCount)

	if len(rep.Findings) == 0 {
		if rep.BeforeSource == "" && rep.AfterSource != "" {
			b.WriteString("No security issues found in MCP snapshot.\n")
		} else {
			b.WriteString("No security-relevant MCP drift detected.\n")
		}
		return b.String()
	}

	b.WriteString("| Rule | Severity | Target | Summary |\n")
	b.WriteString("|---|---|---|---|\n")
	for _, f := range rep.Findings {
		fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | %s — %s |\n",
			f.RuleID, f.Severity, escapeCell(f.Target), escapeCell(f.Title), escapeCell(f.Detail))
	}
	return b.String()
}

func escapeCell(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "`", "'")
	return strings.ReplaceAll(s, "|", "\\|")
}

// ToSARIF serializes a DiffReport as SARIF 2.1.0 for GitHub Code Scanning / CI gates.
func ToSARIF(rep *diff.DiffReport, version string) ([]byte, error) {
	ruleIdx := map[string]int{}
	rules := make([]map[string]any, 0)
	results := make([]map[string]any, 0, len(rep.Findings))

	artifact := rep.AfterSource
	if artifact == "" {
		artifact = "mcp-snapshot.json"
	}
	artifact = encodeSARIFURI(artifact)

	for _, f := range rep.Findings {
		idx, ok := ruleIdx[f.RuleID]
		if !ok {
			idx = len(rules)
			ruleIdx[f.RuleID] = idx
			tags := []string{"security", "mcp"}
			if f.CWE != "" {
				tags = append(tags, f.CWE)
			}
			rules = append(rules, map[string]any{
				"id":               f.RuleID,
				"shortDescription": map[string]any{"text": f.Title},
				"properties":       map[string]any{"tags": tags},
			})
		}
		level := "note"
		switch strings.ToUpper(f.Severity) {
		case "CRITICAL", "HIGH":
			level = "error"
		case "MEDIUM":
			level = "warning"
		}
		fpSum := sha256.Sum256([]byte(f.RuleID + "\x00" + f.Target + "\x00" + f.Detail))
		results = append(results, map[string]any{
			"ruleId":    f.RuleID,
			"ruleIndex": idx,
			"level":     level,
			"message":   map[string]any{"text": fmt.Sprintf("[%s] %s: %s", f.Target, f.Title, f.Detail)},
			"partialFingerprints": map[string]string{
				"primaryLocationLineHash": hex.EncodeToString(fpSum[:16]),
			},
			"locations": []map[string]any{{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": artifact},
				},
			}},
		})
	}

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{
				"driver": map[string]any{
					"name":           "mcp-diff",
					"version":        version,
					"informationUri": "https://github.com/h4-labs/mcp-diff",
					"rules":          rules,
				},
			},
			"results": results,
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func encodeSARIFURI(p string) string {
	s := strings.ReplaceAll(p, `\`, "/")
	prefix := ""
	if len(s) >= 2 && s[1] == ':' && ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) {
		prefix = s[:2]
		s = s[2:]
	}
	parts := strings.Split(s, "/")
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		parts[i] = url.PathEscape(seg)
	}
	return prefix + strings.Join(parts, "/")
}
