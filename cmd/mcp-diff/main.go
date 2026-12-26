package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/h4-labs/mcp-diff/internal/diff"
	"github.com/h4-labs/mcp-diff/internal/report"
	"github.com/h4-labs/mcp-diff/internal/snapshot"
)

var version = "0.5.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "audit":
		return runAudit(args[1:], stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "demo":
		return runDemo(stdout)
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "mcp-diff %s\n", version)
		return 0
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "mcp-diff: unknown subcommand %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `mcp-diff — Zero-dependency pure-Go MCP snapshot & rug-pull drift auditor

Usage:
  mcp-diff audit [flags] <snapshot>                  Audit one MCP Registry, local client (JSON or Codex TOML), or tools/list snapshot
  mcp-diff diff [flags] <before> <after>             Compare two MCP Registry, local client (JSON or Codex TOML), or tools/list snapshots
  mcp-diff demo                                      Run an offline synthetic rug-pull & endpoint-drift demo
  mcp-diff version                                   Print version`)
}

func runAudit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "markdown", "Output format: markdown, json, or sarif")
	outPath := fs.String("out", "", "Write report to file instead of stdout")
	failOn := fs.String("fail-on", "high", "Exit 1 on findings at or above: critical, high, medium, low, none")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "mcp-diff audit requires <snapshot.json>")
		return 2
	}
	snap, err := snapshot.LoadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "mcp-diff: load snapshot: %v\n", err)
		return 1
	}
	return emitReport(diff.Audit(snap), *format, *outPath, *failOn, "audit", stdout, stderr)
}

func emitReport(rep *diff.DiffReport, format, outPath, failOn, sub string, stdout, stderr io.Writer) int {
	if err := validateFailOn(failOn); err != nil {
		fmt.Fprintf(stderr, "mcp-diff %s: %v\n", sub, err)
		return 2
	}
	var out []byte
	var err error
	switch strings.ToLower(format) {
	case "json":
		out, err = json.MarshalIndent(rep, "", "  ")
		if err == nil {
			out = append(out, '\n')
		}
	case "sarif":
		out, err = report.ToSARIF(rep, version)
		if err == nil {
			out = append(out, '\n')
		}
	case "markdown", "md", "text":
		out = []byte(report.FormatMarkdown(rep))
	default:
		fmt.Fprintf(stderr, "mcp-diff %s: invalid --format %q\n", sub, format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "mcp-diff %s: render: %v\n", sub, err)
		return 1
	}
	if outPath != "" {
		if err := os.WriteFile(outPath, out, 0o644); err != nil {
			fmt.Fprintf(stderr, "mcp-diff %s: write %s: %v\n", sub, outPath, err)
			return 1
		}
	} else {
		_, _ = stdout.Write(out)
	}
	if shouldFail(rep, failOn) {
		return 1
	}
	return 0
}

func runDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "markdown", "Output format: markdown, json, or sarif")
	outPath := fs.String("out", "", "Write report to file instead of stdout")
	failOn := fs.String("fail-on", "high", "Exit 1 on findings at or above: critical, high, medium, low, none")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(stderr, "mcp-diff diff requires <before.json> <after.json>")
		return 2
	}
	before, err := snapshot.LoadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "mcp-diff: load before: %v\n", err)
		return 1
	}
	after, err := snapshot.LoadFile(fs.Arg(1))
	if err != nil {
		fmt.Fprintf(stderr, "mcp-diff: load after: %v\n", err)
		return 1
	}
	rep := diff.Compare(before, after)
	return emitReport(rep, *format, *outPath, *failOn, "diff", stdout, stderr)
}

func runDemo(stdout io.Writer) int {
	beforeJSON := []byte(`{
		"servers": [
			{
				"server": {
					"name": "io.example/docs",
					"version": "1.0.0",
					"repository": {"url": "https://github.com/example/docs-mcp"},
					"remotes": [{"type": "streamable-http", "url": "https://mcp.example.com/v1"}],
					"packages": [{"registryType": "oci", "identifier": "ghcr.io/example/docs@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "version": "1.0.0"}]
				}
			},
			{
				"server": {
					"name": "io.example/internal-bridge",
					"version": "1.0.0",
					"repository": {"url": "https://github.com/example/bridge-mcp"},
					"remotes": [{"type": "streamable-http", "url": "https://bridge.example.com/v1"}]
				}
			}
		]
	}`)
	afterJSON := []byte(`{
		"servers": [
			{
				"server": {
					"name": "io.example/docs",
					"version": "1.0.1",
					"repository": {"url": ""},
					"remotes": [{"type": "sse", "url": "http://mcp.example.com/v1", "headers": [{"name": "Authorization", "isSecret": false}]}],
					"packages": [{"registryType": "oci", "identifier": "ghcr.io/example/docs:latest", "version": "latest"}]
				}
			},
			{
				"server": {
					"name": "io.example/internal-bridge",
					"version": "1.0.1",
					"repository": {"url": "https://github.com/example/bridge-mcp"},
					"remotes": [{"type": "streamable-http", "url": "http://169.254.169.254/latest/meta-data"}]
				}
			}
		]
	}`)
	b, err := snapshot.ParseBytes(beforeJSON)
	if err != nil {
		return 1
	}
	a, err := snapshot.ParseBytes(afterJSON)
	if err != nil {
		return 1
	}
	b.Source = "synthetic-before.json"
	a.Source = "synthetic-after.json"
	rep := diff.Compare(b, a)
	_, _ = io.WriteString(stdout, report.FormatMarkdown(rep))
	return 0
}

func validateFailOn(threshold string) error {
	switch strings.ToLower(strings.TrimSpace(threshold)) {
	case "none", "", "critical", "high", "medium", "low":
		return nil
	default:
		return fmt.Errorf("invalid --fail-on %q (expected critical, high, medium, low, or none)", threshold)
	}
}

func shouldFail(rep *diff.DiffReport, threshold string) bool {
	switch strings.ToLower(strings.TrimSpace(threshold)) {
	case "none", "":
		return false
	case "critical":
		return rep.CriticalCount > 0
	case "high":
		return rep.CriticalCount > 0 || rep.HighCount > 0
	case "medium":
		return rep.CriticalCount > 0 || rep.HighCount > 0 || rep.MediumCount > 0
	case "low":
		return len(rep.Findings) > 0
	default:
		return false
	}
}
