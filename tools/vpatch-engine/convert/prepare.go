package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

// probe is one request the rules are tried on before any node gets them. With a
// patch, it is one that patch must refuse, when the collection has it; without, it
// is an ordinary request, which no rule may.
type probe struct {
	Name    string      `json:"name"`
	Method  string      `json:"method"`
	Target  string      `json:"target"`
	Headers [][2]string `json:"headers"`
	Body    string      `json:"body"`
	Patch   string      `json:"patch"`
}

type stop struct {
	Probe string `json:"probe"`
	Rule  int    `json:"rule"`
	Patch string `json:"patch"`
}

// prepare converts <dir>/collection.yaml with the rules under <dir>/appsec-rules,
// loads them after <dir>/base.conf in the engine the nodes run, and tries
// <dir>/probes.json on them. It writes one document and no file, so it can run
// with nothing it is able to change.
func prepare(dir string, out io.Writer) error {
	conf, found, skipped, err := collect(filepath.Join(dir, "collection.yaml"), filepath.Join(dir, "appsec-rules"))
	if err != nil {
		return err
	}
	base, err := os.ReadFile(filepath.Join(dir, "base.conf"))
	if err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Join(dir, "probes.json"))
	if err != nil {
		return err
	}
	var probes []probe
	if err := json.Unmarshal(data, &probes); err != nil {
		return fmt.Errorf("probes.json: %w", err)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(string(base) + "\n" + conf))
	if err != nil {
		return fmt.Errorf("the engine did not load the rules: %w", err)
	}
	patches := map[int]string{}
	has := map[string]bool{}
	for _, e := range found.Rules {
		has[e.Name] = true
		for _, id := range e.IDs {
			patches[int(id)] = e.Name
		}
	}
	stopped, silent := []stop{}, []string{}
	for _, p := range probes {
		if p.Patch != "" && !has[p.Patch] {
			continue
		}
		it, err := p.try(waf)
		if err != nil {
			return fmt.Errorf("probe %q: %w", p.Name, err)
		}
		switch {
		case it != nil && p.Patch == "":
			stopped = append(stopped, stop{p.Name, it.RuleID, patches[it.RuleID]})
		case p.Patch != "" && (it == nil || patches[it.RuleID] != p.Patch):
			silent = append(silent, p.Patch)
		}
	}
	return json.NewEncoder(out).Encode(struct {
		Version int      `json:"schema_version"`
		Conf    string   `json:"conf"`
		Index   index    `json:"index"`
		Skipped []string `json:"skipped"`
		Stopped []stop   `json:"stopped"`
		Silent  []string `json:"silent"`
	}{1, conf, found, skipped, stopped, silent})
}

// try runs the probe the way the engine runs a request (internal/application.go).
func (p probe) try(waf coraza.WAF) (*types.Interruption, error) {
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("192.0.2.10", 40000, "192.0.2.1", 443)
	tx.ProcessURI(p.Target, p.Method, "HTTP/1.1")
	for _, h := range p.Headers {
		if h[0] == "host" {
			tx.SetServerName(h[1])
		}
		tx.AddRequestHeader(h[0], h[1])
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		return it, nil
	}
	if it, _, err := tx.WriteRequestBody([]byte(p.Body)); it != nil || err != nil {
		return it, err
	}
	return tx.ProcessRequestBody()
}
