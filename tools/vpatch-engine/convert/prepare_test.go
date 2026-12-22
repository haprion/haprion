package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const base = "SecRuleEngine On\nSecRequestBodyAccess On\n"

// attempt converts one patch that refuses "example" in the path, and tries the probes on it.
func attempt(t *testing.T, conf, probes string) (map[string]any, error) {
	t.Helper()
	root := t.TempDir()
	put(t, root+"/collection.yaml", "appsec-rules: ["+alpha+", crowdsecurity/base-config]")
	put(t, root+"/appsec-rules/"+alpha+".yaml", "name: "+alpha+"\ndescription: example\n"+custom)
	put(t, root+"/base.conf", conf)
	put(t, root+"/probes.json", probes)
	var out bytes.Buffer
	if err := prepare(root, &out); err != nil {
		return nil, err
	}
	var document map[string]any
	if err := json.Unmarshal(out.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	return document, nil
}

func TestPrepare(t *testing.T) {
	document, err := attempt(t, base, `[
		{"name": "start page", "method": "GET", "target": "/", "headers": [["host", "example.com"]]},
		{"name": "ordinary", "method": "GET", "target": "/example"},
		{"name": "attack", "method": "GET", "target": "/example", "patch": "vpatch-alpha"},
		{"name": "missed", "method": "GET", "target": "/", "patch": "vpatch-alpha"},
		{"name": "not in the collection", "method": "GET", "target": "/", "patch": "vpatch-beta"}
	]`)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal([]any{document["skipped"], document["silent"]})
	if string(encoded) != `[["crowdsecurity/base-config"],["vpatch-alpha"]]` {
		t.Fatal(string(encoded))
	}
	stopped := document["stopped"].([]any)
	if len(stopped) != 1 || stopped[0].(map[string]any)["probe"] != "ordinary" || stopped[0].(map[string]any)["patch"] != "vpatch-alpha" {
		t.Fatal(stopped)
	}
	if !strings.Contains(document["conf"].(string), "tag:'crowdsec-"+alpha+"'") {
		t.Fatal("no rules")
	}
}

func TestPrepareRefusesWhatTheEngineDoesNotLoad(t *testing.T) {
	if _, err := attempt(t, base+"SecNoSuchThing On\n", "[]"); err == nil || !strings.Contains(err.Error(), "did not load") {
		t.Fatal(err)
	}
	if _, err := attempt(t, base, "{}"); err == nil {
		t.Fatal("accepted probes that are no list")
	}
}
