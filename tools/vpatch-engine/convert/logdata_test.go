package main

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

// What a chain met is in the engine's log under its first rule's number: the last
// rule's variable, its name twice.
func TestTheLogSaysWhatAChainMet(t *testing.T) {
	root := t.TempDir()
	put(t, root+"/collection.yaml", "appsec-rules: ["+alpha+"]")
	put(t, root+"/appsec-rules/"+alpha+".yaml", "name: "+alpha+"\ndescription: example\nrules:\n"+
		"  - and:\n"+
		"      - {zones: [URI], transform: [lowercase], match: {type: startsWith, value: /example}}\n"+
		"      - {zones: [ARGS], variables: [c], match: {type: contains, value: \"x y\"}}\n")
	conf, _, _, err := collect(root+"/collection.yaml", root+"/appsec-rules")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(conf, "logdata:") != 1 {
		t.Fatal(conf)
	}
	var logged []string
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(base + conf).
		WithErrorCallback(func(m types.MatchedRule) { logged = append(logged, m.Data()) }))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (probe{Method: "GET", Target: "/example?c=a+x+y"}).try(waf); err != nil {
		t.Fatal(err)
	}
	if len(logged) != 1 || logged[0] != "ARGS_GET:c=ARGS_GET:c=a x y" && logged[0] != "ARGS:c=ARGS:c=a x y" {
		t.Fatalf("%q", logged)
	}
}
