package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	rule "github.com/corazawaf/coraza-spoa/convert/appsec_rule"
)

const alpha = "crowdsecurity/vpatch-alpha"
const tag = "tag:'crowdsec-" + alpha + "'"
const prefix = `SecRule ARGS|TX:alpha "@contains example" "`
const pass = prefix + `id:1,phase:2,pass,nolog,setvar:tx.alpha=+1,ctl:requestBodyProcessor=JSON"`
const deny = prefix + "id:2,deny,log,msg:'alpha, beta',severity:'emergency',t:none," + tag + "\""

func TestDirectives(t *testing.T) {
	for _, lines := range [][]string{{pass, deny}, {prefix + "id:3,skip:1\""}, {prefix + "id:1,deny," + tag + ",chain\"", deny}} {
		if _, err := (item{Name: alpha, Inline: lines}).convert(alpha, new(strings.Builder), map[uint32]bool{}); err != nil {
			t.Fatal(err)
		}
	}
	for _, line := range []string{
		pass + "\n" + deny, pass + "\r", pass + " " + deny, "SecAction \"id:1\"", prefix + `id:1,pass" "deny"`,
		strings.Replace(pass, "ARGS", " ", 1), strings.Replace(pass, "ARGS", "ARGS|", 1),
		strings.Replace(pass, `"@contains example"`, "@rx", 1),
		strings.Replace(pass, "@contains", "!@pmFromFile", 1), strings.Replace(pass, "@contains", "@ipMatchFromFile", 1), strings.Replace(pass, "@contains", "@rbl", 1),
	} {
		if _, err := new(chain).check(line, alpha, map[uint32]bool{}); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
	for _, a := range []string{"id:1,deny", "id:1,deny,msg:'" + tag + "'", "id:1,deny," + tag + ",tag:'crowdsec-beta'", "id:1,exec:x", "id:1,ctl:ruleEngine=Off", "id:1,setvar:ip.alpha=1", "id:1,pass,", "pass", "id:1,id:2", "id:0", "id:4294967296"} {
		if _, err := new(chain).check(prefix+a+"\"", alpha, map[uint32]bool{}); err == nil {
			t.Errorf("accepted %q", a)
		}
	}
	for _, lines := range [][]string{{pass, pass}, {prefix + "id:2,deny," + tag + ",chain\"", pass}, {prefix + "id:1,chain\"", deny}, {prefix + "id:1,chain\""}} {
		if _, err := (item{Name: alpha, Inline: lines}).convert(alpha, new(strings.Builder), map[uint32]bool{}); err == nil {
			t.Errorf("accepted %q", lines)
		}
	}
}

func TestMessage(t *testing.T) {
	it := item{Name: alpha, Description: "Alpha's \"beta\"\n  in C:\\gamma", Rules: []rule.CustomRule{{Zones: []string{"URI"}, Match: rule.Match{Type: "contains", Value: "example"}}}}
	var conf strings.Builder
	e, err := it.convert(alpha, &conf, map[uint32]bool{})
	if err != nil || e.Description != it.Description || !strings.Contains(conf.String(), "msg:'Alpha’s ”beta” in C:/gamma'") {
		t.Fatal(err, e, conf.String())
	}
}

func put(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

const custom = "rules:\n  - zones: [URI]\n    match: {type: contains, value: example}\n"

func TestCollection(t *testing.T) {
	root := t.TempDir()
	collection := root + "/collection.yaml"
	beta := "crowdsecurity/vpatch-beta.1"
	put(t, collection, "appsec-rules: ["+beta+", other/vpatch-beta, crowdsecurity/vpatch-../bad, "+alpha+"]")
	put(t, root+"/"+beta+".yaml", "name: "+beta+"\n"+custom)
	file := root + "/" + alpha + ".yaml"
	raw := "name: " + alpha + "\ndescription: example\nlabels: {label: alpha, classification: [cve.CVE-2000-0001, other]}\nseclang_rules:\n  - " + pass + "\n"
	put(t, file, raw)
	for _, out := range []string{"/one", "/two"} {
		if err := run(collection, root, root+out); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"/rules.json", "/rules.conf"} {
			if get(t, root+out+f) != get(t, root+"/one"+f) {
				t.Fatal("different bytes")
			}
		}
	}
	if !strings.HasPrefix(get(t, root+"/one/rules.json"), `{"schema_version":1,"rules":[{"name":"vpatch-alpha","description":"example","label":"alpha","cves":["CVE-2000-0001"],"ids":[1]},{"name":"vpatch-beta.1"`) {
		t.Fatal("wrong index")
	}
	if !strings.Contains(get(t, root+"/one/rules.conf"), "tag:'crowdsec-"+beta+"'") {
		t.Fatal("missing conversion")
	}
	reject := func(want string) {
		t.Helper()
		if err := run(collection, root, root+"/bad"); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("wanted %s, got %v", want, err)
		}
		for _, f := range []string{"rules.json", "rules.conf"} {
			if _, err := os.Stat(root + "/bad/" + f); !os.IsNotExist(err) {
				t.Fatal("partial output")
			}
		}
	}
	for _, s := range []string{raw + "unknown: true", raw + "seclang_files_rules: []", raw + "---\n", raw + custom + "    unknown: true", raw + strings.Replace(custom, "example", `bad" "exec:x`, 1), raw + strings.Repeat(" ", maxFile)} {
		put(t, file, s)
		reject(alpha)
	}
	put(t, file, raw)
	put(t, root+"/"+beta+".yaml", strings.ReplaceAll(raw, alpha, beta))
	reject(alpha)
	put(t, collection, "appsec-rules: ["+strings.Repeat("skip,", maxItems+1)+"]")
	reject("2000")
	list := "appsec-rules:\n"
	for i := range 20 {
		name := fmt.Sprintf("%s-%d", alpha, i)
		list += "  - " + name + "\n"
		put(t, root+"/"+name+".yaml", "name: "+name+"\ndescription: "+strings.Repeat("a", 220000)+"\n"+custom)
	}
	put(t, collection, list)
	reject("4 MiB")
}
