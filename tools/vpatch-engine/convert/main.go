// Convert a Hub collection without letting it supply arbitrary SecLang.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	rule "github.com/corazawaf/coraza-spoa/convert/appsec_rule"
	"gopkg.in/yaml.v3"
)

const (
	maxFile   = 256 << 10
	maxOutput = 4 << 20
	maxItems  = 2000
)

type item struct {
	Name, Description string
	Rules             []rule.CustomRule
	Inline            []string `yaml:"seclang_rules"`
	Labels            struct {
		Label, Type, Service, Behavior, Intent string
		Confidence, Spoofable                  int
		Classification, References             []string
	}
}

type entry struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Label       string   `json:"label"`
	CVEs        []string `json:"cves"`
	IDs         []uint32 `json:"ids"`
}

func read(path string, target any, strict bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return err
	}
	if len(data) > maxFile {
		return errors.New("file exceeds 256 KiB")
	}
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(strict)
	if err = d.Decode(target); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("expected one YAML document")
	}
	return nil
}

var (
	hubName   = regexp.MustCompile(`^crowdsecurity/vpatch-[A-Za-z0-9._-]+$`)
	directive = regexp.MustCompile(`^SecRule ([^ "\r\n]+) "(!?@[A-Za-z0-9]+)( [^"\r\n]*)?" "([^"\r\n]+)"$`)
	variable  = regexp.MustCompile(`^[!&]?[A-Za-z_][A-Za-z0-9_]*(?::[^[:space:]",']+)?$`)
	operator  = regexp.MustCompile(`(?i)^!?@(rx|contains|containsWord|beginsWith|endsWith|streq|strmatch|within|pm|eq|ge|gt|le|lt|detectSQLi|detectXSS|unconditionalMatch|validateUrlEncoding|validateUtf8Encoding)$`)
	action    = regexp.MustCompile(`^(id:[0-9]+|phase:[1-5]|deny|pass|log|nolog|chain|` +
		`skip:[0-9]+|t:[a-zA-Z0-9]+|severity:('[a-zA-Z0-9]+'|[a-zA-Z0-9]+)|` +
		`msg:'[^'\\]*'|tag:'[a-zA-Z0-9_./:-]+'|setvar:tx\.[a-zA-Z0-9_]+(=[-+a-zA-Z0-9_.]+)?|` +
		`ctl:requestBodyProcessor=(JSON|XML|URLENCODED|MULTIPART))(,|$)`)
)

// matched puts what a patch met in the request into the engine's log, which the
// upstream converter leaves out: the variable, its name written twice as the rule
// set's own texts have it, so the reader of the log can tell where the name ends.
// On a chain's first rule it is expanded when the whole chain has matched, and is
// then the last rule's variable.
const matched = `logdata:'%{MATCHED_VAR_NAME}=%{MATCHED_VAR_NAME}=%{MATCHED_VAR}'`

type chain struct{ denies, missingTag, continues bool }

func (c *chain) check(line, name string, seen map[uint32]bool) (uint32, error) {
	m := directive.FindStringSubmatch(line)
	if m == nil || !operator.MatchString(m[2]) || strings.HasSuffix(m[3], "\\") {
		return 0, errors.New("invalid SecRule or unsupported operator")
	}
	for _, v := range strings.Split(m[1], "|") {
		if !variable.MatchString(v) {
			return 0, errors.New("invalid variable list")
		}
	}
	var id uint32
	tagged := false
	c.continues = false
	for rest := m[4]; rest != ""; {
		a := action.FindStringSubmatch(rest)
		if a == nil || a[0] == rest && strings.HasSuffix(rest, ",") {
			return 0, errors.New("invalid or forbidden action")
		}
		rest = rest[len(a[0]):]
		switch {
		case strings.HasPrefix(a[1], "id:"):
			n, err := strconv.ParseUint(a[1][3:], 10, 32)
			if err != nil || n == 0 || id != 0 || seen[uint32(n)] {
				return 0, fmt.Errorf("invalid or duplicate %s", a[1])
			}
			id = uint32(n)
		case a[1] == "deny":
			c.denies = true
		case a[1] == "chain":
			c.continues = true
		case strings.HasPrefix(a[1], "tag:'crowdsec-"):
			if a[1] != "tag:'crowdsec-"+name+"'" {
				return 0, errors.New("foreign crowdsec tag")
			}
			tagged = true
		}
	}
	if id == 0 {
		return 0, errors.New("missing id")
	}
	seen[id] = true
	c.missingTag = c.missingTag || !tagged
	if c.denies && c.missingTag {
		return 0, errors.New("missing crowdsec tag in deny rule or chain")
	}
	if !c.continues {
		*c = chain{}
	}
	return id, nil
}

// message is a description as the engine's log carries it. The upstream converter
// puts it between quotes as it stands, so a description that holds one, or a line
// break, would be refused below and hold the whole collection back. The index keeps
// the description as it was written.
func message(description string) string {
	text := strings.NewReplacer("\"", "”", "'", "’", "\\", "/").Replace(description)
	return strings.Join(strings.Fields(text), " ")
}

func (it item) convert(name string, conf *strings.Builder, seen map[uint32]bool) (entry, error) {
	e := entry{strings.TrimPrefix(name, "crowdsecurity/"), it.Description, it.Labels.Label, []string{}, []uint32{}}
	if it.Name != name {
		return e, errors.New("name does not match collection")
	}
	for _, class := range it.Labels.Classification {
		if strings.HasPrefix(strings.ToUpper(class), "CVE.CVE-") {
			e.CVEs = append(e.CVEs, strings.ToUpper(class[4:]))
		}
	}
	var c chain
	add := func(line string) error {
		if conf.Len()+len(line)+1 > maxOutput {
			return errors.New("output exceeds 4 MiB")
		}
		first := !c.continues
		id, err := c.check(line, name, seen)
		if err != nil {
			return err
		}
		if first {
			line = strings.TrimSuffix(line, `"`) + `,` + matched + `"`
		}
		e.IDs = append(e.IDs, id)
		conf.WriteString(line)
		conf.WriteByte('\n')
		return nil
	}
	msg := message(it.Description)
	for i, r := range it.Rules {
		s, ids, err := r.Convert(rule.ModsecurityRuleType, name, msg, i)
		if err != nil {
			return e, err
		}
		if strings.Count(s, "\n")+1 != len(ids) {
			return e, errors.New("unexpected line break")
		}
		for line := range strings.SplitSeq(s, "\n") {
			if err := add(line); err != nil {
				return e, err
			}
		}
	}
	for _, line := range it.Inline {
		if err := add(line); err != nil {
			return e, err
		}
	}
	if c.continues || len(e.IDs) == 0 {
		return e, errors.New("incomplete rule or chain")
	}
	return e, nil
}

type index struct {
	Version int     `json:"schema_version"`
	Rules   []entry `json:"rules"`
}

// collect converts every patch the collection names: the rules, what they are, and
// the names in the collection that are not patches.
func collect(collection, dir string) (string, index, []string, error) {
	var conf strings.Builder
	found := index{1, []entry{}}
	skipped := []string{}
	var list struct {
		Items []string `yaml:"appsec-rules"`
	}
	if err := read(collection, &list, false); err != nil {
		return "", found, nil, fmt.Errorf("%s: %w", collection, err)
	}
	if list.Items == nil || len(list.Items) > maxItems {
		return "", found, nil, fmt.Errorf("%s: missing appsec-rules or over 2000 items", collection)
	}
	seen := map[uint32]bool{}
	size := len(`{"schema_version":1,"rules":[]}`)
	for _, name := range list.Items {
		if !hubName.MatchString(name) {
			skipped = append(skipped, name)
			continue
		}
		var it item
		if err := read(filepath.Join(dir, name+".yaml"), &it, true); err != nil {
			return "", found, nil, fmt.Errorf("%s: %w", name, err)
		}
		e, err := it.convert(name, &conf, seen)
		if err != nil {
			return "", found, nil, fmt.Errorf("%s: %w", name, err)
		}
		data, _ := json.Marshal(e)
		if len(found.Rules) > 0 {
			size++
		}
		size += len(data)
		if size+conf.Len() > maxOutput {
			return "", found, nil, fmt.Errorf("%s: output exceeds 4 MiB", name)
		}
		found.Rules = append(found.Rules, e)
	}
	sort.Slice(found.Rules, func(i, j int) bool { return found.Rules[i].Name < found.Rules[j].Name })
	return conf.String(), found, skipped, nil
}

func run(collection, dir, out string) error {
	conf, found, skipped, err := collect(collection, dir)
	if err != nil {
		return err
	}
	for _, name := range skipped {
		fmt.Printf("skipped %q\n", name)
	}
	data, _ := json.Marshal(found)
	if err := os.MkdirAll(out, 0755); err != nil {
		return err
	}
	// Stage both files before publishing either. Never overwrite an earlier run.
	tmp, err := os.MkdirTemp(out, ".convert-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for file, content := range map[string][]byte{"rules.conf": []byte(conf), "rules.json": data} {
		if err := os.WriteFile(filepath.Join(tmp, file), content, 0644); err != nil {
			return err
		}
	}
	publish := func(file string) error { return os.Link(filepath.Join(tmp, file), filepath.Join(out, file)) }
	if err := publish("rules.conf"); err != nil {
		return err
	}
	if err := publish("rules.json"); err != nil {
		os.Remove(filepath.Join(out, "rules.conf"))
		return err
	}
	return nil
}

func main() {
	var err error
	switch {
	case len(os.Args) == 4:
		err = run(os.Args[1], os.Args[2], os.Args[3])
	case len(os.Args) == 3 && os.Args[1] == "prepare":
		err = prepare(os.Args[2], os.Stdout)
	default:
		err = errors.New("usage: convert <collection.yaml> <rules directory> <output directory> | convert prepare <directory>")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, strings.Join(strings.Fields(err.Error()), " "))
		os.Exit(1)
	}
}
