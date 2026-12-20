package protocol

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// readSpec returns the lines of api/openapi.yaml.
func readSpec(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile("api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(string(b), "\n")
}

// schemaBlock returns the lines of components.schemas.<name>: from its header
// line to the next line indented as little as the header.
func schemaBlock(t *testing.T, spec []string, name string) []string {
	t.Helper()
	start := slices.Index(spec, "    "+name+":")
	if start < 0 {
		t.Fatalf("openapi.yaml has no schema %s", name)
	}
	end := start + 1
	for end < len(spec) && (spec[end] == "" || strings.HasPrefix(spec[end], "     ")) {
		end++
	}
	return spec[start:end]
}

// codeConstants returns the values of the Code* constants in errors.go.
func codeConstants(t *testing.T) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "errors.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok || !strings.HasPrefix(spec.Names[0].Name, "Code") {
			return true
		}
		lit := spec.Values[0].(*ast.BasicLit)
		v, err := strconv.Unquote(lit.Value)
		if err != nil {
			t.Fatal(err)
		}
		codes = append(codes, v)
		return true
	})
	return codes
}

func TestSpecListsEveryErrorCode(t *testing.T) {
	var enum []string
	for _, line := range schemaBlock(t, readSpec(t), "APIError") {
		if v, ok := strings.CutPrefix(line, "            - "); ok {
			enum = append(enum, v)
		}
	}
	codes := codeConstants(t)
	slices.Sort(enum)
	slices.Sort(codes)
	if len(codes) == 0 || !slices.Equal(enum, codes) {
		t.Fatalf("APIError code enum = %v, errors.go defines %v", enum, codes)
	}
}

func TestSpecMatchesWireTypes(t *testing.T) {
	spec := readSpec(t)
	types := []any{
		APIError{}, EnrollResponse{}, KeyResponse{}, CreateRoundRequest{},
		RoundInfo{}, SubmitRequest{}, SubmitResponse{}, Item{}, RoundResult{},
	}
	for _, v := range types {
		typ := reflect.TypeOf(v)
		block := schemaBlock(t, spec, typ.Name())
		var properties []string
		for _, line := range block {
			if name, ok := strings.CutPrefix(line, "        "); ok && !strings.HasPrefix(name, " ") {
				properties = append(properties, strings.SplitN(name, ":", 2)[0])
			}
		}
		var fields []string
		for f := range typ.Fields() {
			fields = append(fields, strings.Split(f.Tag.Get("json"), ",")[0])
		}
		slices.Sort(properties)
		slices.Sort(fields)
		if !slices.Equal(properties, fields) {
			t.Errorf("schema %s has properties %v, Go type has fields %v", typ.Name(), properties, fields)
		}
	}
}
