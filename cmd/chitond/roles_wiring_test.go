package main_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// The roles are built from a database, Valkey and a deployment file, which only a deployed test has: what a unit test
// can hold them to is that they hand the emulation over. ingress mounts it, and the worker is given what renders a callback
// of its dialect; without either, /metadefender/ is a 404 and a callbackurl is never called.
func TestRolesWireTheEmulation(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "roles.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var mounted, rendered bool
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "mountMetadefender" && fn.Name.Name == "ingressRole" {
					mounted = true
				}
			case *ast.KeyValueExpr:
				if id, ok := n.Key.(*ast.Ident); ok && id.Name == "Render" && fn.Name.Name == "workerRole" {
					rendered = true
				}
			}
			return true
		})
	}
	if !mounted {
		t.Error("ingressRole does not mount the emulation")
	}
	if !rendered {
		t.Error("workerRole does not give the worker the renderer of a callback")
	}
}
