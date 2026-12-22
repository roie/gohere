package app

import (
	"testing"

	"github.com/roie/gohere/internal/cli"
)

func TestPackageStaticFallback(t *testing.T) {
	for _, tc := range []struct {
		name, pkg             string
		args                  []string
		wantStatic, wantError bool
	}{
		{"default", `{"scripts":{"build":"vite build"}}`, nil, true, false},
		{"directory", `{}`, []string{"."}, true, false},
		{"no package explicit dev", "", []string{"dev"}, false, true},
		{"explicit dev", `{}`, []string{"dev"}, false, true},
		{"explicit preview", `{}`, []string{"preview"}, false, true},
		{"malformed", `{"scripts":`, nil, false, true},
		{"package dev", `{"scripts":{"dev":"vite"}}`, nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"index.html": "hello", ".git/HEAD": ""}
			if tc.pkg != "" {
				files["package.json"] = tc.pkg
			}
			dir := tempProject(t, files)
			cmd, err := cli.Parse(append([]string{"gohere"}, tc.args...))
			if err != nil {
				t.Fatal(err)
			}
			plan, err := PrepareRun(cmd, dir)
			if (err != nil) != tc.wantError || plan.Static != tc.wantStatic {
				t.Fatalf("static=%t, err=%v", plan.Static, err)
			}
		})
	}
}
