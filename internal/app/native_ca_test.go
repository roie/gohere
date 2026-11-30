package app

import (
	"path/filepath"
	"testing"

	localcert "github.com/roie/gohere/internal/cert"
	"github.com/roie/gohere/internal/cli"
)

func TestApplyRunRouterRefreshesNewNativeCA(t *testing.T) {
	for _, custom := range []bool{false, true} {
		name := "default"
		if custom {
			name = "user-value"
		}
		t.Run(name, func(t *testing.T) {
			home := useTestHome(t)
			oldDetect := detectWSLFunc
			detectWSLFunc = func() bool { return false }
			t.Cleanup(func() { detectWSLFunc = oldDetect })
			if custom {
				t.Setenv("NODE_EXTRA_CA_CERTS", "/custom/node-ca.pem")
			}
			cmd := cli.Command{Kind: cli.CommandRaw, Raw: []string{"node", "server.js"}, TargetPort: 5173}
			plan, err := PrepareRun(cmd, tempProject(t, nil))
			if err != nil {
				t.Fatal(err)
			}
			if !custom {
				assertMissingEnv(t, plan.Env, "NODE_EXTRA_CA_CERTS")
			}
			caPath := localcert.Store{StateDir: filepath.Join(home, ".gohere")}.CACertPath()
			writeTestFile(t, caPath)
			applyRunRouter(&plan, runRouter{OwnerEnv: "native"})
			want := caPath
			if custom {
				want = "/custom/node-ca.pem"
			}
			assertEnv(t, plan.Env, "NODE_EXTRA_CA_CERTS", want)
		})
	}
}
