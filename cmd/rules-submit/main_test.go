package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const proposal = `{"format":"pde-policy-proposal/v1","ruleset":{"profile":"BRIDGE-A","version":"v1","package":"cip.pde.a.v1","entrypoint":"cip/pde/a/v1/decision"},"input_contract":"v1","content_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","git_commit":"0123456789abcdef0123456789abcdef01234567","review":{"required":true,"evidence":{"mr_url":"https://x/mr/1","author":"alice","reviewers":["bob"]}}}`

func files(t *testing.T) (proposals, conformance, tokenFile string) {
	t.Helper()
	proposals = t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(proposals, "A-v1.proposal.json"), []byte(proposal), 0o600))
	conformance = filepath.Join(t.TempDir(), "c.json")
	require.NoError(t, os.WriteFile(conformance, []byte(`{"check":"pass","conformance":"pass","pairtest":"pass","testpack_ref":"TP-1"}`), 0o600))
	tokenFile = filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte("tok-123\n"), 0o600))
	return
}

func TestRunPrintsOneLinePerVersionAndNeverTheToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "Bearer tok-123", r.Header.Get("Authorization"), "the token file's trailing newline is trimmed")
		switch {
		case strings.HasSuffix(r.URL.Path, ":submit"):
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"proposal_ref":"RSP-A-1","status":"SUBMITTED"}`))
		case r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"items":[{"proposal_ref":"RSP-A-1","profile":"BRIDGE-A","version":"v1","content_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","status":"SUBMITTED"}]}`))
		default:
			_, _ = w.Write([]byte(`{"proposal_ref":"RSP-A-1","status":"VALIDATED"}`))
		}
	}))
	defer srv.Close()
	p, c, tf := files(t)
	lz := srv.URL + "/bridge-control/v1"

	for step, want := range map[string]string{"submit": "SUBMITTED", "conformance": "VALIDATED"} {
		var out, errb bytes.Buffer
		code := run([]string{"-step", step, "-proposals", p, "-conformance", c, "-lz", lz, "-token-file", tf}, &out, &errb)

		require.Equal(t, 0, code, step+": "+errb.String())
		require.Equal(t, "BRIDGE-A\tv1\tRSP-A-1\t"+want+"\n", out.String(), step)
		require.NotContains(t, out.String()+errb.String(), "tok-123")
	}
}

func TestRunWithoutRequiredFlagsFailsBeforeAnyRequest(t *testing.T) {
	var out, errb bytes.Buffer
	require.Equal(t, 2, run([]string{"-step", "submit", "-proposals", "x"}, &out, &errb))
	require.Contains(t, errb.String(), "-token-file")

	errb.Reset()
	require.Equal(t, 2, run([]string{"-step", "conformance", "-proposals", "x", "-lz", "https://lz.example", "-token-file", "t"}, &out, &errb))
	require.Contains(t, errb.String(), "-conformance", "the pipeline step needs the evidence file")

	errb.Reset()
	require.Equal(t, 2, run([]string{"-proposals", "x"}, &out, &errb))
	require.Contains(t, errb.String(), "-step")
}

func TestRunWithAnUnreadableTokenFileFails(t *testing.T) {
	p, c, _ := files(t)
	var out, errb bytes.Buffer
	code := run([]string{"-step", "conformance", "-proposals", p, "-conformance", c, "-lz", "https://lz.example/bridge-control/v1", "-token-file", filepath.Join(t.TempDir(), "none")}, &out, &errb)
	require.Equal(t, 1, code)
}
