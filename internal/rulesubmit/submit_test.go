package rulesubmit_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sspl/sspl-cip-rego-rules/internal/rulesubmit"
)

const (
	digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	commit = "0123456789abcdef0123456789abcdef01234567"
	token  = "s3cret-token-value"
	base   = "/bridge-control/v1/policy/rulesets"
)

type call struct{ method, path, auth, body string }

// fakeLZ answers like the Landing Zone and records every call.
type fakeLZ struct {
	mu                sync.Mutex
	calls             []call
	submitCode        func(profile string) (int, string) // status code and proposal status for a submit
	conformance       int
	conformanceStatus string // the proposal status returned after conformance; default VALIDATED
	listed            []listed
}

// listed is one proposal the fake Landing Zone holds for GET /policy/rulesets.
type listed struct{ Ref, Profile, Version, Digest, Status string }

func (f *fakeLZ) handler(w http.ResponseWriter, r *http.Request) {
	buf, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, call{r.Method, r.URL.Path, r.Header.Get("Authorization"), string(buf)})
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == base:
		items := make([]map[string]string, 0, len(f.listed))
		for _, l := range f.listed {
			items = append(items, map[string]string{"proposal_ref": l.Ref, "profile": l.Profile, "version": l.Version, "content_digest": l.Digest, "status": l.Status})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
	case r.URL.Path == base+":submit":
		var p struct {
			Ruleset struct{ Profile, Version string } `json:"ruleset"`
		}
		_ = json.Unmarshal(buf, &p)
		code, status := f.submitCode(p.Ruleset.Profile)
		w.WriteHeader(code)
		if code == http.StatusConflict {
			_, _ = w.Write([]byte(`{"code":"POL-CONFLICT","error":"conflict: this ruleset version already has a live proposal with a different content digest"}`))
			return
		}
		_, _ = fmt.Fprintf(w, `{"proposal_ref":"RSP-%s-%s","status":%q}`, p.Ruleset.Profile, strings.ToUpper(p.Ruleset.Version), status)
	case strings.HasSuffix(r.URL.Path, ":conformance"):
		code := f.conformance
		if code == 0 {
			code = http.StatusOK
		}
		w.WriteHeader(code)
		if code != http.StatusOK {
			_, _ = w.Write([]byte(`{"code":"POL-VALIDATION-FAILED","error":"conformance evidence needs check, conformance, pairtest and testpack_ref"}`))
			return
		}
		status := f.conformanceStatus
		if status == "" {
			status = "VALIDATED"
		}
		_, _ = fmt.Fprintf(w, `{"status":%q}`, status)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeLZ) paths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		out = append(out, c.path)
	}
	return out
}

func proposalJSON(profile, version string, evidence string) string {
	return fmt.Sprintf(`{"format":"pde-policy-proposal/v1","ruleset":{"profile":%q,"version":%q,"package":"cip.pde.x.%s","entrypoint":"cip/pde/x/%s/decision"},"input_contract":"v1","content_digest":%q,"git_commit":%q,"review":{"required":true,"evidence":%s}}`,
		profile, version, version, version, digest, commit, evidence)
}

const evidence = `{"mr_url":"https://gitlab.example/mr/7","author":"alice","reviewers":["bob"],"approved_at":"2026-12-04T10:00:00Z"}`
const passing = `{"check":"pass","conformance":"pass","pairtest":"pass","testpack_ref":"TESTPACK-1"}`

func setup(t *testing.T, proposals map[string]string, conformance string) (rulesubmit.Options, *fakeLZ) {
	t.Helper()
	dir := t.TempDir()
	for name, body := range proposals {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name+".proposal.json"), []byte(body), 0o600))
	}
	cf := filepath.Join(t.TempDir(), "conformance.json")
	require.NoError(t, os.WriteFile(cf, []byte(conformance), 0o600))
	lz := &fakeLZ{submitCode: func(string) (int, string) { return http.StatusCreated, "SUBMITTED" }}
	srv := httptest.NewServer(http.HandlerFunc(lz.handler))
	t.Cleanup(srv.Close)
	return rulesubmit.Options{LZURL: srv.URL + "/bridge-control/v1", Token: token, ProposalsDir: dir, ConformanceFile: cf}, lz
}

func submitted(profile, version string) listed {
	return listed{Ref: "RSP-" + profile + "-" + strings.ToUpper(version), Profile: profile, Version: version, Digest: digest, Status: "SUBMITTED"}
}

// The author's step submits only: no conformance call, and the token is the author's.
func TestSubmitSendsOnlyTheProposalsUnderTheAuthorsToken(t *testing.T) {
	opts, lz := setup(t, map[string]string{
		"A-v1": proposalJSON("BRIDGE-A", "v1", evidence),
		"B-v2": proposalJSON("BRIDGE-B", "v2", evidence),
	}, passing)
	opts.ConformanceFile = "" // not needed for this step

	res, err := rulesubmit.Submit(context.Background(), opts)

	require.NoError(t, err)
	require.Equal(t, []string{base + ":submit", base + ":submit"}, lz.paths())
	require.Equal(t, rulesubmit.Result{Profile: "BRIDGE-A", Version: "v1", ProposalRef: "RSP-BRIDGE-A-V1", Status: "SUBMITTED"}, res[0])
	for _, c := range lz.calls {
		require.Equal(t, "Bearer "+token, c.auth)
	}
}

func TestADigestConflictStopsAtThatVersionAndNamesIt(t *testing.T) {
	opts, lz := setup(t, map[string]string{
		"A-v1": proposalJSON("BRIDGE-A", "v1", evidence),
		"B-v2": proposalJSON("BRIDGE-B", "v2", evidence),
	}, passing)
	lz.submitCode = func(profile string) (int, string) {
		if profile == "BRIDGE-A" {
			return http.StatusConflict, ""
		}
		return http.StatusCreated, "SUBMITTED"
	}

	_, err := rulesubmit.Submit(context.Background(), opts)

	require.ErrorContains(t, err, "BRIDGE-A v1")
	require.ErrorContains(t, err, "POL-CONFLICT")
	require.Equal(t, []string{base + ":submit"}, lz.paths(), "nothing after the conflict is sent")
}

// The pipeline's step finds each version its author submitted and attaches the evidence to it.
func TestAttachConformanceFindsTheSubmittedVersionsAndAttaches(t *testing.T) {
	opts, lz := setup(t, map[string]string{
		"A-v1": proposalJSON("BRIDGE-A", "v1", evidence),
		"B-v2": proposalJSON("BRIDGE-B", "v2", evidence),
	}, passing)
	lz.listed = []listed{submitted("BRIDGE-A", "v1"), submitted("BRIDGE-B", "v2"),
		{Ref: "RSP-OLD", Profile: "BRIDGE-A", Version: "v1", Digest: "sha256:old", Status: "REJECTED"}}

	res, err := rulesubmit.AttachConformance(context.Background(), opts)

	require.NoError(t, err)
	require.Equal(t, []string{base, base + "/RSP-BRIDGE-A-V1:conformance", base + "/RSP-BRIDGE-B-V2:conformance"}, lz.paths())
	require.Equal(t, rulesubmit.Result{Profile: "BRIDGE-A", Version: "v1", ProposalRef: "RSP-BRIDGE-A-V1", Status: "VALIDATED"}, res[0])
	for _, c := range lz.calls {
		require.Equal(t, "Bearer "+token, c.auth)
		if strings.HasSuffix(c.path, ":conformance") {
			require.JSONEq(t, passing, c.body)
		}
	}
	for _, p := range lz.paths() {
		require.NotEqual(t, base+":submit", p, "the pipeline never submits")
	}
}

func TestARetryOfAnAlreadyValidatedVersionSendsNoSecondConformance(t *testing.T) {
	opts, lz := setup(t, map[string]string{"A-v1": proposalJSON("BRIDGE-A", "v1", evidence)}, passing)
	v := submitted("BRIDGE-A", "v1")
	v.Status = "VALIDATED"
	lz.listed = []listed{v}

	res, err := rulesubmit.AttachConformance(context.Background(), opts)

	require.NoError(t, err)
	require.Equal(t, []string{base}, lz.paths())
	require.Equal(t, "VALIDATED", res[0].Status)
}

func TestAttachConformanceStopsWhenTheAuthorHasNotSubmitted(t *testing.T) {
	opts, lz := setup(t, map[string]string{"A-v1": proposalJSON("BRIDGE-A", "v1", evidence)}, passing)

	_, err := rulesubmit.AttachConformance(context.Background(), opts)

	require.ErrorIs(t, err, rulesubmit.ErrNotSubmitted)
	require.ErrorContains(t, err, "BRIDGE-A v1")
	require.Equal(t, []string{base}, lz.paths())
}

func TestAttachConformanceRefusesAVersionWhoseContentDiffers(t *testing.T) {
	opts, lz := setup(t, map[string]string{"A-v1": proposalJSON("BRIDGE-A", "v1", evidence)}, passing)
	v := submitted("BRIDGE-A", "v1")
	v.Digest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	lz.listed = []listed{v}

	_, err := rulesubmit.AttachConformance(context.Background(), opts)

	require.ErrorContains(t, err, "differs")
	require.Equal(t, []string{base}, lz.paths(), "no evidence is attached to other content")
}

func TestNothingIsSentWhenTheInputsAreWrong(t *testing.T) {
	cases := map[string]func(*rulesubmit.Options, map[string]string){
		"proposal without evidence": func(o *rulesubmit.Options, p map[string]string) { p["A-v1"] = proposalJSON("BRIDGE-A", "v1", "null") },
		"incomplete conformance": func(o *rulesubmit.Options, _ map[string]string) {
			require.NoError(t, os.WriteFile(o.ConformanceFile, []byte(`{"check":"pass"}`), 0o600))
		},
		"no token": func(o *rulesubmit.Options, _ map[string]string) { o.Token = "  " },
		"plaintext to a real host": func(o *rulesubmit.Options, _ map[string]string) {
			o.LZURL = "http://lz.example.internal/bridge-control/v1"
		},
		"empty proposals folder": func(o *rulesubmit.Options, p map[string]string) { delete(p, "A-v1") },
	}
	for name, mutate := range cases {
		props := map[string]string{"A-v1": proposalJSON("BRIDGE-A", "v1", evidence)}
		opts, lz := setup(t, props, passing)
		lz.listed = []listed{submitted("BRIDGE-A", "v1")}
		mutate(&opts, props)
		// setup wrote the files already; rewrite the proposals folder from the mutated map.
		require.NoError(t, os.RemoveAll(opts.ProposalsDir))
		require.NoError(t, os.MkdirAll(opts.ProposalsDir, 0o700))
		for n, b := range props {
			require.NoError(t, os.WriteFile(filepath.Join(opts.ProposalsDir, n+".proposal.json"), []byte(b), 0o600))
		}

		steps := map[string]func(context.Context, rulesubmit.Options) ([]rulesubmit.Result, error){
			"submit": rulesubmit.Submit, "conformance": rulesubmit.AttachConformance,
		}
		for stepName, step := range steps {
			if name == "incomplete conformance" && stepName == "submit" {
				continue // the author's step does not read the conformance file
			}
			_, err := step(context.Background(), opts)

			require.Error(t, err, name+" / "+stepName)
			require.NotContains(t, err.Error(), token, name+": the token never appears in an error")
			require.Empty(t, lz.paths(), name+" / "+stepName)
		}
	}
}

func TestAServerRefusalIsReportedWithItsCode(t *testing.T) {
	opts, lz := setup(t, map[string]string{"A-v1": proposalJSON("BRIDGE-A", "v1", evidence)}, passing)
	lz.listed = []listed{submitted("BRIDGE-A", "v1")}
	lz.conformance = http.StatusUnprocessableEntity

	_, err := rulesubmit.AttachConformance(context.Background(), opts)

	require.ErrorContains(t, err, "POL-VALIDATION-FAILED")
	require.ErrorContains(t, err, "BRIDGE-A v1")
}

func TestAFailedConformanceResultStopsThePipeline(t *testing.T) {
	opts, lz := setup(t, map[string]string{
		"A-v1": proposalJSON("BRIDGE-A", "v1", evidence),
		"B-v2": proposalJSON("BRIDGE-B", "v2", evidence),
	}, passing)
	lz.listed = []listed{submitted("BRIDGE-A", "v1"), submitted("BRIDGE-B", "v2")}
	lz.conformanceStatus = "SUBMITTED" // the Landing Zone kept it SUBMITTED because a check did not pass

	res, err := rulesubmit.AttachConformance(context.Background(), opts)

	require.ErrorIs(t, err, rulesubmit.ErrNotValidated)
	require.ErrorContains(t, err, "BRIDGE-A v1")
	require.Len(t, res, 1, "nothing after the failed version is sent")
}

func TestARedirectIsNeverFollowedSoTheTokenCannotTravel(t *testing.T) {
	var elsewhere bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere = true
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()
	lz := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer lz.Close()
	opts, _ := setup(t, map[string]string{"A-v1": proposalJSON("BRIDGE-A", "v1", evidence)}, passing)
	opts.LZURL = lz.URL + "/bridge-control/v1"

	_, err := rulesubmit.Submit(context.Background(), opts)

	require.ErrorContains(t, err, "HTTP 307")
	require.False(t, elsewhere, "the request must not have been repeated at the redirect target")
}
