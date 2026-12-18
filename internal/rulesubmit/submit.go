// Package rulesubmit sends the policy proposals `rules-gen -proposals` wrote to the Landing Zone's
// Policy Governance Service (PDE architecture document v4, section 7.1.1 component 1), in two steps
// run under two different Landing Zone logins:
//
//   - Submit: the rule's author (POLICY_AUTHOR) submits each version. That login is the maker; the
//     Landing Zone lets only a different login approve it.
//   - AttachConformance: the rules pipeline (POLICY_PIPELINE) attaches the gate, conformance and
//     pair-test results to each submitted version. The Landing Zone refuses them from the maker.
//
// Nothing here can approve or activate anything.
package rulesubmit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/sspl/sspl-cip-rego-rules/internal/safefs"
)

const maxResponseBytes = 1 << 20

// Options names the inputs of one run. Token is the bearer token of the Landing Zone login running the
// step (the author for Submit, the pipeline for AttachConformance); the command reads it from a file,
// never from a flag or the environment.
type Options struct {
	LZURL           string // the Landing Zone API base, e.g. https://lz.example/bridge-control/v1
	Token           string
	ProposalsDir    string // the directory `rules-gen -proposals` wrote
	ConformanceFile string // JSON: check, conformance, pairtest, testpack_ref; AttachConformance only
	Client          *http.Client
}

// ErrNotSubmitted is returned by AttachConformance when a version has no live proposal yet: its author
// must run the submit step first.
var ErrNotSubmitted = errors.New("rulesubmit: a ruleset version has not been submitted by its author")

// ErrNotValidated is returned when the Landing Zone holds a version in a state that cannot be approved
// yet, for example because its conformance evidence failed. A pipeline must stop on it.
var ErrNotValidated = errors.New("rulesubmit: a ruleset version is not VALIDATED")

// Result is what the Landing Zone holds for one ruleset version after the run.
type Result struct {
	Profile     string
	Version     string
	ProposalRef string
	Status      string
}

type proposalDoc struct {
	Ruleset struct {
		Profile string `json:"profile"`
		Version string `json:"version"`
	} `json:"ruleset"`
	ContentDigest string `json:"content_digest"`
	Review        struct {
		Evidence json.RawMessage `json:"evidence"`
	} `json:"review"`
}

type proposal struct {
	raw     []byte
	profile string
	version string
	digest  string
}

func (p proposal) name() string { return p.profile + " " + p.version }

// Submit is the author's step: it sends every proposal under the author's login and stops at the
// first refusal. A version already held with the same content is returned as it stands, so a re-run
// is safe. It checks every file before sending anything.
func Submit(ctx context.Context, o Options) ([]Result, error) {
	base, err := checkTarget(o)
	if err != nil {
		return nil, err
	}
	proposals, err := readProposals(o.ProposalsDir)
	if err != nil {
		return nil, err
	}
	client := httpClient(o)
	results := make([]Result, 0, len(proposals))
	for _, p := range proposals {
		var sub struct {
			ProposalRef string `json:"proposal_ref"`
			Status      string `json:"status"`
		}
		if err := post(ctx, client, o.Token, base+"/policy/rulesets:submit", p.raw, &sub); err != nil {
			return results, fmt.Errorf("rulesubmit: %s: submit: %w", p.name(), err)
		}
		if sub.ProposalRef == "" {
			return results, fmt.Errorf("rulesubmit: %s: the Landing Zone returned no proposal_ref", p.name())
		}
		results = append(results, Result{Profile: p.profile, Version: p.version, ProposalRef: sub.ProposalRef, Status: sub.Status})
	}
	return results, nil
}

// AttachConformance is the pipeline's step: for every proposal file it finds the live proposal its
// author submitted (same profile, version and content digest) and attaches the conformance evidence
// unless the version is already VALIDATED or APPROVED. It stops at the first version that is missing,
// differs, is refused, or does not become VALIDATED.
func AttachConformance(ctx context.Context, o Options) ([]Result, error) {
	base, err := checkTarget(o)
	if err != nil {
		return nil, err
	}
	proposals, err := readProposals(o.ProposalsDir)
	if err != nil {
		return nil, err
	}
	conformance, err := readConformance(o.ConformanceFile)
	if err != nil {
		return nil, err
	}
	client := httpClient(o)
	var list struct {
		Items []struct {
			ProposalRef   string `json:"proposal_ref"`
			Profile       string `json:"profile"`
			Version       string `json:"version"`
			ContentDigest string `json:"content_digest"`
			Status        string `json:"status"`
		} `json:"items"`
	}
	if err := get(ctx, client, o.Token, base+"/policy/rulesets", &list); err != nil {
		return nil, fmt.Errorf("rulesubmit: list proposals: %w", err)
	}

	results := make([]Result, 0, len(proposals))
	for _, p := range proposals {
		ref, status, digest := "", "", ""
		for _, it := range list.Items {
			if it.Profile == p.profile && it.Version == p.version &&
				(it.Status == "SUBMITTED" || it.Status == "VALIDATED" || it.Status == "APPROVED") {
				ref, status, digest = it.ProposalRef, it.Status, it.ContentDigest
			}
		}
		if ref == "" {
			return results, fmt.Errorf("%w: %s", ErrNotSubmitted, p.name())
		}
		if digest != p.digest {
			return results, fmt.Errorf("rulesubmit: %s: the submitted content differs from this build (%s, not %s)", p.name(), digest, p.digest)
		}
		if status == "SUBMITTED" {
			var sub struct {
				Status string `json:"status"`
			}
			if err := post(ctx, client, o.Token, base+"/policy/rulesets/"+url.PathEscape(ref)+":conformance", conformance, &sub); err != nil {
				return results, fmt.Errorf("rulesubmit: %s: conformance: %w", p.name(), err)
			}
			status = sub.Status
		}
		results = append(results, Result{Profile: p.profile, Version: p.version, ProposalRef: ref, Status: status})
		if status != "VALIDATED" && status != "APPROVED" {
			return results, fmt.Errorf("%w: %s is %s after its conformance evidence was recorded", ErrNotValidated, p.name(), status)
		}
	}
	return results, nil
}

func httpClient(o Options) *http.Client {
	if o.Client != nil {
		return o.Client
	}
	// Never follow a redirect: Go would resend the bearer token to a same-site or downgraded address.
	return &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// checkTarget refuses to send a bearer token in clear text to anything but this machine.
func checkTarget(o Options) (string, error) {
	if strings.TrimSpace(o.Token) == "" {
		return "", errors.New("rulesubmit: a token is required")
	}
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(o.LZURL), "/"))
	if err != nil || u.Host == "" {
		return "", errors.New("rulesubmit: the Landing Zone URL is not a valid URL")
	}
	local := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return "", errors.New("rulesubmit: the Landing Zone URL must be https (http only for localhost)")
	}
	return u.String(), nil
}

func readProposals(dir string) ([]proposal, error) {
	names, err := filepath.Glob(filepath.Join(dir, "*.proposal.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	if len(names) == 0 {
		return nil, fmt.Errorf("rulesubmit: no *.proposal.json files in %s", dir)
	}
	out := make([]proposal, 0, len(names))
	for _, n := range names {
		raw, err := safefs.ReadFile(n)
		if err != nil {
			return nil, fmt.Errorf("rulesubmit: %w", err)
		}
		var d proposalDoc
		if err := json.Unmarshal(raw, &d); err != nil {
			return nil, fmt.Errorf("rulesubmit: %s: %w", filepath.Base(n), err)
		}
		if ev := strings.TrimSpace(string(d.Review.Evidence)); ev == "" || ev == "null" {
			return nil, fmt.Errorf("rulesubmit: %s has no review evidence: run rules-gen with -evidence", filepath.Base(n))
		}
		out = append(out, proposal{raw: raw, profile: d.Ruleset.Profile, version: d.Ruleset.Version, digest: d.ContentDigest})
	}
	return out, nil
}

func readConformance(path string) ([]byte, error) {
	raw, err := safefs.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("rulesubmit: %w", err)
	}
	var c struct {
		Check, Conformance, Pairtest string
		TestpackRef                  string `json:"testpack_ref"`
	}
	if err := json.Unmarshal(raw, &c); err != nil || c.Check == "" || c.Conformance == "" || c.Pairtest == "" || c.TestpackRef == "" {
		return nil, errors.New("rulesubmit: conformance file needs check, conformance, pairtest and testpack_ref")
	}
	return raw, nil
}

// post sends one JSON body and decodes a 2xx answer into out. Any other answer becomes an error that
// carries the Landing Zone's code and message, never the token.
func post(ctx context.Context, c *http.Client, token, target string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return do(c, req, token, out)
}

// get reads one JSON answer, with the same error handling as post.
func get(ctx context.Context, c *http.Client, token, target string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	return do(c, req, token, out)
}

func do(c *http.Client, req *http.Request, token string, out any) error {
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.Do(req)
	if err != nil {
		return errors.New(strings.ReplaceAll(err.Error(), token, "***"))
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct{ Code, Error string }
		_ = json.Unmarshal(data, &e)
		return fmt.Errorf("HTTP %d %s: %s", resp.StatusCode, e.Code, e.Error)
	}
	return json.Unmarshal(data, out)
}
