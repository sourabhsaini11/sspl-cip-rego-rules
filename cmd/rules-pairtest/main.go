// Command rules-pairtest is the pair conformance gate: it tests a configuration and a policy together (the control rules judge the proposed
// configuration, the runtime ruleset decides under the configuration they approve, mutation and N/N-1 are clean) and, only when everything
// passes, writes a TESTPACK- record naming what was tested. `pds-release` requires that record (PDE architecture document component 11 and
// section 13).
//
//	rules-pairtest -spec conformance/pairs/bridge_upi_v7.json -out build/testpack.json [-root .]
//	rules-pairtest -all -out-dir build/testpacks [-root .]
//
// -all runs every spec under conformance/pairs and writes one record per passing pair (<profile>_<version>.json). It fails when any pair
// fails, or when the newest version of a profile in the bundle has no spec: pds-release needs a record for every ruleset a bank pins.
//
// Exit codes: 0 passed (the record is written), 1 failed (nothing is written), 2 usage error or a run that could not be made.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/sspl/sspl-cip-rego-rules/internal/pairtest"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules-pairtest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "repository root (holds rulesets/, control/ and conformance/)")
	spec := fs.String("spec", "", "the pair's conformance spec (JSON)")
	out := fs.String("out", "", "where to write the TESTPACK- record on a pass")
	all := fs.Bool("all", false, "run every spec under conformance/pairs")
	outDir := fs.String("out-dir", "", "with -all: the directory for the records")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *all {
		if *spec != "" || *out != "" || *outDir == "" {
			_, _ = fmt.Fprintln(stderr, "rules-pairtest: -all needs -out-dir, and not -spec or -out")
			return 2
		}
		return runAll(ctx, *root, *outDir, stdout, stderr)
	}
	if *spec == "" || *out == "" {
		_, _ = fmt.Fprintln(stderr, "rules-pairtest: needs -spec and -out")
		return 2
	}
	res, err := pairtest.Run(ctx, *root, *spec, time.Now().UTC().Truncate(time.Second))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "rules-pairtest: %v\n", err)
		return 2
	}
	if !res.Passed {
		for _, f := range res.Failures {
			_, _ = fmt.Fprintln(stderr, "FAIL: "+f)
		}
		_, _ = fmt.Fprintf(stderr, "rules-pairtest: %d failure(s); no testpack is written\n", len(res.Failures))
		return 1
	}
	if err := pairtest.WriteRecord(*out, res); err != nil {
		_, _ = fmt.Fprintf(stderr, "rules-pairtest: %v\n", err)
		return 2
	}
	_, _ = fmt.Fprintf(stdout, "%s: %d configuration case(s), %d runtime case(s), %d/%d mutants killed; record in %s\n",
		res.Record.ID, res.Record.Results.ConfigurationCases, res.Record.Results.RuntimeCases, res.Record.Results.Mutants.Killed, res.Record.Results.Mutants.Total, *out)
	return 0
}

func runAll(ctx context.Context, root, outDir string, stdout, stderr io.Writer) int {
	missing, err := pairtest.MissingSpecs(root)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "rules-pairtest: %v\n", err)
		return 2
	}
	specs, err := pairtest.SpecFiles(root)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "rules-pairtest: %v\n", err)
		return 2
	}
	now := time.Now().UTC().Truncate(time.Second)
	failed := 0
	for _, path := range specs {
		res, err := pairtest.Run(ctx, root, path, now)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "rules-pairtest: %s: %v\n", filepath.Base(path), err)
			return 2
		}
		if !res.Passed {
			failed++
			for _, f := range res.Failures {
				_, _ = fmt.Fprintf(stderr, "FAIL %s: %s\n", filepath.Base(path), f)
			}
			continue
		}
		target := filepath.Join(outDir, strings.TrimSuffix(filepath.Base(path), ".json")+".json")
		if err := pairtest.WriteRecord(target, res); err != nil {
			_, _ = fmt.Fprintf(stderr, "rules-pairtest: %v\n", err)
			return 2
		}
		_, _ = fmt.Fprintf(stdout, "%s: %d configuration case(s), %d runtime case(s), %d/%d mutants killed\n",
			res.Record.ID, res.Record.Results.ConfigurationCases, res.Record.Results.RuntimeCases, res.Record.Results.Mutants.Killed, res.Record.Results.Mutants.Total)
	}
	for _, m := range missing {
		_, _ = fmt.Fprintf(stderr, "MISSING: %s has no pair spec under %s\n", m, pairtest.PairsDir)
	}
	if failed > 0 || len(missing) > 0 {
		_, _ = fmt.Fprintf(stderr, "rules-pairtest: %d pair(s) failed, %d newest ruleset(s) without a spec\n", failed, len(missing))
		return 1
	}
	return 0
}
