// Command bindii-harness runs adversarial and benign traffic profiles
// against a local Bindii and reports detection quality.
//
//	bindii-harness run --profile test/harness/profiles/mixed.yaml --out report/
//	bindii-harness check --report report/report.json --baseline test/harness/baselines/ci.json
//	bindii-harness recompute --dir report/
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/jusso-dev/bindii/test/harness/report"
	"github.com/jusso-dev/bindii/test/harness/run"
)

func main() { os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr)) }

func realMain(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: bindii-harness run|check|recompute [flags]")
		return 2
	}
	switch args[0] {
	case "run":
		return cmdRun(args[1:], stdout, stderr)
	case "check":
		return cmdCheck(args[1:], stdout, stderr)
	case "recompute":
		return cmdRecompute(args[1:], stdout, stderr)
	}
	_, _ = fmt.Fprintf(stderr, "unknown command %q\n", args[0])
	return 2
}

func cmdRun(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	profile := fs.String("profile", "test/harness/profiles/mixed.yaml", "profile file")
	out := fs.String("out", "harness-report", "output directory")
	dur := fs.Duration("duration", 0, "override the profile duration")
	seed := fs.Uint64("seed", 0, "override the profile seed")
	allowRemote := fs.Bool("allow-remote", false, "allow a non-local target (only a host you are authorised to test)")
	baseline := fs.String("baseline", "", "fail if the report regresses against this baseline")
	leakCheck := fs.Bool("leak-check", false, "fail if idle goroutines grow across the run (soak runs)")
	decisionLog := fs.String("decision-log", "", "JSON decision log file of an external target (profile target set)")
	mode := fs.String("mode", "", "override the profile's mode (shadow, canary or enforce)")
	sampleEvery := fs.Duration("sample-every", 0, "resource sampling interval (default 10s)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	p, err := run.LoadProfile(*profile)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := os.MkdirAll(*out, 0o750); err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	res, err := run.Execute(ctx, p, run.Options{Duration: *dur, Seed: *seed, AllowRemote: *allowRemote, SampleEvery: *sampleEvery,
		DecisionLog: *decisionLog, Mode: *mode, SamplesFile: filepath.Join(*out, "samples.jsonl")})
	if errors.Is(err, run.ErrRemoteTarget) {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	defer res.Close()
	if err := writeOutputs(*out, res); err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	r := res.Report
	_, _ = fmt.Fprintf(stdout, "%s: recall %.1f%%, benign actor FP %.2f%%, benign request FP %.3f%%, median TTD %.1fs (%d adversarial, %d benign actors); report in %s\n",
		r.Profile, r.Recall*100, r.FalsePositiveRate*100, r.BenignRequestFPRate*100, r.MedianTimeToDetect, r.AdversarialActors, r.BenignActors, *out)
	if r.InspectedRequests > 0 {
		_, _ = fmt.Fprintf(stdout, "inspection: %d of %d requests overran the budget (later stages skipped)\n", r.InspectionBudgetExceeded, r.InspectedRequests)
	}
	l := res.Leak
	_, _ = fmt.Fprintf(stdout, "resources: idle goroutines %d -> %d, idle heap %.1f -> %.1f MB, live heap second quarter %.1f MB, last quarter %.1f MB\n",
		l.GoroutinesBefore, l.GoroutinesAfter, l.HeapBeforeMB, l.HeapAfterMB, l.HeapEarlyMinMB, l.HeapLateMinMB)
	code := 0
	if *leakCheck && l.Leaked() {
		_, _ = fmt.Fprintf(stderr, "leak: idle goroutines grew by %d (more than %d)\n", l.GoroutinesAfter-l.GoroutinesBefore, run.MaxGoroutineGrowth)
		code = 1
	}
	if *leakCheck && l.HeapLeaked() {
		_, _ = fmt.Fprintf(stderr, "leak: live heap grew from %.1f MB to %.1f MB between the second and last quarter of the run\n", l.HeapEarlyMinMB, l.HeapLateMinMB)
		code = 1
	}
	if *baseline != "" {
		if c := checkAgainst(r, *baseline, stdout, stderr); c != 0 {
			code = c
		}
	}
	return code
}

func writeOutputs(dir string, res *run.Result) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	files := map[string]func(io.Writer) error{
		"report.json": res.Report.WriteJSON,
		"report.md":   res.Report.WriteMarkdown,
		"actors.csv":  res.Report.WriteCSV,
		"labels.json": func(w io.Writer) error { return json.NewEncoder(w).Encode(res.Actors) },
		"requests.jsonl": func(w io.Writer) error {
			// The full streamed log (method, path and errors included).
			f, err := os.Open(res.RequestLog) // #nosec G304 -- the run's own temporary file
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()
			_, err = io.Copy(w, f)
			return err
		},
		"decisions.log": func(w io.Writer) error { _, err := w.Write(res.DecisionLog); return err },
		"resources.json": func(w io.Writer) error {
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"samples": res.Resources, "leak": res.Leak})
		},
	}
	if len(res.GoroutineDump) > 0 {
		files["goroutines.txt"] = func(w io.Writer) error { _, err := w.Write(res.GoroutineDump); return err }
	}
	for name, write := range files {
		f, err := os.Create(filepath.Join(dir, name)) // #nosec G304 -- operator chosen output directory
		if err != nil {
			return err
		}
		werr := write(f)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return fmt.Errorf("%s: %w", name, werr)
		}
	}
	return nil
}

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rep := fs.String("report", "harness-report/report.json", "report to check")
	base := fs.String("baseline", "", "baseline file")
	if err := fs.Parse(args); err != nil || *base == "" {
		_, _ = fmt.Fprintln(stderr, "usage: bindii-harness check --report report.json --baseline baseline.json")
		return 2
	}
	b, err := os.ReadFile(*rep) // #nosec G304 -- operator supplied
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	var r report.Report
	if err := json.Unmarshal(b, &r); err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return checkAgainst(&r, *base, stdout, stderr)
}

func checkAgainst(r *report.Report, path string, stdout, stderr io.Writer) int {
	b, err := os.ReadFile(path) // #nosec G304 -- operator supplied
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	var base report.Baseline
	if err := json.Unmarshal(b, &base); err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if fails := report.Check(r, base); len(fails) > 0 {
		for _, f := range fails {
			_, _ = fmt.Fprintln(stderr, "regression:", f)
		}
		return 1
	}
	for _, n := range report.Improvements(r, base) {
		_, _ = fmt.Fprintln(stdout, "improvement:", n, "(update the baseline to keep it)")
	}
	_, _ = fmt.Fprintf(stdout, "no regression against %s\n", path)
	return 0
}

// cmdRecompute rebuilds report.json, report.md and actors.csv from a run's
// labels.json, requests.jsonl and decisions.log, so a run can be scored
// again with a newer report without sending its traffic again.
func cmdRecompute(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("recompute", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "harness-report", "run output directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	r, err := recompute(*dir)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	for name, write := range map[string]func(io.Writer) error{"report.json": r.WriteJSON, "report.md": r.WriteMarkdown, "actors.csv": r.WriteCSV} {
		if err := writeFile(filepath.Join(*dir, name), write); err != nil {
			_, _ = fmt.Fprintln(stderr, "error:", err)
			return 1
		}
	}
	_, _ = fmt.Fprintf(stdout, "%s: recall %.1f%%, benign actor FP %.2f%%, canary replays %d of %d (recomputed)\n",
		r.Profile, r.Recall*100, r.FalsePositiveRate*100, r.CanaryReplayDetected, r.CanaryReplayers)
	return 0
}

func recompute(dir string) (*report.Report, error) {
	read := func(name string) ([]byte, error) {
		b, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- operator supplied
		if !errors.Is(err, iofs.ErrNotExist) {
			return b, err
		}
		// Long runs compress their logs (gzip name).
		f, gerr := os.Open(filepath.Join(dir, name+".gz")) // #nosec G304 -- operator supplied
		if gerr != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		zr, gerr := gzip.NewReader(f)
		if gerr != nil {
			return nil, fmt.Errorf("%s.gz: %w", name, gerr)
		}
		return io.ReadAll(zr)
	}
	b, err := read("report.json")
	if err != nil {
		return nil, err
	}
	var old report.Report
	if err := json.Unmarshal(b, &old); err != nil {
		return nil, err
	}
	dur, err := time.ParseDuration(old.Duration)
	if err != nil {
		return nil, fmt.Errorf("report.json duration: %w", err)
	}
	if b, err = read("labels.json"); err != nil {
		return nil, err
	}
	var infos []report.ActorInfo
	if err := json.Unmarshal(b, &infos); err != nil {
		return nil, fmt.Errorf("labels.json: %w", err)
	}
	if b, err = read("requests.jsonl"); err != nil {
		return nil, err
	}
	var reqs []report.Req
	dec := json.NewDecoder(bytes.NewReader(b))
	for dec.More() {
		var q report.Req
		if err := dec.Decode(&q); err != nil {
			return nil, fmt.Errorf("requests.jsonl: %w", err)
		}
		reqs = append(reqs, q)
	}
	if b, err = read("decisions.log"); err != nil {
		return nil, err
	}
	recs, err := report.ReadRecords(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	var start time.Time
	for _, a := range infos {
		if start.IsZero() || a.Start.Before(start) {
			start = a.Start
		}
	}
	kept := recs[:0]
	for _, r := range recs {
		if !r.Time.Before(start) {
			kept = append(kept, r)
		}
	}
	rep := report.Compute(old.Profile, old.Seed, old.Mode, dur, infos, reqs, kept)
	// Counted by Bindii during the run, so not in the records.
	rep.InspectedRequests, rep.InspectionBudgetExceeded = old.InspectedRequests, old.InspectionBudgetExceeded
	return rep, nil
}

func writeFile(path string, write func(io.Writer) error) error {
	f, err := os.Create(path) // #nosec G304 -- operator chosen output directory
	if err != nil {
		return err
	}
	werr := write(f)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), werr)
	}
	return nil
}
