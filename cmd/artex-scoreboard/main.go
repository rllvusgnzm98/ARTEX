package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/findingprovenance"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("artex-scoreboard", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "json", "output format: json or md")
	fromJSON := fs.String("from-json", "", "read task aggregate JSON lines from a file instead of PostgreSQL")
	provenancePath := fs.String("provenance", "", "exclude benchmark findings from process yield using this JSON map (PostgreSQL only)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: artex-scoreboard [-format json|md] [-provenance FILE] TASK_ID [TASK_ID ...]")
		fmt.Fprintln(stderr, "       artex-scoreboard [-format json|md] -from-json FILE")
		fmt.Fprintln(stderr, "Reads PostgreSQL using ARTEX_PG_DSN or the ARTEX config file.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *fromJSON != "" && *provenancePath != "" {
		fmt.Fprintln(stderr, "-provenance requires PostgreSQL; -from-json aggregates do not contain finding IDs")
		return 2
	}
	if (*format != "json" && *format != "md") || (*fromJSON == "") == (fs.NArg() == 0) {
		fs.Usage()
		return 2
	}
	ids := make([]int64, 0, fs.NArg())
	for _, arg := range fs.Args() {
		id, err := strconv.ParseInt(arg, 10, 64)
		if err != nil || id <= 0 {
			fmt.Fprintf(stderr, "invalid task ID: %q\n", arg)
			return 2
		}
		ids = append(ids, id)
	}
	var stats []db.TaskScoreboardStats
	provenance, err := findingprovenance.Read(*provenancePath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *fromJSON != "" {
		stats, err = readStatsJSON(*fromJSON)
	} else {
		var dsn string
		dsn, _, err = db.DSN()
		if err == nil {
			stats, err = db.ReadTaskScoreboardStatsWithExclusions(ctx, dsn, ids, provenance.IDs())
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	result, err := renderScorecard(buildScorecard(stats), *format)
	if err == nil {
		_, err = stdout.Write(result)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func readStatsJSON(path string) ([]db.TaskScoreboardStats, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var stats []db.TaskScoreboardStats
	for {
		var task db.TaskScoreboardStats
		err := dec.Decode(&task)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("task aggregate row %d: %w", len(stats)+1, err)
		}
		if id, err := strconv.ParseInt(task.TaskID, 10, 64); err != nil || id <= 0 {
			return nil, fmt.Errorf("task aggregate row %d: invalid task_id", len(stats)+1)
		}
		stats = append(stats, task)
	}
	if len(stats) == 0 {
		return nil, fmt.Errorf("no task aggregates in input")
	}
	return stats, nil
}
