package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"

	"github.com/Autumn-27/artex/db"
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
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: artex-scoreboard [-format json|md] TASK_ID [TASK_ID ...]")
		fmt.Fprintln(stderr, "Reads PostgreSQL using ARTEX_PG_DSN or the ARTEX config file.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if (*format != "json" && *format != "md") || fs.NArg() == 0 {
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
	dsn, _, err := db.DSN()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	stats, err := db.ReadTaskScoreboardStats(ctx, dsn, ids)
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
