// Package eml ingests messages from the local filesystem — a single .eml file
// or a directory of them. It is used for development, backfill, and tests,
// and exercises exactly the same pipeline as live mailbox ingestion.
package eml

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/The-IT-Dept/abuse-desk/internal/pipeline"
)

// Result summarizes an ingest run.
type Result struct {
	Processed int
	Failed    int
}

// Ingest processes a file or, if path is a directory, every *.eml under it.
func Ingest(ctx context.Context, p *pipeline.Processor, path string) (Result, error) {
	var res Result
	info, err := os.Stat(path)
	if err != nil {
		return res, err
	}
	if !info.IsDir() {
		res.tally(ingestFile(ctx, p, path))
		return res, nil
	}
	err = filepath.WalkDir(path, func(fp string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() || !strings.EqualFold(filepath.Ext(fp), ".eml") {
			return nil
		}
		res.tally(ingestFile(ctx, p, fp))
		return nil
	})
	return res, err
}

func (r *Result) tally(err error) {
	if err != nil {
		r.Failed++
	} else {
		r.Processed++
	}
}

func ingestFile(ctx context.Context, p *pipeline.Processor, path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	_, err = p.Process(ctx, raw, pipeline.Meta{Mailbox: "file", ReceivedAt: time.Now().UTC()})
	return err
}
