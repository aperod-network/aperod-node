package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/store"
)

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run() (runErr error) {
	if len(os.Args) < 2 {
		return fmt.Errorf("usage: %s <database-path> [height ...]", os.Args[0])
	}
	db, err := store.OpenReadOnly(os.Args[1])
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := db.Close(); closeErr != nil {
			runErr = errors.Join(runErr, fmt.Errorf("close read-only probe database: %w", closeErr))
		}
	}()
	for _, a := range os.Args[2:] {
		h, err := strconv.ParseUint(a, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid height %q: %w", a, err)
		}
		raw, err := db.GetRawBlockByHeight(h)
		var b core.Block
		var uerr error
		if len(raw) > 0 {
			uerr = json.Unmarshal(raw, &b)
		}
		idx, _, ierr := db.GetCanonicalHash(h)
		if _, err := fmt.Printf("height=%d index=%x %v raw=%d err=%v unmarshal=%v bodyHeight=%d computed=%x txs=%d match=%v\n",
			h, idx, ierr, len(raw), err, uerr, b.Header.Height, b.Hash(), len(b.Txs), b.Header.MatchesCanonicalIndexHash(idx, b.Header.ValidatorPub)); err != nil {
			return fmt.Errorf("write probe result for height %d: %w", h, err)
		}
	}
	return nil
}
