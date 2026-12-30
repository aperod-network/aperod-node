package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/store"
)

func main() {
	db, err := store.OpenReadOnly(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer db.Close()
	for _, a := range os.Args[2:] {
		h, _ := strconv.ParseUint(a, 10, 64)
		raw, err := db.GetRawBlockByHeight(h)
		var b core.Block
		var uerr error
		if len(raw) > 0 {
			uerr = json.Unmarshal(raw, &b)
		}
		idx, _, ierr := db.GetCanonicalHash(h)
		fmt.Printf("height=%d index=%x %v raw=%d err=%v unmarshal=%v bodyHeight=%d computed=%x txs=%d match=%v\n",
			h, idx, ierr, len(raw), err, uerr, b.Header.Height, b.Hash(), len(b.Txs), b.Header.MatchesCanonicalIndexHash(idx, b.Header.ValidatorPub))
	}
}
