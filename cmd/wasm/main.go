//go:build js && wasm

package main

import (
	"github.com/netsim/netsim/internal/viz"
)

func main() {
	viz.InitSimulator()
	viz.RegisterAPIs()

	select {}
}
