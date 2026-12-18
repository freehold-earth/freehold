//go:build js && wasm

// Command argon2-wasm exposes Argon2id to JavaScript when built for WebAssembly.
//
// Browsers have no built-in Argon2id. A page loads this program and calls the
// global function freeholdArgon2id.
package main

import (
	"syscall/js"

	"golang.org/x/crypto/argon2"
)

const keyLength = 32

// argon2id derives a 32-byte key.
// Its arguments are the password and the salt as Uint8Array values, then the passes, the memory in KiB and the lanes.
// It returns a Uint8Array, or a string that describes what was wrong with the arguments.
func argon2id(_ js.Value, args []js.Value) any {
	if len(args) != 5 {
		return "expected a password, a salt, passes, memory in KiB and lanes"
	}

	password := bytesOf(args[0])
	salt := bytesOf(args[1])
	passes := args[2].Int()
	memoryKiB := args[3].Int()
	lanes := args[4].Int()
	if passes < 1 || memoryKiB < 8*lanes || lanes < 1 || lanes > 255 {
		return "the passes, memory or lanes are out of range"
	}

	key := argon2.IDKey(password, salt, uint32(passes), uint32(memoryKiB), uint8(lanes), keyLength)
	out := js.Global().Get("Uint8Array").New(len(key))
	js.CopyBytesToJS(out, key)

	return out
}

func bytesOf(value js.Value) []byte {
	out := make([]byte, value.Get("length").Int())
	js.CopyBytesToGo(out, value)

	return out
}

func main() {
	js.Global().Set("freeholdArgon2id", js.FuncOf(argon2id))
	// Block forever: the function must stay callable after main starts.
	select {}
}
