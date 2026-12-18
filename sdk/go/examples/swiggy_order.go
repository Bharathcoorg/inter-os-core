// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"log"

	"github.com/interos-platform/rapp-go-sdk/rapp"
)

func main() {
	// Development seed for the example only. Any 32 bytes are a valid Ed25519
	// seed; this one is not a secret and must not be used to sign anything
	// real. The key pair is derived here so the publisher key embedded in the
	// package is the seed's own public key: the container is then one the
	// device can verify once the device owner installs that publisher as
	// trusted. The kernel still decides trust at install time
	// (kernel/src/package/rapp.rs, parse_rapp); nothing here makes the
	// package trusted by itself.
	seed := []byte("INTER_OS_SOVEREIGN_DEV_KEY_2026!")
	if len(seed) != ed25519.SeedSize {
		log.Fatalf("example: the development seed must be %d bytes", ed25519.SeedSize)
	}
	key := ed25519.NewKeyFromSeed(seed)
	publisherKey := key.Public().(ed25519.PublicKey)

	// Minimal valid ELF payload
	elfPayload := []byte{
		0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x02, 0x00, 0x3e, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x78, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00,
	}

	// WHY these capabilities: SerialOutput (1) and IpcSend (5) are ordinary
	// app authorities, and FileSystemRead (9) is the sandboxed read an
	// ordering app needs. The network ids 12/13/14 are netd's data-plane
	// authority and are gated behind a platform publisher
	// (kernel/src/package/rapp.rs, requires_platform_publisher), so an
	// example package for an ordinary publisher does not name them.
	builder := rapp.NewBuilder("swiggy.food_order").
		SetPublisherKey(publisherKey).
		SetArch(rapp.ArchX86_64).
		SetVersion(1, 0, 4).
		AddCapability(rapp.CapSerialOutput).
		AddCapability(rapp.CapIpcSend).
		AddCapability(rapp.CapFileSystemRead).
		SetLimits(20000, 65536).
		SetPayload(elfPayload)

	// BuildSigned returns the complete package with the Ed25519 signature
	// spliced into the header's 0x70..0xB0 field; the unsigned form keeps
	// that field zero until signing.
	bin, err := builder.BuildSigned(seed)
	if err != nil {
		log.Fatalf("Failed to build .rapp binary: %v", err)
	}

	fmt.Printf("Successfully compiled sovereign .rapp package: 'swiggy.food_order'\n")
	fmt.Printf("Binary Size: %d bytes\n", len(bin))
	fmt.Printf("Developer Signature: %s\n", hex.EncodeToString(bin[0x70:0xB0]))
}