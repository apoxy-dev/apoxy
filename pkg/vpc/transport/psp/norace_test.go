// SPDX-License-Identifier: AGPL-3.0-only

//go:build !race

package psp

// testData is the size of the TCP test transfer.
const testData = 4 << 20

const (
	// realRate is the packets each second of the real session of TestFlood.
	realRate = 10_000
	// defaultFloodRate is the packets each second of the flood process of TestFlood.
	defaultFloodRate = 100_000
)
