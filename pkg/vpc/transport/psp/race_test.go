// SPDX-License-Identifier: AGPL-3.0-only

//go:build race

package psp

// testData is the size of the TCP test transfer. gVisor TCP is slow in race
// builds.
const testData = 32 << 10

// TestFlood sends fewer packets in race builds.
const (
	realRate         = 1_000
	defaultFloodRate = 10_000
)
