// SPDX-License-Identifier: AGPL-3.0-only

package relay

// SetMaxHelloWait sets the most Hellos that wait for the host.
func (r *Router) SetMaxHelloWait(n int) { r.helloMax = n }

func (r *Router) HelloQueueSize() int { return cap(r.hellos) }
