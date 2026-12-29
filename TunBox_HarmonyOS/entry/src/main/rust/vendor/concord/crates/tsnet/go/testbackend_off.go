//go:build !ctstest

package main

func launchNode(n *node) {
	n.wg.Add(1)
	go n.run()
}
