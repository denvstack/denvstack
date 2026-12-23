//go:build windows

package cli

// The signal modes of the test command exist only where signals do.
func testChildSignal(string, string) int { return 1 }
