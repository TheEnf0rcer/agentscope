//go:build race

package lab

// raceEnabled reports whether the race detector is active. Instrumented lab runs are
// much slower, so the timing regression guard uses a wider limit under -race.
const raceEnabled = true
