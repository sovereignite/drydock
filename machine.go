// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	systemctl  = "/usr/bin/systemctl"
	journalctl = "/usr/bin/journalctl"

	// unitJournalLines is how much of a unit's journal its error carries.
	unitJournalLines = 20
)

// ErrConditionNotMet means systemd skipped a unit because a Condition of it is
// not met. Nothing ran, although systemctl start exits with 0.
var ErrConditionNotMet = errors.New("systemd skipped the unit, a condition of it is not met")

// Machine starts units in one systemd-nspawn machine through the machine's own
// systemd, with the --machine= option of systemd's programs.
type Machine struct {
	name string
	run  func(ctx context.Context, program string, arguments ...string) (string, error)
}

// NewMachine returns the machine with the given machinectl name.
func NewMachine(name string) *Machine {
	return &Machine{name: name, run: runProgram}
}

// StartUnit starts a unit, waits until its start job ends and returns when the
// unit became active. For a unit that is active already that is the time of
// its earlier start. The unit must stay active when its work is done
// (RemainAfterExit=yes for Type=oneshot).
//
// The error of a unit that did not become active carries the end of the unit's
// journal. A unit systemd skipped returns ErrConditionNotMet. With Restart= the
// first failed attempt is the result, although systemd tries again later;
// RestartMode=direct keeps the start job until an attempt succeeds. When ctx
// ends before the start job, StartUnit returns and the job goes on in the
// machine.
func (m *Machine) StartUnit(ctx context.Context, unit string) (time.Time, error) {
	return m.runUnit(ctx, "start", unit)
}

// RestartUnit is StartUnit for a unit that has to run again when it is active
// already.
func (m *Machine) RestartUnit(ctx context.Context, unit string) (time.Time, error) {
	return m.runUnit(ctx, "restart", unit)
}

func (m *Machine) runUnit(ctx context.Context, verb, unit string) (time.Time, error) {
	if _, err := m.systemctl(ctx, verb, unit); err != nil {
		return time.Time{}, m.unitError(ctx, unit, err)
	}
	// The exit code does not tell a skipped unit from a started one.
	properties, err := m.state(ctx, unit)
	if err != nil {
		return time.Time{}, err
	}
	if state := properties["ActiveState"]; state != "active" {
		if properties["ConditionResult"] == "no" {
			return time.Time{}, m.unitError(ctx, unit, ErrConditionNotMet)
		}
		return time.Time{}, m.unitError(ctx, unit, fmt.Errorf(
			"the unit is %q after its start, result %q",
			state,
			properties["Result"],
		))
	}
	activeSince, err := parseUnixTimestamp(properties["ActiveEnterTimestamp"])
	if err != nil {
		return time.Time{}, fmt.Errorf("%s: ActiveEnterTimestamp: %w", unit, err)
	}
	return activeSince, nil
}

// state returns the properties systemd has for what a unit does now.
func (m *Machine) state(ctx context.Context, unit string) (map[string]string, error) {
	output, err := m.systemctl(
		ctx,
		"show",
		"--timestamp=unix",
		"--property=ActiveState,ActiveEnterTimestamp,ConditionResult,Result",
		unit,
	)
	if err != nil {
		return nil, fmt.Errorf("%s: read its state: %w", unit, err)
	}
	return parseProperties(output), nil
}

// answers returns nil once the machine's systemd takes calls.
func (m *Machine) answers(ctx context.Context) error {
	_, err := m.systemctl(ctx, "show", "--property=Version")
	return err
}

// setEnvironment sets variables that the machine's systemd passes to every unit
// it starts from then on. It forgets them when the machine stops.
func (m *Machine) setEnvironment(ctx context.Context, variables ...string) error {
	if _, err := m.systemctl(ctx, append([]string{"set-environment"}, variables...)...); err != nil {
		return fmt.Errorf("set the environment of the machine's units: %w", err)
	}
	return nil
}

func (m *Machine) systemctl(ctx context.Context, arguments ...string) (string, error) {
	return m.run(ctx, systemctl, append([]string{"--machine=" + m.name}, arguments...)...)
}

// unitError adds the end of the unit's journal in the machine to err.
func (m *Machine) unitError(ctx context.Context, unit string, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("%s: %w", unit, ctx.Err())
	}
	journal, journalErr := m.run(
		ctx,
		journalctl,
		"--machine="+m.name,
		"--unit="+unit,
		"--lines="+strconv.Itoa(unitJournalLines),
		"--output=cat",
		"--quiet",
	)
	if journalErr != nil {
		return fmt.Errorf("%s: %w; its journal: %w", unit, err, journalErr)
	}
	if journal = strings.TrimSpace(journal); journal == "" {
		return fmt.Errorf("%s: %w", unit, err)
	}
	return fmt.Errorf("%s: %w\n%s", unit, err, journal)
}

// parseProperties reads the NAME=VALUE lines of systemctl show.
func parseProperties(output string) map[string]string {
	properties := make(map[string]string)
	for line := range strings.Lines(output) {
		if name, value, found := strings.Cut(strings.TrimSuffix(line, "\n"), "="); found {
			properties[name] = value
		}
	}
	return properties
}

// parseUnixTimestamp reads the @seconds form of systemctl --timestamp=unix.
func parseUnixTimestamp(value string) (time.Time, error) {
	digits, found := strings.CutPrefix(value, "@")
	seconds, err := strconv.ParseInt(digits, 10, 64)
	if !found || err != nil {
		return time.Time{}, fmt.Errorf("%q is not a unix timestamp", value)
	}
	return time.Unix(seconds, 0), nil
}

// runProgram returns what a program writes to standard output. The error
// carries what it writes to standard error.
func runProgram(ctx context.Context, program string, arguments ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	command := exec.CommandContext(ctx, program, arguments...)
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err != nil {
		if message := strings.TrimSpace(stderr.String()); message != "" {
			return "", fmt.Errorf("%w: %s", err, message)
		}
		return "", err
	}
	return stdout.String(), nil
}
