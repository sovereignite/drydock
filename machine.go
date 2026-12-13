// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import (
	"bufio"
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	systemctl  = "/usr/bin/systemctl"
	systemdRun = "/usr/bin/systemd-run"
	journalctl = "/usr/bin/journalctl"

	// unitJournalLines is how much of a unit's journal its error carries.
	unitJournalLines = 20
)

// ErrConditionNotMet means systemd skipped a unit because a Condition of it is
// not met. Nothing ran, although systemctl start exits with 0.
var ErrConditionNotMet = errors.New("systemd skipped the unit, a condition of it is not met")

// Machine starts units and programs in one systemd-nspawn machine through the
// machine's own systemd, with the --machine= option of systemd's programs.
type Machine struct {
	name string
	run  func(ctx context.Context, program string, arguments ...string) (string, error)
	ask  func(ctx context.Context, answer answerFunc, program string, arguments ...string) error
}

// answerFunc returns the answer to what a program asks.
type answerFunc func(ctx context.Context, request *pem.Block) ([]byte, error)

// NewMachine returns the machine with the given machinectl name.
func NewMachine(name string) *Machine {
	return &Machine{name: name, run: runProgram, ask: askProgram}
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

// Answer runs a program in the machine and answers what it asks: one PEM block on
// its standard output, for which it gets the answer on its standard input. A
// program that ends without asking gets none.
//
// When ctx ends or this process stops, the program's standard input ends.
func (m *Machine) Answer(ctx context.Context, answer answerFunc, command ...string) error {
	return m.ask(ctx, answer, systemdRun, append([]string{
		"--machine=" + m.name, "--pipe", "--wait", "--quiet", "--collect", "--service-type=exec",
	}, command...)...)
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

// askProgram starts a program and answers the one thing it asks. The error
// carries what the program writes to standard error.
func askProgram(ctx context.Context, answer answerFunc, program string, arguments ...string) error {
	var stderr bytes.Buffer
	command := exec.CommandContext(ctx, program, arguments...)
	command.Stderr = &stderr
	// The other ends of the pipes are also open in the machine, where the program
	// goes on for a while when ctx ends.
	command.WaitDelay = time.Second
	stdin, err := command.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		return err
	}
	if err := command.Start(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = stdout.Close() })
	defer stop()
	answerErr := answerProgram(ctx, stdout, stdin, answer)
	_, _ = io.Copy(io.Discard, stdout)
	err = command.Wait()
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case answerErr != nil:
		return answerErr
	case err != nil:
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// answerProgram reads what a program asks and writes the answer. It always closes
// the program's standard input, so a program that gets no answer ends.
func answerProgram(ctx context.Context, stdout io.Reader, stdin io.WriteCloser, answer answerFunc) error {
	defer func() { _ = stdin.Close() }()
	request, err := readBlock(stdout)
	if request == nil || err != nil {
		return err
	}
	reply, err := answer(ctx, request)
	if err != nil {
		return err
	}
	// If the program has ended, its own error says why.
	_, _ = stdin.Write(reply)
	return nil
}

// readBlock reads one PEM block, and nothing behind it: the pipe stays open after
// it. It returns no block if there is nothing to read.
func readBlock(from io.Reader) (*pem.Block, error) {
	var text []byte
	lines := bufio.NewReader(from)
	for {
		line, err := lines.ReadBytes('\n')
		text = append(text, line...)
		if block, _ := pem.Decode(text); block != nil {
			return block, nil
		}
		if errors.Is(err, io.EOF) && len(bytes.TrimSpace(text)) == 0 {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read what the program asks: %w", err)
		}
	}
}
