// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import (
	"context"
	"encoding/pem"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

const testUnit = "istio-install.service"

type programAnswer struct {
	output string
	err    error
}

// testMachine answers systemctl start, systemctl show and journalctl, and
// records every command line.
func testMachine(answers map[string]programAnswer) (*Machine, *[]string) {
	var commands []string
	machine := NewMachine("kubernetes")
	machine.run = func(ctx context.Context, program string, arguments ...string) (string, error) {
		commands = append(commands, strings.Join(append([]string{program}, arguments...), " "))
		if err := ctx.Err(); err != nil {
			return "", err
		}
		key := program
		if program == systemctl {
			key = arguments[1]
		}
		answer, found := answers[key]
		if !found {
			return "", errors.New("unexpected command: " + commands[len(commands)-1])
		}
		return answer.output, answer.err
	}
	return machine, &commands
}

func TestStartUnitReturnsWhenTheUnitBecameActive(t *testing.T) {
	t.Parallel()

	machine, commands := testMachine(map[string]programAnswer{
		"start": {},
		"show": {output: "Result=success\nActiveState=active\n" +
			"ActiveEnterTimestamp=@1797000000\nConditionResult=yes\n"},
	})
	activeSince, err := machine.StartUnit(t.Context(), testUnit)
	if err != nil {
		t.Fatal(err)
	}
	if !activeSince.Equal(time.Unix(1797000000, 0)) {
		t.Fatalf("active since %s", activeSince)
	}
	want := []string{
		"/usr/bin/systemctl --machine=kubernetes start istio-install.service",
		"/usr/bin/systemctl --machine=kubernetes show --timestamp=unix " +
			"--property=ActiveState,ActiveEnterTimestamp,ConditionResult,Result istio-install.service",
	}
	if !reflect.DeepEqual(*commands, want) {
		t.Fatalf("commands = %q, want %q", *commands, want)
	}
}

func TestRestartUnitRunsAnActiveUnitAgain(t *testing.T) {
	t.Parallel()

	machine, commands := testMachine(map[string]programAnswer{
		"restart": {},
		"show":    {output: "ActiveState=active\nActiveEnterTimestamp=@1797000000\n"},
	})
	if _, err := machine.RestartUnit(t.Context(), testUnit); err != nil {
		t.Fatal(err)
	}
	if want := "/usr/bin/systemctl --machine=kubernetes restart istio-install.service"; (*commands)[0] != want {
		t.Fatalf("command = %q, want %q", (*commands)[0], want)
	}
}

func TestSetEnvironment(t *testing.T) {
	t.Parallel()

	refused := errors.New("exit status 1: Invalid environment assignments")
	for _, answer := range []error{nil, refused} {
		machine, commands := testMachine(map[string]programAnswer{"set-environment": {err: answer}})
		if err := machine.setEnvironment(t.Context(), "A=1", "B=2"); !errors.Is(err, answer) {
			t.Fatalf("setEnvironment() = %v, want %v", err, answer)
		}
		want := []string{"/usr/bin/systemctl --machine=kubernetes set-environment A=1 B=2"}
		if !reflect.DeepEqual(*commands, want) {
			t.Fatalf("commands = %q, want %q", *commands, want)
		}
	}
}

// systemctl start exits with 0 for a unit whose condition is not met.
func TestStartUnitDoesNotReportASkippedUnitAsStarted(t *testing.T) {
	t.Parallel()

	const reason = "istio-install.service - Install Istio skipped, " +
		"unmet condition check ConditionPathExists=/var/lib/istio-ca/ca-key.pem"
	machine, commands := testMachine(map[string]programAnswer{
		"start": {},
		"show": {output: "Result=success\nActiveState=inactive\n" +
			"ActiveEnterTimestamp=\nConditionResult=no\n"},
		journalctl: {output: reason + "\n"},
	})
	_, err := machine.StartUnit(t.Context(), testUnit)
	if !errors.Is(err, ErrConditionNotMet) {
		t.Fatalf("StartUnit() = %v, want ErrConditionNotMet", err)
	}
	if !strings.Contains(err.Error(), testUnit) || !strings.Contains(err.Error(), reason) {
		t.Fatalf("StartUnit() = %v", err)
	}
	wantJournal := "/usr/bin/journalctl --machine=kubernetes --unit=istio-install.service " +
		"--lines=20 --output=cat --quiet"
	if last := (*commands)[len(*commands)-1]; last != wantJournal {
		t.Fatalf("last command = %q, want %q", last, wantJournal)
	}
}

func TestStartUnitReturnsTheErrorOfTheUnit(t *testing.T) {
	t.Parallel()

	jobFailed := errors.New("exit status 1: Job for istio-install.service failed " +
		"because the control process exited with error code.")
	notFound := errors.New("exit status 5: Failed to start istio-install.service: " +
		"Unit istio-install.service not found.")
	noMachine := errors.New("exit status 1: Failed to connect to system scope bus " +
		"via machine transport: Host is down")
	noJournal := errors.New("exit status 1: Failed to open journal: Host is down")
	tests := map[string]struct {
		answers map[string]programAnswer
		want    []string
	}{
		"start job failed": {
			answers: map[string]programAnswer{
				"start":    {err: jobFailed},
				journalctl: {output: "error: timed out waiting for the condition\n"},
			},
			want: []string{jobFailed.Error(), "error: timed out waiting for the condition"},
		},
		"no such unit": {
			answers: map[string]programAnswer{
				"start":    {err: notFound},
				journalctl: {},
			},
			want: []string{notFound.Error()},
		},
		"the machine does not run": {
			answers: map[string]programAnswer{
				"start":    {err: noMachine},
				journalctl: {err: noJournal},
			},
			want: []string{noMachine.Error(), noJournal.Error()},
		},
		"not active after the start": {
			answers: map[string]programAnswer{
				"start": {},
				"show": {output: "Result=signal\nActiveState=failed\n" +
					"ActiveEnterTimestamp=\nConditionResult=yes\n"},
				journalctl: {},
			},
			want: []string{`"failed"`, `"signal"`},
		},
		"state not readable": {
			answers: map[string]programAnswer{
				"start": {},
				"show":  {err: noMachine},
			},
			want: []string{noMachine.Error()},
		},
		"no start time": {
			answers: map[string]programAnswer{
				"start": {},
				"show":  {output: "ActiveState=active\nActiveEnterTimestamp=\n"},
			},
			want: []string{"ActiveEnterTimestamp"},
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			machine, _ := testMachine(test.answers)
			activeSince, err := machine.StartUnit(t.Context(), testUnit)
			if err == nil {
				t.Fatalf("StartUnit() = %s, want an error", activeSince)
			}
			if errors.Is(err, ErrConditionNotMet) {
				t.Errorf("StartUnit() = %v, no condition was checked", err)
			}
			for _, want := range append(test.want, testUnit) {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("StartUnit() = %v, want %q in it", err, want)
				}
			}
		})
	}
}

func TestStartUnitEndsWithItsContext(t *testing.T) {
	t.Parallel()

	machine, commands := testMachine(nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := machine.StartUnit(ctx, testUnit); !errors.Is(err, context.Canceled) {
		t.Fatalf("StartUnit() = %v, want context.Canceled", err)
	}
	if len(*commands) != 1 {
		t.Fatalf("commands after the context ended: %q", (*commands)[1:])
	}
}

func TestRunProgramSeparatesOutputAndError(t *testing.T) {
	t.Parallel()

	output, err := runProgram(t.Context(), "/bin/sh", "-c", "echo out; echo note >&2")
	if err != nil || output != "out\n" {
		t.Fatalf("runProgram() = %q, %v", output, err)
	}
	_, err = runProgram(t.Context(), "/bin/sh", "-c", "echo out; echo reason >&2; exit 5")
	if err == nil || err.Error() != "exit status 5: reason" {
		t.Fatalf("runProgram() = %v", err)
	}
	if _, err := runProgram(t.Context(), "/nonexistent"); err == nil {
		t.Fatal("runProgram(/nonexistent) succeeded")
	}
}

const testBlock = "-----BEGIN CERTIFICATE REQUEST-----\nYXNr\n-----END CERTIFICATE REQUEST-----\n"

// The program keeps its standard output open until it has its answer.
func TestAskProgramAnswersWhatTheProgramAsks(t *testing.T) {
	t.Parallel()

	const script = `printf %s '` + testBlock + `'; answer=$(cat); echo "got $answer" >&2; [ "$answer" = "answer to ask" ]`
	answer := func(_ context.Context, request *pem.Block) ([]byte, error) {
		return append([]byte("answer to "), request.Bytes...), nil
	}
	if err := askProgram(t.Context(), answer, "/bin/sh", "-c", script); err != nil {
		t.Fatal(err)
	}
}

func TestAskProgramReturnsWhatWentWrong(t *testing.T) {
	t.Parallel()

	locked := errors.New("the key hardware is locked")
	for name, test := range map[string]struct {
		script string
		answer error
		want   string
	}{
		"the program fails before it asks":   {"echo no cluster >&2; exit 3", nil, "exit status 3: no cluster"},
		"the program fails after the answer": {"printf %s '" + testBlock + "'; cat >&2; exit 4", nil, "exit status 4: yes"},
		"the program asks no whole question": {"echo hello", nil, "read what the program asks"},
		"no answer":                          {"printf %s '" + testBlock + "'; cat; echo no answer >&2; exit 5", locked, locked.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answer := func(context.Context, *pem.Block) ([]byte, error) { return []byte("yes"), test.answer }
			err := askProgram(t.Context(), answer, "/bin/sh", "-c", test.script)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("askProgram() = %v, want %q", err, test.want)
			}
			if test.answer != nil && !errors.Is(err, test.answer) {
				t.Fatalf("askProgram() = %v does not wrap %v", err, test.answer)
			}
		})
	}
}

func TestAskProgramDoesNotAnswerAProgramThatDoesNotAsk(t *testing.T) {
	t.Parallel()

	if err := askProgram(t.Context(), func(context.Context, *pem.Block) ([]byte, error) {
		t.Error("answered")
		return nil, nil
	}, "/bin/sh", "-c", "exit 0"); err != nil {
		t.Fatal(err)
	}
}

// In the machine the program goes on when systemd-run is killed, and keeps the
// other end of the pipe open.
func TestAskProgramEndsWithItsContext(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	ended := make(chan error, 1)
	go func() {
		ended <- askProgram(ctx, func(context.Context, *pem.Block) ([]byte, error) {
			return nil, nil
		}, "/bin/sh", "-c", "sleep 20 & wait")
	}()
	select {
	case err := <-ended:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("askProgram() = %v, want context.DeadlineExceeded", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("askProgram did not end")
	}
}
