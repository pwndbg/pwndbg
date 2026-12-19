from __future__ import annotations

import contextlib
import enum
import sys
from asyncio import CancelledError
from collections.abc import Callable
from collections.abc import Coroutine
from typing import Any
from typing import BinaryIO

import lldb

import pwndbg
from pwndbg.dbg_mod.lldb import YieldContinue
from pwndbg.dbg_mod.lldb import YieldSingleStep
from pwndbg.dbg_mod.lldb.repl import UserCancelledError
from pwndbg.dbg_mod.lldb.repl import print_info
from pwndbg.dbg_mod.lldb.repl.io import IODriver
from pwndbg.dbg_mod.lldb.repl.io import IODriverPlainText


class EventHandler:
    """
    The event types that make sense for us to track in the process driver aren't
    the same as the ones in the rest of Pwndbg, so we just expose the native
    events in process driver, and let the rest of the REPL deal with any
    complexities that might arise from the translation.

    This is mostly intended to keep the complexity of generating the START and
    NEW_THREAD events correctly out of the process driver.
    """

    def created(self):
        """
        This function is called when a process is created or attached to.
        """

    def suspended(self, cause: lldb.SBEvent):
        """
        This function is called when the execution of a process is suspended.
        """

    def resumed(self):
        """
        This function is called when the execution of a process is resumed.
        """

    def exited(self):
        """
        This function is called when a process terminates or is detached from.
        """

    def modules_loaded(self):
        """
        This function is called when a new modules have been loaded.
        """


class _PollResult:
    """
    Base class for results of the run loop.
    """


class _PollResultTimedOut(_PollResult):
    """
    Indicates the run loop has timed out.
    """

    __match_args__ = ("last_event",)

    def __init__(self, last_event: lldb.SBEvent | None):
        self.last_event = last_event


class _PollResultStopped(_PollResult):
    """
    Indicates that the process has stopped normally.
    """

    __match_args__ = ("event",)

    def __init__(self, event: lldb.SBEvent):
        self.event = event


class _PollResultExited(_PollResult):
    """
    Run loop result for when a process has terminated.
    """

    __match_args__ = ("status",)

    def __init__(self, status: int):
        self.status = status


class LaunchResult:
    """
    Base class for results of launch operations.
    """


class LaunchResultSuccess(LaunchResult):
    """
    Indicates that the process was fully launched or attached to.
    """


class LaunchResultEarlyExit(LaunchResult):
    """
    Indicates that the process was fully launched or attached to, but that it
    exited immediately, with no stop events.
    """


class LaunchResultConnected(LaunchResult):
    """
    Indicates that there has been a successful connection to a remote
    debugserver, but that no process is being debugged yet.
    """


class LaunchResultError(LaunchResult):
    """
    Indicates that there was an error launching the process.
    """

    __match_args__ = ("what", "disconnected")

    def __init__(self, what: lldb.SBError, disconnected: bool):
        self.what = what
        self.disconnected = disconnected


def _updates_scope_counter(target: str) -> Callable[[Callable[..., Any]], Any]:
    """
    ProcessDriver makes use of scope counters as part of the decision process
    for how and when cancellations should be raised. This decorator
    automatically updates a given scope counter.
    """

    def sub0(fn: Callable[..., Any]) -> Callable[..., Any]:
        def sub1(self: ProcessDriver, *args, **kwargs):
            setattr(self, target, getattr(self, target) + 1)
            try:
                self.debug_print(f"self.{target} += 1 ({getattr(self, target)})")
                return fn(self, *args, **kwargs)
            finally:
                setattr(self, target, getattr(self, target) - 1)
                self.debug_print(f"self.{target} -= 1 ({getattr(self, target)})")

        return sub1

    return sub0


class _IODriverState(enum.Enum):
    STOPPED = 0
    "The IODriver is not running, and must be entirely restarted"
    RUNNING = 1
    "The IODriver is running"
    PAUSED = 2
    "The IODriver is not running, but is alive and can be resumed"


class ProcessDriver:
    """
    Drives the execution of a process, responding to its events and handling its
    I/O, and exposes a simple synchronous interface to the REPL interface.

    # Signal Handler Safety
    With few exceptions, no method in this class is safe to call during signal
    handlers. Exceptions are always explicitly noted as such.

    # IODriver State Machine
    Because LLDB can make Python code from Pwndbg execute while an I/O driver is
    active, and having the I/O driver active while Pwndbg is running leads to
    all sorts of fun failure modes, we want to be able to pause it temporarily.

    We, thus, use the states described in _IODriverState to keep track of what
    operations may be performed on the current IODriver.
    """

    io: IODriver
    process: lldb.SBProcess
    listener: lldb.SBListener
    debug: bool
    eh: EventHandler

    _hold_cancellation: int
    "Nested scope counter for cancellation suspension"

    _pending_cancellation: bool
    "Whether we should fire a cancellation request once we resume cancellations"

    _in_run_until_next_stop: int
    "Nested scope counter for _run_until_next_stop"

    _in_run_coroutine: int
    "Nested scope counter for run_coroutine"

    _io_driver_state: _IODriverState
    "Whether the I/O driver is currently running"

    _is_core_file: bool
    "Whether the current live process is actually a core file"

    def __init__(self, event_handler: EventHandler, debug=False):
        self.io = None
        self.process = None
        self.listener = None
        self.debug = debug
        self.eh = event_handler
        self._hold_cancellation = 0
        self._pending_cancellation = False
        self._in_run_until_next_stop = 0
        self._in_run_coroutine = 0
        self._io_driver_state = _IODriverState.STOPPED
        self._is_core_file = False

    def __enter__(self) -> ProcessDriver:
        return self

    def __exit__(self, _exc_type, _exc_val, _exc_tb) -> None:
        if self.io is not None:
            self.io.close()

    def debug_print(self, *args, **kwargs) -> None:
        if self.debug:
            from io import StringIO

            with StringIO() as out:
                print("[*] ProcessDriver: ", end="", file=out)
                print(*args, file=out, **kwargs)

                message = out.getvalue().encode(sys.stdout.encoding)

            while len(message) > 0:
                try:
                    message = message[sys.stdout.buffer.write(message) :]
                    sys.stdout.buffer.flush()
                except BlockingIOError as e:
                    message = message[e.characters_written :]

    def has_process(self) -> bool:
        """
        Whether there's an active process in this driver.
        """
        return self.process is not None and self.process.GetState() != lldb.eStateConnected

    def has_connection(self) -> bool:
        """
        Whether this driver's connected to a target. All drivers that have an
        active process also must necessarily be connected.
        """
        return self.process is not None

    def is_core_file(self) -> bool:
        """
        Whether this driver's process is a core file.

        Core file processes don't support changes to the lifetime of the process.
        """
        return self._is_core_file

    def kill(self) -> lldb.SBError:
        """
        Kills the currently running process.
        """
        assert self.has_process(), "called kill() on a driver with no process"
        with self._suspend_interrupts():
            e = self.process.Kill()
            if not e.success:
                return e

            # Callers expect the process to have already been dropped by the
            # time this method returns, so we must drive the process to
            # completion.
            #
            # By the time we start driving, there might be pending stop events
            # that aren't necessarily the ones singnaling the termination of
            # the inferior. We keep calling _run_until_next_stop until it sees
            # that the process has been killed, which also clears driver state
            # for us automatically.
            while self.has_process():
                self._run_until_next_stop()

            return lldb.SBError()

    def interrupt(self, in_lldb_command_handler: bool = False) -> None:
        """
        Interrupts the currently running process or command.

        This method may be called during a signal handler.
        """
        if not self.has_process():
            return

        if self._in_run_until_next_stop > 0:
            if self._in_run_coroutine > 0:
                self.debug_print("Sending interrupt and requesting current coroutine stop")
            else:
                self.debug_print("Sending interrupt")

            # If we're in a coroutine, we should tell it to stop as soon as it gets out of _run_until_next_stop()
            self._pending_cancellation = self._in_run_coroutine > 0

            self.process.SendAsyncInterrupt()
        elif self._hold_cancellation > 0 and not in_lldb_command_handler:
            self.debug_print("Pushing pending cancellation")
            self._pending_cancellation = True
        else:
            self.debug_print(
                "Requesting cancellation immediately",
                "(forced by being in a command handler)" if self._hold_cancellation > 0 else "",
            )

            # This happens even if interrupts are suspended, if we're inside a
            # command handler. We shouldn't interrupt LLDB until it starts
            # executing our command handler, but we still want to be able to
            # interrupt the handler if it's a particularly long-running command
            # like `search`.
            self._pending_cancellation = False
            raise UserCancelledError("user-requested cancellation")

    @contextlib.contextmanager
    def _suspend_interrupts(self, interrupt: Callable[[], None] | None = None):
        """
        Sometimes it's necessary to guard against interruption by
        self.interrupt, especially when being interrupted would lead to bad
        process state.
        """

        self._hold_cancellation += 1
        try:
            self.debug_print("Temporarily suspending cancellations")

            yield None
        finally:
            self.debug_print("Resuming cancellations")

            self._hold_cancellation -= 1
            if self._hold_cancellation == 0 and self._pending_cancellation:
                self.debug_print(
                    "Executing pending cancellation",
                )
                self._pending_cancellation = False
                if interrupt is None:
                    # The default action is to raise an exception in place.
                    raise UserCancelledError("user-requested cancellation")

                # Perform the called-provided action.
                interrupt()

    def _start_io_driver(self):
        """
        Starts the IODriver handling I/O from the process.
        """
        assert self._io_driver_state == _IODriverState.STOPPED
        self.io.start(process=self.process)

        self.debug_print(f"{self._io_driver_state} -> {_IODriverState.RUNNING}")
        self._io_driver_state = _IODriverState.RUNNING

    def _stop_io_driver(self):
        """
        Stops the IODriver handling I/O from the process.
        """
        assert self._io_driver_state in (_IODriverState.PAUSED, _IODriverState.RUNNING)

        if self._io_driver_state == _IODriverState.PAUSED:
            # Not invalid, but currently a NOP. See pause_io_if_running()
            self._io_driver_state = _IODriverState.STOPPED
            return

        self.io.stop()

        self.debug_print(f"{self._io_driver_state} -> {_IODriverState.STOPPED}")
        self._io_driver_state = _IODriverState.STOPPED

    def pause_io_if_running(self) -> None:
        """
        Pauses the handling of process I/O if it is currently running.
        """
        if self._io_driver_state != _IODriverState.RUNNING:
            return

        # Currently, pausing and stopping both stop the IODriver. Nonetheless,
        # these operations must stay separate in the state machine, as they are
        # meaningfully distinct in other ways.
        self.io.stop()

        self.debug_print(f"{self._io_driver_state} -> {_IODriverState.PAUSED}")
        self._io_driver_state = _IODriverState.PAUSED

    def resume_io_if_running(self) -> None:
        """
        Resumes the handling of process I/O if it is currently running.
        """
        if self._io_driver_state != _IODriverState.PAUSED:
            return

        assert self.process is not None
        self.io.start(process=self.process)

        self.debug_print(f"{self._io_driver_state} -> {_IODriverState.RUNNING}")
        self._io_driver_state = _IODriverState.RUNNING

    @_updates_scope_counter(target="_in_run_until_next_stop")
    def _run_until_next_stop(
        self,
        with_io: bool = True,
        timeout: int = 1,
        first_timeout: int = 1,
        only_if_started: bool = False,
        fire_events: bool = True,
    ) -> _PollResult:
        """
        Runs the event loop of the process until the next stop event is hit, with
        a configurable timeouts for the first and subsequent timeouts.

        Optionally runs the I/O system alongside the event loop.

        If `only_if_started` is passed, this method will stop after the first
        timeout if it can't observe a state change to a running state, and I/O
        will only start running after the start event is observed.
        """

        assert not self._is_core_file, "_run_until_next_stop is not valid for core files"

        # If `only_if_started` is set, we defer the starting of the I/O driver
        # to the moment the start event is observed. Otherwise, we just start it
        # immediately.
        try:
            if with_io and not only_if_started:
                self._start_io_driver()

            # Pick the first timeout value.
            timeout_time = first_timeout

            # If `only_if_started` is not set, assume the process must have been
            # started by a previous action and is running.
            running = not only_if_started

            result = None
            last_event = None
            delay_until_io_stopped: list[Callable[[], None]] = []
            while True:
                event = lldb.SBEvent()
                if not self.listener.WaitForEvent(timeout_time, event):
                    self.debug_print(
                        f"Timed out after {timeout_time}s",
                    )
                    timeout_time = timeout

                    # If the process isn't running, we should stop.
                    if not running:
                        self.debug_print(
                            "Waited too long for process to start running, giving up",
                        )
                        result = _PollResultTimedOut(last_event)
                        break

                    continue
                last_event = event

                if self.debug:
                    descr = lldb.SBStream()
                    if event.GetDescription(descr):
                        self.debug_print(descr.GetData())
                    else:
                        self.debug_print(f"No description for {event}")

                if lldb.SBTarget.EventIsTargetEvent(event):
                    if event.GetType() == lldb.SBTarget.eBroadcastBitModulesLoaded:
                        # Notify the event handler that new modules got loaded in.
                        if fire_events:
                            self.eh.modules_loaded()

                elif lldb.SBProcess.EventIsProcessEvent(event):
                    if (
                        event.GetType() == lldb.SBProcess.eBroadcastBitSTDOUT
                        or event.GetType() == lldb.SBProcess.eBroadcastBitSTDERR
                    ):
                        # Notify the I/O driver that the process might have something
                        # new for it to consume.
                        self.io.on_output_event()
                    elif event.GetType() == lldb.SBProcess.eBroadcastBitStateChanged:
                        # The state of the process has changed.
                        new_state = lldb.SBProcess.GetStateFromEvent(event)
                        was_resumed = lldb.SBProcess.GetRestartedFromEvent(event)

                        if new_state == lldb.eStateStopped and not was_resumed:
                            # The process has stopped, so we're done processing events
                            # for the time being. Trigger the stopped event and return.
                            if fire_events:
                                self.eh.suspended(event)
                            result = _PollResultStopped(event)
                            break

                        if new_state in (lldb.eStateRunning, lldb.eStateStepping):
                            running = True
                            # Start the I/O driver here if its start got deferred
                            # because of `only_if_started` being set.
                            if only_if_started and with_io:
                                self._start_io_driver()

                        if new_state in (
                            lldb.eStateExited,
                            lldb.eStateCrashed,
                            lldb.eStateDetached,
                        ):
                            # Nothing else for us to do here. Clear our internal
                            # references to the process, fire the exit event, and leave.
                            self.debug_print(
                                f"Process exited with state {new_state}",
                            )
                            self.process = None
                            self.listener = None

                            if fire_events:
                                self.eh.exited()

                            if new_state == lldb.eStateExited:
                                proc = lldb.SBProcess.GetProcessFromEvent(event)
                                desc = (
                                    ""
                                    if not proc.exit_description
                                    else f" ({proc.exit_description})"
                                )
                                delay_until_io_stopped.append(
                                    lambda: print_info(
                                        f"process exited with status {proc.exit_state}{desc}"
                                    )
                                )
                            elif new_state == lldb.eStateCrashed:
                                delay_until_io_stopped.append(lambda: print_info("process crashed"))
                            elif new_state == lldb.eStateDetached:
                                delay_until_io_stopped.append(
                                    lambda: print_info("process detached")
                                )

                            result = _PollResultExited(new_state)
                            break
        finally:
            if self._io_driver_state != _IODriverState.STOPPED:
                self._stop_io_driver()
            if isinstance(result, _PollResultExited):
                self.io.close()
                self.io = None

        for fn in delay_until_io_stopped:
            fn()

        return result

    def cont(self) -> None:
        """
        Continues execution of the process this object is driving, and returns
        whenever the process stops.
        """
        assert not self._is_core_file, "cont is not valid for core files"
        assert self.has_process(), "called cont() on a driver with no process"

        self.eh.resumed()
        self.process.Continue()
        self._run_until_next_stop()

    def run_lldb_command(self, command: str, target: BinaryIO) -> None:
        """
        Runs the given LLDB command and ataches I/O if necessary.
        """
        assert self.has_process(), "called run_lldb_command() on a driver with no process"

        with self._suspend_interrupts():
            ret = lldb.SBCommandReturnObject()
            self.process.GetTarget().GetDebugger().GetCommandInterpreter().HandleCommand(
                command, ret
            )

            if ret.IsValid():
                # LLDB can give us strings that may fail to encode.
                out = ret.GetOutput().strip()
                if len(out) > 0:
                    target.write(out.encode(sys.stdout.encoding, errors="backslashreplace"))
                    target.write(b"\n")
                out = ret.GetError().strip()
                if len(out) > 0:
                    target.write(out.encode(sys.stdout.encoding, errors="backslashreplace"))
                    target.write(b"\n")

                self.debug_print(f"LLDB Command finished with status: {ret.GetStatus():#x}")

                # Only call _run_until_next_stop() if the command started the process.
                start_expected = True
                s = ret.GetStatus()
                if s == lldb.eReturnStatusFailed:
                    start_expected = False
                if s == lldb.eReturnStatusQuit:
                    start_expected = False
                if s == lldb.eReturnStatusSuccessFinishResult:
                    start_expected = False
                if s == lldb.eReturnStatusSuccessFinishNoResult:
                    start_expected = False

                # It's important to note that we can't trigger the resumed event
                # now because the process might've already started, and LLDB
                # will fail to do most of the operations that we need while the
                # process is running. Ideally, we'd have a way to trigger the
                # event right before the process is resumed, but as far as I know,
                # there is no way to do that.
                #
                # TODO/FIXME: Find a way to trigger the continued event before the process is resumed in LLDB

                if self._is_core_file:
                    # LLDB simply doesn't support continuing core file processes.
                    # If we get here, either LLDB has completely lost it, or we
                    # don't know how to handle this kind of command. Bail.
                    assert not start_expected, "LLDB seemingly continued a core file process"

                    # Because we don't have an event source, we can't directly
                    # know if the process has been killed by the user. So, we
                    # manually check against the state of the process after
                    # every command.
                    self.debug_print(
                        f"Core File: Process state after command is {self.process.state:#x}"
                    )
                    if not self.process.IsValid() or self.process.state == lldb.eStateExited:
                        self.process = None
                        self._is_core_file = False
                        self.debug_print("exited()")
                        self.eh.exited()
                        self.debug_print("Core File: Finished debugging core file")

                elif not start_expected:
                    # Even if the current process has not been resumed, LLDB might
                    # have posted process events for us to handle. Do so now, but
                    # stop right away if there is nothing for us in the listener.
                    #
                    # This lets us handle things like `detach`, which would otherwise
                    # pass as a command that does not change process state at all.
                    self._run_until_next_stop(first_timeout=0, only_if_started=True)
                else:
                    self._run_until_next_stop()

    def run_coroutine(self, coroutine: Coroutine[Any, Any, None]) -> bool:
        """
        Runs the given coroutine and allows it to control the execution of the
        process in this driver. Returns `True` if the coroutine ran to completion,
        and `False` if it was cancelled.
        """
        assert not self._is_core_file, "run_coroutine is not valid for core files"
        try:
            return self._run_coroutine(coroutine)
        except CancelledError:
            # We got cancelled somewhere else.
            return False

    @_updates_scope_counter("_in_run_coroutine")
    def _run_coroutine(self, coroutine: Coroutine[Any, Any, None]) -> bool:
        """
        This loop may be spuriously cancelled. We handle that in run_coroutine().
        """

        assert not self._is_core_file, "_run_coroutine is not valid for core files"
        assert self.has_process(), "called run_coroutine() on a driver with no process"

        self.debug_print("Coroutine: Starting")
        exceptions: list[BaseException] = []

        def queue_cancel():
            self.debug_print("Coroutine: Queueing up user cancellation exception")
            exceptions.append(UserCancelledError())

        while True:
            try:
                if len(exceptions) == 0:
                    self.debug_print("Coroutine: Resuming")
                    step = coroutine.send(None)
                else:
                    self.debug_print(f"Coroutine: Raising {type(exceptions[-1])}")
                    step = coroutine.throw(exceptions[-1])
                    # The coroutine has caught the exception. Continue running
                    # it as if nothing happened.
                    exceptions.pop()
            except StopIteration:
                # We got to the end of the coroutine. We're done.
                self.debug_print("Coroutine: Ran to completion")
                break
            except CancelledError:
                # We requested that the coroutine be cancelled, and it didn't
                # override our decision. We're done.
                self.debug_print("Coroutine: Cancelled")
                break

            # Being interrupted here would be bad for keeping the state of the
            # process consistent.
            with self._suspend_interrupts(interrupt=queue_cancel):
                if isinstance(step, YieldSingleStep):
                    self.debug_print("Coroutine: Performing ExecutionController.single_step()")
                    # Pick the currently selected thread and step it forward by one
                    # instruction.
                    #
                    # LLDB lets us step any thread that we choose, so, maybe we
                    # should consider letting the caller pick which thread they want
                    # the step to happen in?
                    thread = self.process.GetSelectedThread()
                    assert thread is not None, "Tried to single step, but no thread is selected?"

                    e = lldb.SBError()
                    thread.StepInstruction(False, e)
                    if not e.success:
                        # The step failed. Raise an error in the coroutine and give
                        # it a chance to recover gracefully before we propagate it
                        # up to the caller.
                        exceptions.append(
                            pwndbg.dbg_mod.DebuggerError(
                                f"Could not perform single step: {e.description}"
                            )
                        )
                        continue

                    status = self._run_until_next_stop()
                    if isinstance(status, _PollResultExited):
                        # The process exited. Cancel the execution controller.
                        exceptions.append(CancelledError())
                        continue

                elif isinstance(step, YieldContinue):
                    self.debug_print("Coroutine: Performing ExecutionController.cont()")
                    threads_suspended = []
                    unix_signals = self.process.GetUnixSignals()
                    suppressed_signal = None
                    if step.selected_thread:
                        thread = self.process.GetSelectedThread()
                        for t in self.process.threads:
                            if t.id == thread.id:
                                continue
                            if not t.is_suspended:
                                t.Suspend()
                                threads_suspended.append(t)

                        # If the thread stopped because of a signal (SIGILL,
                        # SIGABRT, ...), LLDB would deliver it to the program on
                        # resume, which may kill it. Hold it back for this one
                        # continue, since the code we run is not the program's.
                        if thread.GetStopReason() == lldb.eStopReasonSignal:
                            signo = thread.GetStopReasonDataAtIndex(0)
                            if not unix_signals.GetShouldSuppress(signo):
                                unix_signals.SetShouldSuppress(signo, True)
                                suppressed_signal = signo

                    # Continue the process and wait for the next stop-like event.
                    self.process.Continue()
                    status = self._run_until_next_stop()

                    if suppressed_signal is not None and unix_signals.IsValid():
                        unix_signals.SetShouldSuppress(suppressed_signal, False)

                    if threads_suspended:
                        for t in threads_suspended:
                            if t.IsValid():
                                t.Resume()

                    match status:
                        case _PollResultExited():
                            # The process exited, Cancel the execution controller.
                            exceptions.append(CancelledError())
                            continue
                        case _PollResultStopped(event):
                            pass
                        case _:
                            raise AssertionError(f"unexpected poll result {status}")

                    # Check whether this stop event is the one we expect.
                    stop: lldb.SBBreakpoint | lldb.SBWatchpoint = step.target.inner

                    if lldb.SBProcess.GetStateFromEvent(event) == lldb.eStateStopped:
                        matches = 0
                        for thread in lldb.SBProcess.GetProcessFromEvent(event).threads:
                            # We only check the stop reason, as the other methods
                            # for querying thread state (`IsStopped`, `IsSuspended`)
                            # are unreliable[1][2], and so we just assume that
                            # after a stop event, all the threads are stopped[3].
                            #
                            # [1]: https://github.com/llvm/llvm-project/issues/16196
                            # [2]: https://discourse.llvm.org/t/bug-28455-new-thread-state-not-in-sync-with-process-state/41699
                            # [3]: https://discourse.llvm.org/t/sbthread-isstopped-always-returns-false-on-linux/36944/5

                            bpwp_id = None
                            if (
                                thread.GetStopReason() == lldb.eStopReasonBreakpoint
                                and isinstance(stop, lldb.SBBreakpoint)
                                or (
                                    thread.GetStopReason() == lldb.eStopReasonWatchpoint
                                    and isinstance(stop, lldb.SBWatchpoint)
                                )
                            ):
                                bpwp_id = thread.GetStopReasonDataAtIndex(0)

                            if bpwp_id is not None and stop.GetID() == bpwp_id:
                                matches += 1

                        if matches > 0:
                            # At least one of the threads got stopped by our target.
                            # Return control back to the coroutine and await further
                            # instruction.
                            pass
                        else:
                            # Something else that we weren't expecting caused the
                            # process to stop. Request that the coroutine be
                            # cancelled.
                            exceptions.append(CancelledError())
                    else:
                        # The process might've crashed, been terminated, exited, or
                        # we might've lost connection to it for some other reason.
                        # Regardless, we should cancel the coroutine.
                        exceptions.append(CancelledError())

        # Let the caller distinguish between a coroutine that's been run to
        # completion and one that got cancelled.
        if len(exceptions) > 0:
            return not isinstance(exceptions[-1], CancelledError)
        return True

    def _prepare_listener_for(self, target: lldb.SBTarget):
        """
        Prepares the internal event listener for the given target.
        """
        self.listener = lldb.SBListener("pwndbg.dbg_mod.lldb.repl.proc.ProcessDriver")
        assert self.listener.IsValid()

        self.listener.StartListeningForEvents(
            target.broadcaster,
            lldb.SBTarget.eBroadcastBitModulesLoaded,
        )

    def _enter(self, enter: Callable[..., lldb.SBError], *args) -> LaunchResult:
        """
        Internal logic helper for launch and attach.

        Assumes `self.listener` is correctly initialized, and that after `enter`
        returns, `self.process` is correctly initialized and in a stopped state
        and `self.io` is correctly initialized.
        """
        assert not self.has_process(), "called _enter() on a driver with a live process"

        # Do the launch, proper. We always stop the target, and let the upper
        # layers deal with the user wanting the program to not stop at entry by
        # calling `cont()`.
        error = enter(*args)

        if not error.success:
            # Undo initialization or drop the connection.
            #
            # Ideally with remote targets we would at least keep the connection,
            # but LLDB is rather frail when it comes to preverving it gracefully
            # across failures, so we always drop everything.
            self.process = None
            self.listener = None

            return LaunchResultError(error, disconnected=False)

        assert self.listener.IsValid()
        assert self.process.IsValid()

        result = self._run_until_next_stop(fire_events=False)
        match result:
            case _PollResultExited():
                return LaunchResultEarlyExit()
            case _PollResultStopped():
                pass
            case _:
                raise AssertionError(f"unexpected poll result {type(result)}")

        self.eh.created()

        return LaunchResultSuccess()

    def _launch_remote(
        self,
        env: list[str],
        args: list[str],
        working_dir: str | None,
        extra_flags: int,
    ) -> lldb.SBError:
        """
        Launch a process in a remote debugserver.

        This function always uses a plain text IODriver, as there is no way to
        guarantee any other driver will work.
        """
        assert self.io is None
        self.io = IODriverPlainText()

        error = lldb.SBError()
        stdin, stdout, stderr = self.io.stdio()
        self.process.RemoteLaunch(
            args,
            env,
            stdin,
            stdout,
            stderr,
            working_dir,
            lldb.eLaunchFlagStopAtEntry | extra_flags,
            True,
            error,
        )
        return error

    def _launch_local(
        self,
        target: lldb.SBTarget,
        io: IODriver,
        env: list[str],
        args: list[str],
        working_dir: str | None,
        extra_flags: int,
    ) -> lldb.SBError:
        """
        Launch a process in the host system.
        """
        assert self.io is None
        self.io = io

        error = lldb.SBError()
        stdin, stdout, stderr = io.stdio()
        self.process = target.Launch(
            self.listener,
            args,
            env,
            stdin,
            stdout,
            stderr,
            working_dir,
            lldb.eLaunchFlagStopAtEntry | extra_flags,
            True,
            error,
        )
        return error

    def _attach_remote(self, pid: int) -> lldb.SBError:
        """
        Attach to a process in a remote debugserver.
        """
        if pid == 0:
            return lldb.SBError("PID of 0 or no PID was given")

        assert self.io is None
        self.io = IODriverPlainText()

        error = lldb.SBError()
        self.process.RemoteAttachToProcessWithID(pid, error)
        return error

    def _attach_local(self, target: lldb.SBTarget, info: lldb.SBAttachInfo) -> lldb.SBError:
        """
        Attatch to a process in the host system.
        """
        assert self.io is None
        self.io = IODriverPlainText()

        error = lldb.SBError()
        info.SetListener(self.listener)
        self.process = target.Attach(info, error)
        return error

    def launch(
        self,
        target: lldb.SBTarget,
        io: IODriver,
        env: list[str],
        args: list[str],
        working_dir: str | None,
        disable_aslr: bool,
    ) -> LaunchResult:
        """
        Launches the process and handles startup events. Always stops on first
        opportunity, and returns immediately after the process has stopped.

        Fires the created() event.
        """
        extra_flags = 0
        if disable_aslr:
            extra_flags |= lldb.eLaunchFlagDisableASLR

        if self.has_connection():
            result = self._enter(self._launch_remote, env, args, working_dir, extra_flags)
            if isinstance(result, LaunchResultError):
                result.disconnected = True
            return result
        self._prepare_listener_for(target)
        return self._enter(self._launch_local, target, io, env, args, working_dir, extra_flags)

    def launch_core_file(self, target: lldb.SBTarget, core: str) -> LaunchResult:
        """
        Launches the given core file and puts the process driver into core file
        mode.

        In core file mode, using lifetime-related functionality - continuing,
        running coroutines, etc. - is forbidden. Core file mode ends when the
        process exits.

        Fires the created() and suspended() events.
        """

        # The _enter machinery runs the event loop as part of initializing the
        # new process. We don't want that here. Processes built by LoadCore
        # don't broadcast lifetime events, and using _run_until_next_stop when
        # there's nothing to listen to is iffy at best.

        error = lldb.SBError()
        self.process = target.LoadCore(core, error)

        if not error.success:
            self.process = None
            return LaunchResultError(error, False)

        assert self.process.IsValid()
        self.debug_print("Core File: Loaded")
        self.debug_print("Core File: All events will be simulated by ProcessDriver")

        # Enter core file mode, disabling all lifetime controls in the process
        # driver, as well as the event loop. This ensures that the driver won't
        # get stuck trying to either control or handle events from a process
        # that does not support it.
        self._is_core_file = True

        # Still fire the created event as normal. Process objects based on core
        # files are created in the stopped state, and stay in it for the
        # duration of their lifetimes.
        #
        # From the point of view of the rest of pwndbg, this is no different
        # from firing the event after having run _wait_until_next_stop.
        self.debug_print("Core File: created()")
        self.eh.created()
        self.debug_print("Core File: suspended(None)")
        self.eh.suspended(None)

        return LaunchResultSuccess()

    def attach(self, target: lldb.SBTarget, info: lldb.SBAttachInfo) -> LaunchResult:
        """
        Attach to a process and handles startup events. Always stops on first
        opportunity, and returns immediately after the process has stopped.

        Fires the created() event.
        """
        if self.has_connection():
            result = self._enter(self._attach_remote, info.GetProcessID())
            if isinstance(result, LaunchResultError):
                result.disconnected = True
            return result
        self._prepare_listener_for(target)
        return self._enter(self._attach_local, target, info)

    def connect(self, target: lldb.SBTarget, io: IODriver, url: str, plugin: str) -> LaunchResult:
        """
        Connects to a remote proces with the given URL using the plugin with the
        given name. This might cause the process to launch in some implementations,
        or it might require a call to `launch()`, in implementations that
        require a further call to `SBProcess::RemoteLaunch()`.

        Fires the created() event if a process is automatically attached to
        or launched when a connection succeeds.
        """
        assert not self.has_connection(), "called connect() on a driver with an active connection"
        stdin, stdout, stderr = io.stdio()
        error = lldb.SBError()

        self._prepare_listener_for(target)

        # Connect to the given remote URL using the given remote process plugin.
        self.process = target.ConnectRemote(self.listener, url, plugin, error)

        if not error.success:
            # Undo any initialization ConnectRemote might've done.
            self.process = None
            self.listener = None
            return LaunchResultError(error, False)

        assert self.listener.IsValid()
        assert self.process.IsValid()

        assert self.io is None
        self.io = io

        # It's not guaranteed that the process is actually alive, as it might be
        # in the Connected state, which indicates that the connection was
        # successful, but that we still need to launch it manually in the remote
        # target.
        while True:
            result = self._run_until_next_stop(
                with_io=False, fire_events=False, only_if_started=True
            )
            match result:
                case _PollResultStopped():
                    # The process has started. We can fire off the created event
                    # just fine.
                    self.eh.created()
                    return LaunchResultSuccess()
                case _PollResultExited():
                    # The process quit before we could do anything.
                    return LaunchResultEarlyExit()
                case _PollResultTimedOut(last_event):
                    # Timed out.
                    if (
                        last_event is not None
                        and lldb.SBProcess.GetStateFromEvent(last_event) == lldb.eStateConnected
                    ):
                        # This indicates that on this implementation, connecting isn't
                        # enough to have the process launch or attach, and that we have
                        # to do that manually.
                        return LaunchResultConnected()
                case _:
                    raise AssertionError(f"unexpected poll result {type(result)}")
