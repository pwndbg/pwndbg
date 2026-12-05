from __future__ import annotations

from os import environ
from typing import Any

import gdb

import pwndbg
import pwndbg.aglib.proc
import pwndbg.commands
import pwndbg.commands.context
import pwndbg.dbg_mod
import pwndbg.decorators
import pwndbg.gdblib.events
import pwndbg.gdblib.functions
import pwndbg.profiling
from pwndbg.color import disable_colors
from pwndbg.color import message
from pwndbg.dbg_mod import EventType
from pwndbg.lib.tips import color_tip
from pwndbg.lib.tips import get_tip_of_the_day
from pwndbginit import is_reloading
from pwndbginit import set_reloading_status

# noinspection PyPackageRequirements
show_tip = pwndbg.config.add_param(
    "show-tips", True, "whether to display the tip of the day on startup"
)

cur: tuple[gdb.Inferior, gdb.InferiorThread] | None = None


def initial_hook(*a: Any) -> None:
    if show_tip and not pwndbg.decorators.first_prompt and not is_reloading():
        colored_tip = color_tip(get_tip_of_the_day(pwndbg.dbg_mod.DebuggerType.GDB.value))
        print(
            message.prompt("------- tip of the day")
            + message.system(" (disable with {})".format(message.notice("set show-tips off")))
            + message.prompt(" -------")
        )
        print(colored_tip)
    pwndbg.decorators.first_prompt = True

    prompt_hook(*a)

    if environ.get("PWNDBG_PROFILE") == "1":
        pwndbg.profiling.profiler.stop("pwndbg-first-prompt.pstats")

    gdb.prompt_hook = prompt_hook


context_shown = False
last_alive_state = False


def show_hint() -> None:
    hint_lines = (
        (
            f"loaded {len(pwndbg.commands.commands)} pwndbg commands."
            f" Type {message.notice('pwndbg [filter]')} for a list."
        ),
        (
            f"created {len(pwndbg.gdblib.functions.functions)} GDB functions (can be used"
            f" with print/break). Type {message.notice('help function')} to see them."
        ),
    )

    for line in hint_lines:
        print(message.prompt("pwndbg: ") + message.system(line))


def thread_is_stopped() -> bool:
    """
    This detects whether selected thread is stopped.
    It is not stopped in situations when gdb is executing commands
    that are attached to a breakpoint by `command` command.

    For more info see issue #229 ( https://github.com/pwndbg/pwndbg/issues/299 )
    :return: Whether gdb executes commands attached to bp with `command` command.
    """
    t = gdb.selected_thread()
    if not t:
        return False
    return t.is_stopped()


def prompt_hook(*a: Any) -> None:
    if is_reloading():
        return
    global cur, context_shown, last_alive_state

    new = (gdb.selected_inferior(), gdb.selected_thread())

    if cur != new:
        pwndbg.gdblib.events.after_reload(fire_start=cur is None)
        cur = new

    if not context_shown and pwndbg.aglib.proc.alive() and thread_is_stopped():
        pwndbg.commands.context.selected_history_index = None
        pwndbg.commands.context.context()
        context_shown = True

    # set prompt again when alive state changes
    if last_alive_state != pwndbg.aglib.proc.alive():
        last_alive_state = pwndbg.aglib.proc.alive()
        set_prompt()


@pwndbg.dbg.event_handler(EventType.CONTINUE)
def reset_context_shown(*a: Any) -> None:
    global context_shown
    if not is_reloading():
        context_shown = False
    else:
        # reloading triggers a CONTINUE event which we do not want the context shown
        # next CONTINUE event behaves normally
        set_reloading_status(False)


inferior_call_depth = 0
context_shown_before_call = False
stops_before_call = 0


def on_inferior_call(event: Any) -> None:
    global inferior_call_depth, context_shown_before_call, stops_before_call, context_shown

    if isinstance(event, gdb.InferiorCallPreEvent):
        if inferior_call_depth == 0:
            context_shown_before_call = context_shown
            stops_before_call = pwndbg.dbg_mod.number_of_stops_since_birth
        inferior_call_depth += 1
        return

    if not isinstance(event, gdb.InferiorCallPostEvent) or inferior_call_depth == 0:
        return

    inferior_call_depth -= 1
    if inferior_call_depth == 0 and stops_before_call == pwndbg.dbg_mod.number_of_stops_since_birth:
        context_shown = context_shown_before_call


if hasattr(gdb.events, "inferior_call"):
    gdb.events.inferior_call.connect(on_inferior_call)


@pwndbg.config.trigger(message.config_prompt_color, disable_colors)
def set_prompt() -> None:
    prompt = "pwndbg> "

    if not disable_colors:
        if pwndbg.aglib.proc.alive():
            prompt = message.readline_escape(message.alive_prompt, prompt)
        else:
            prompt = message.readline_escape(message.prompt, prompt)

    gdb.execute(f"set prompt {prompt}")


gdb.prompt_hook = initial_hook
