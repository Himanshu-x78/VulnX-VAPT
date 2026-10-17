# =====================================================================
# VULNX-VAPT
# Module: Exit
# Purpose: Safe, clean shutdown with a session summary.
# =====================================================================

import os
import sys
import time
import logging

from dataclasses import dataclass, field
from datetime import datetime, timezone

MODULE_NAME = "Exit"


@dataclass
class SessionState:
    """
    Shared session data. Create one in main.py and update it as
    each module runs.
    """

    target: str = None
    started_at: float = field(default_factory=time.time)
    modules_run: list = field(default_factory=list)
    results: dict = field(default_factory=dict)
    report_path: str = None
    dirty: bool = False  # new data collected since the last report
    temp_files: list = field(default_factory=list)

    def mark_run(self, module_name, result=None, new_data=True):
        """Record that a module ran. new_data=False for derived steps."""

        if module_name not in self.modules_run:
            self.modules_run.append(module_name)

        if result is not None:
            self.results[module_name] = result

        if new_data:
            self.dirty = True

    def mark_report(self, path):
        """Record that a report was generated (all data is now saved)."""

        if "Report Generation" not in self.modules_run:
            self.modules_run.append("Report Generation")

        self.report_path = path
        self.dirty = False

    @property
    def has_unsaved_results(self):
        return self.dirty


def _ask_yes_no(question, default=False):
    suffix = " [Y/n]: " if default else " [y/N]: "

    try:
        answer = input(question + suffix).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return default

    if not answer:
        return default

    return answer in ("y", "yes")


def _cleanup(session):
    """Delete temp files, flush logs. Never raises."""

    removed = 0

    for path in session.temp_files:
        try:
            if os.path.exists(path):
                os.remove(path)
                removed += 1
        except OSError:
            pass

    logging.shutdown()

    # Do not keep target data in memory after exit.
    session.results.clear()

    return removed


def _print_summary(session, temp_removed):
    elapsed = int(time.time() - session.started_at)
    minutes, seconds = divmod(elapsed, 60)

    print()
    print("=" * 60)
    print(" VULNX-VAPT | SESSION SUMMARY")
    print("=" * 60)
    print(f" Ended at (UTC) : {datetime.now(timezone.utc).isoformat(timespec='seconds')}")
    print(f" Target         : {session.target or 'None selected'}")
    print(f" Duration       : {minutes}m {seconds}s")
    print(f" Modules run    : {', '.join(session.modules_run) or 'None'}")
    print(f" Report         : {session.report_path or 'Not generated'}")
    print(f" Temp files     : {temp_removed} removed")
    print("=" * 60)
    print(" Use this tool only on systems you are authorized to test.")
    print()


def run_exit(session, force=False):
    """
    Exit flow. Returns False if the user cancels (stay in the menu),
    otherwise cleans up, prints a summary and exits the program.
    """

    if not force:
        if session.has_unsaved_results:
            print()
            print("[!] Results exist but no report has been generated.")

            if not _ask_yes_no("Exit without generating a report?"):
                return False

        elif not _ask_yes_no("Are you sure you want to exit?", default=True):
            return False

    removed = _cleanup(session)
    _print_summary(session, removed)

    sys.exit(0)


def install_interrupt_handler(session):
    """
    Wrap the main loop so Ctrl+C ends cleanly instead of a traceback.

    Usage in main.py:
        session = SessionState()
        install_interrupt_handler(session)(main_menu_loop, session)
    """

    def runner(func, *args, **kwargs):
        try:
            return func(*args, **kwargs)
        except KeyboardInterrupt:
            print("\n[!] Interrupted by user.")
            _cleanup(session)
            _print_summary(session, 0)
            sys.exit(130)

    return runner