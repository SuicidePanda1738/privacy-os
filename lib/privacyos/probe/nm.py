"""NetworkManager client for synchronous (non-GUI) callers."""

from __future__ import annotations


def sync_client():
    """An NM.Client usable from any thread, or None if NetworkManager is absent.

    libnm attaches the client to the calling thread's default main context.
    Outside the main thread that context cannot be acquired, so a private one
    is installed for the duration of the initial read. The returned client is
    a snapshot: its signals are not dispatched.
    """
    try:
        import gi
        gi.require_version("NM", "1.0")
        from gi.repository import GLib, NM
    except (ImportError, ValueError):
        return None
    context = GLib.MainContext.new()
    context.push_thread_default()
    try:
        return NM.Client.new(None)
    except GLib.Error:
        return None
    finally:
        context.pop_thread_default()
