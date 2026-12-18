"""Read-only system detection.

Every function in this package only reads: sysfs, procfs, D-Bus properties and
the stdout of query commands. Nothing here changes system state, triggers a
Wi-Fi scan or sends a packet.
"""
