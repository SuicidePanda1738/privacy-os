"""Privacy OS shared library.

Imported by the control application, the command-line tools and (later) the
privileged backend. Nothing in this package requires root, and importing it
never touches the network.
"""

__version__ = "0.4.0-alpha.19"
