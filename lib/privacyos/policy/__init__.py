"""Network policy: what may leave this computer, expressed as data.

model.py     the validated policy object (mode, approved subnets, grants, tunnel)
ruleset.py   the nftables script a policy stands for
firewall.py  loading, verifying and removing that script in the kernel

Nothing in this package talks to D-Bus or the desktop.
"""
