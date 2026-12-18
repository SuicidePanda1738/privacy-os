"""Privacy OS network policy service (org.privacyos.NetPolicy1).

service.py   the D-Bus object: authorise, validate, hand over to the engine
authz.py     who may call what (polkit on the system bus)
ports.py     the engine's hands: links, radios, application scopes, rollback timer
__main__.py  production entry point (root, system bus)

The decisions live in privacyos.policy.engine; this package only connects
them to the bus and to the machine.
"""
