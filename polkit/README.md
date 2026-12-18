# polkit/

`org.privacyos.netpolicy.policy`: the polkit actions of the network policy
service, installed by `sudo ./install.sh --network` to
`/usr/share/polkit-1/actions/`. Each call of the service maps to one action
(`backend/privacyos_netpolicyd/authz.py`); the defaults are in the file and
are explained in `SECURITY_MODEL.md` ("Privilege separation").
