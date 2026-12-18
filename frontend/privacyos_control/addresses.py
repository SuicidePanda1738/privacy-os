"""Logic behind the controls for MAC address randomisation (no toolkit here).

What the page offers follows what the service would do: a control is usable
exactly when its request would be carried out, and otherwise says why not.
"""

from __future__ import annotations

from privacyos import macpolicy, status as statuslib

# The selector's entries, in the order of the modes; the words are the command line's.
CHOICES = tuple((mode, macpolicy.POLICY_TEXT[mode][0].upper() + macpolicy.POLICY_TEXT[mode][1:])
                for mode in macpolicy.MODES)
_KIND = {"wifi": "Wi-Fi", "ethernet": "Ethernet"}
_EDITED = (f"The policy file ({macpolicy.DROPIN}) was changed by hand or cannot be read. "
           "Move settings of your own to another file there and remove this one.")


def policy(status: dict | None) -> tuple[str, str, bool] | None:
    """(wifi, ethernet, scan) as the service reports its policy; None where it is not known —
    no service, one that does not manage this, or a file that is not as it writes it."""
    if not statuslib.has_capability(status, "mac") or status.get("mac_randomization") == "unknown":
        return None
    wifi, ethernet, scan = status.get("mac_wifi"), status.get("mac_ethernet"), status.get("mac_scan")
    if wifi not in macpolicy.MODES or ethernet not in macpolicy.MODES or not isinstance(scan, bool):
        return None
    return wifi, ethernet, scan


def available(status: dict | None, profile: str | None, selected, chosen) -> dict[str, tuple[bool, str]]:
    """Whether "apply" and "regenerate" make sense now, each with the reason if not.

    selected: the table's selected line (privacyos.probe.mac.MacStatus) or None.
    chosen: (wifi, ethernet, scan) as the selectors stand, or None.
    """
    missing = statuslib.unavailable_reason(status, profile, "mac")
    if missing:
        return {"apply": (False, missing), "regenerate": (False, missing)}
    current = policy(status)
    if current is None:
        return {"apply": (False, _EDITED), "regenerate": (False, _EDITED)}

    if chosen is None or tuple(chosen) == current:
        apply = (False, "This is already the policy.")
    else:
        apply = (True, "")

    if selected is None:
        regenerate = (False, "Select an interface.")
    elif selected.kind not in _KIND:
        regenerate = (False, "Only Wi-Fi and Ethernet adapters have an address that is randomised.")
    elif selected.mode_source == "not managed":
        regenerate = (False, f"{selected.interface} is not managed by NetworkManager (as an adapter "
                             "in monitor mode is not): it is left alone.")
    elif current[0 if selected.kind == "wifi" else 1] == "off":
        regenerate = (False, f"MAC randomisation is off for {_KIND[selected.kind]}: choose a policy for it first.")
    elif selected.mode_source == "connection":
        regenerate = (False, "Its saved connection sets its own address; the policy does not decide it.")
    elif status.get("mode") == "silent":
        regenerate = (False, "Radio Silence keeps every interface down; it gets its address when it connects.")
    else:
        regenerate = (True, "")
    return {"apply": apply, "regenerate": regenerate}


def question(selected) -> tuple[str, str]:
    """Heading and text of what is asked before an interface is given a new address."""
    return (f"Give {selected.interface} a new address?",
            "If it is connected it is disconnected and connected again — unless only you can "
            "connect it (its password is kept by your session): then you are told to do that "
            "yourself. Whatever is open over it is interrupted, and a network that knows this "
            "computer by its address treats it as a new device.")


def said(ok: bool, result) -> tuple[str, str | None]:
    """(text, severity) for the line under the controls, from the service's answer."""
    if not ok:
        return f"Not done: {result}", "warning"
    notes = result[0] if isinstance(result, (tuple, list)) and result else []
    if not isinstance(notes, (tuple, list)):
        notes = []
    return " ".join(str(note) for note in notes if isinstance(note, str)), None
