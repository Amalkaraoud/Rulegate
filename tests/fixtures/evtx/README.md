# EVTX test fixture

`e2m-lsassy-comsvcs.evtx` (69,632 bytes, 14 records, one Sysmon EID 10 on LSASS) is the
file `TA0006-Credential Access/T1003-Credential dumping/ID1-LSASS dump with LSASSY (SYSMON).evtx`
from EVTX-to-MITRE-Attack by Michel de Crevoisier, commit
474856008f037ccd42753f02a631b42690195829, released under CC0 1.0 Universal.

SHA-256: 29a1c8656a78c0172317b9d58e3c037dd9c5d8b823e2495140b7771cf1cc384b

It is a dev scenario (datasets/attack/dev_evtx_to_mitre.yaml), so keeping it in the tests
does not expose held-out data. It is an event log, read as data only.
