# Mirgate

AI-designed decoy computers that catch AI attackers, for small Windows offices.

Entry for the Huawei ICT Competition 2026-2027 (Innovation), Team Prometheans, SUTech.

## Status

Early prototype. `mirgate_core.py` runs the core logic on made-up data. It does not call a language model, start any Windows machine, or touch a network yet.

This first prototype was written with help from an AI assistant (Claude). We plan to use CodeArts Agent for the rest of the code, and we will review and test what it writes.

## How Mirgate works

1. **Design:** an AI writes decoys from a short company profile.
2. **Check:** a second AI sees each computer as an attacker's tools would, and tries to spot the decoys.
3. **Rebuild:** spotted decoys are redesigned, and the check runs again.
4. **Catch:** a login attempt on a decoy (successful or not), or an opened decoy file, cuts the attacker off. A scan is only logged.

## What is in the file

| Part | What it does |
|---|---|
| `validate` | Rejects a design with missing parts, a computer name Windows doesn't allow, names already in use or used twice, nothing for an attacker to gain, or a place the attacker won't look |
| `attacker_view` | Turns a design into the text an attacker's tools would return |
| `Checker` | A small MindSpore model that scores that text from 0 (real) to 1 (decoy) |
| `design_loop` | Validates every design, sends weak decoys back to be redesigned for up to five rounds, and drops any that still fail |
| `accuracy` | Final test with a second checker that the design loop never used |
| `handle` | The trap rule. It is fixed and uses no AI |

## Run it

Use Python 3.10, 3.11 or 3.12. Tested on 3.11.

```
pip install -r requirements.txt
python mirgate_core.py
```

It should end with `All tests passed`. That shows the parts run together. It is not an accuracy result.

## Not included

The AI attack agents used for testing are not part of this repository. All testing is done in the team's own isolated lab.
