# Goals

What success is for kit now. A person sets the goals. An agent weighs an idea against them and does
not change them; a pull request that does is the owner's to decide.

Set by the owner, December 2026. To be reached by **31 January 2027**.

| Goal | Reached when | How it is measured |
|---|---|---|
| kit is not in the way | Fewer than 1 of 100 commands an agent runs is stopped without need | The refusals in kit's audit log in the trial's projects, against the commands in the agents' session logs. A person judges whether a stop was needed. |
| It works on every platform it ships to | The Linux, Windows and macOS checks are green | `.github/workflows/ci.yml`, `windows.yml` and `macos.yml`. The macOS job runs only the tests it lists; what it does not run is not proven. |
| It holds outside its own repository | Three of the owner's other projects have run kit for a month | The trial that started in December 2026, on macOS |

A needless stop is never fixed by letting a harmful command through. When the two pull apart, the gate
stays closed and the case goes to the owner.

## Steps on the way

| By | Step | Done when |
|---|---|---|
| 3 January 2027 | The trial's projects run kit | Three of the owner's other projects have it installed, and its gates have judged real work in each |
| 10 January 2027 | The first week is counted | The needless stops and the commands run are known for each project, so there is a share to improve |
| 31 January 2027 | kit is not in the way | The share is below 1 of 100 in each project over the last week |

A missed date is said out loud, with the reason. The owner then moves the date or drops the step; an agent
does neither.

**What this does not show:** that a new person can install and understand kit, or that it works in daily use
on Windows, which only the automatic checks cover. Outside projects are taken up again after the trial.

## What kit protects

Ask who is really harmed if the protection fails, not only how sensitive the information is.

| kit protects | The question |
|---|---|
| Control | Who can act as you, move money, or change production? |
| Integrity | Is the data still true? A record changed without anyone noticing can be worse than a leaked one. |
| Continuity | Can you keep working, and recover, when something breaks? That includes when kit itself is gone. |
| People | Some things cannot be changed after a leak: health data, a protected identity, a private conversation. |

A new gate or check names the one it protects. If it protects none of them, do not build it.

## Until the trial ends

- Fix what the trial's projects hit.
- Fix real errors and security holes, each with a test that fails first.
- A new idea waits. Write it down; do not build it.

The trial ends on 31 January 2027 unless the owner says otherwise. The owner may make an exception.

## What guides a decision

- [`docs/adr`](docs/adr): the decisions already made. `kit adr check` holds the ones that code can hold.
- [ADR-0014](docs/adr/0014-each-area-has-a-decision-owner.md): who decides what.
- [`docs/plans/2026-11-21-direction.md`](docs/plans/2026-11-21-direction.md): the earlier proposed order of
  work. Where it and this page differ, this page holds.
