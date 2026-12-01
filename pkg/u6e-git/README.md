# u6e-git

A small library that runs the `git` command the way the controller's RF planner needs it: from an argument list, over SSH with a key and known_hosts of its own, bounded in time. It exists so that a stalled remote can never hold the controller, and so that a failure says why.

## What it does

- **No shell.** `git` is run from its arguments, never through a shell.
- **Its own SSH identity.** A remote uses the clone's own key and known_hosts, both or neither. Both must be plain absolute paths (letters, digits and `/._-`), and the key must be readable by its owner alone (`check_key`).
- **Bounded in time.** Each run has a time bound; past it, the whole process group is killed, so a stalled connection never holds the caller for good.
- **A useful error.** A failure keeps its cause: ssh's warnings (a key others may read, a host key that does not match) as well as git's last word (`cause`).

## Where it is used

The controller's RF planner (`pkg/u6e-controller/src/rf/git.rs`) uses it to fetch the site repository, commit an applied plan as `wifi-controller` and push it, never forced, each git command bounded to 120 s and at most 3 attempts when the branch moved. See [u6e-controller](../u6e-controller/README.md#rf-planner).

## Interface

| Item | Purpose |
|---|---|
| `Remote` | The SSH key and known_hosts of a clone; `check` validates them |
| `Git` | A runner with its bound; `run` returns the output, `ok` returns stdout or an error |
| `Output` | A run's status, stdout and stderr |
| `plain_path`, `check_key` | Path and key-permission checks |
| `cause` | The meaningful lines of a failure's stderr |
