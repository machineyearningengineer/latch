# Home: one machine holds the logins

Agents on any of your machines can use the logins and API keys that one machine holds. That machine is home. The others reach it over SSH and store no login or key.

## Set it up

On the machine that holds the logins:

```sh
latch up --setup        # the service, and a phone that approves
latch gate --enroll     # or Touch ID, on a Mac
latch home              # prints the line for the other machine's SSH key
```

Enroll a phone or Touch ID before you let another machine in. See [who can approve](#who-can-approve).

On each other machine, make an SSH key for its agents, if it has none they can use, and print the public half:

```sh
ssh-keygen -t ed25519 -N '' -f ~/.ssh/latch-home
cat ~/.ssh/latch-home.pub
```

An agent can't type a passphrase, so the key has none. That is why it should be able to do only one thing: in `~/.ssh/authorized_keys` on home, put the public half on one line after what `latch home` printed there. Never copy the other file. Then name the key in `~/.ssh/config` on this machine:

```
Host box
  User me
  IdentityFile ~/.ssh/latch-home
  IdentitiesOnly yes
```

and tell latch:

```sh
latch home me@box
```

This connects once as you, where SSH may ask you to accept the host key, and once as an agent would, with no one to ask. Then restart the agents that are running. Their settings stay the same: `latch mcp serve`, `latch mcp list` and `latch mcp call` now use home, and [what runs on this machine](#what-runs-on-this-machine) beside it.

- Only MCP works this way. `latch run` uses only keys stored on the machine it runs on. Away from home it stops and names home, unless you use `--hub` or `--grant-file`.
- `latch login`, `latch add`, `latch import`, `latch receive` and `latch restore` stop too, as they would store a login or key away from home. So does `latch mcp export`, which lists the routes of the machine it runs on. Run them at home.
- `--profile`, folder scopes and a repository's `latch.toml` are read on the machine the agent runs on. A route's own rules, such as `gate_tools` and `blocked_tools`, are enforced where the route runs.
- If home can't be used, a call fails and names it: at once if home refuses the connection, after about 15 seconds if it goes silent, and after at most 30 if its daemon hangs. Nothing on this machine answers instead: only its own routes go on. A call that was sent before that is reported as an unknown outcome, because it may have run. A call that runs long or waits for an approval keeps its usual limits.
- `latch home off` makes this machine its own home again. On a home that others use, it also ends their connections. Remove their keys from `~/.ssh/authorized_keys` too, or they connect again.

## What runs on this machine

A server that runs on this machine and needs nothing latch stores stays this machine's own: a `stdio` route, or an `http` route to `127.0.0.1` or `localhost`, without a login, a key or cloud credentials. Agents here use it together with home's, in the same session, also while home is down. This follows from the route, and there is no setting for it. One that gets a login or key is no longer local. Nor is one that went to home with its key, also after it is removed there. `latch home`, `latch doctor` and `latch mcp list` say which routes are local.

- This machine's rules, folder scopes, approvals and records hold for them. Agents on other machines can't use them.
- If home has a route of the same name, home's is used, also while home is down, and latch says so. To use both, rename one. latch keeps the names home last said in `home-routes.json`. Until home has said them once, no local route is used.
- If home's daemon hangs, local routes wait for it for 3 seconds at most, and then go by the saved names. Calls to home's tools wait as long as before.
- A local route added while an agent runs is used at once if this machine's daemon runs, or if the agent had a local route already. Otherwise, restart the agent.
- A local server that asks for a login can't be used: only home keeps logins.
- A script (`eval`) runs on one machine: on this one if it names a tool of a local route, as `<route>__<tool>`, and else at home. One that names tools of both is refused, and nothing runs. If a script uses `latch.search`, its result says which machine was searched and how to search the other.

## Move home

```sh
latch home move me@new --dry-run
latch home move me@new
latch home move here
```

Run it on one of the two machines: on home, with the new machine's SSH destination, or as `here` on the machine that becomes home, once it uses the old one (`latch home me@box`). `here` is also how you move back. A third machine can't run it, because it could read every login on the way. The SSH login must have a shell on the other machine, so the limited key above is not enough.

A Mac keeps latch's master key in its login Keychain, which can be locked for an SSH login. If the other machine is a Mac and the move says that the Keychain can't be opened, run the move on that Mac instead, in its own terminal. If both are Macs, run `security unlock-keychain` in an SSH login to the other one first, and try again.

1. Nothing starts while a route does not work at home, a login is held by another move, the new machine has a credential or other settings of its own for a route, or nobody can approve there. Each is named, with what to do. `--without mail` leaves a route behind, where agents can no longer use it. `--replace` replaces the credentials and settings the new machine has now: a route's rules, such as `gate_tools`, and a profile, folder scope or preset of the same name. `--no-approver` moves without an enrolled phone or Touch ID.
2. The routes, their rules and the API keys are copied. Each MCP server without a login must list its tools there. Routes that [run on the old home alone](#what-runs-on-this-machine) are not copied or checked. They stay as they are, for its own agents, and the command names them.
3. The logins move. Each is held on the old home, taken once by the new one, and deleted on the old home only when the new one confirms.
4. Each login must list its tools on the new home, asked afresh. No tool is run.
5. The new home takes over. The old one deletes the API keys that moved, and its agents use the new home.

If a check fails, every login goes back, the copied keys are deleted, and home stays where it is. If a login could not go back, for example because someone signed in on the old home meanwhile, the message says where each one is and what to do about it. The copied routes stay on the new machine, without a credential.

If the connection breaks, the message says where home and each login are. Both machines keep a record of the move, and the same command goes on from it. Until then no other move can start on either, and a login whose move was not confirmed can't be used. If the other machine is gone for good, `latch home off` ends the move here, and [`latch custody`](COMMANDS.md) settles the logins that are held. `latch home off` also names the API keys that may be on both machines then.

Nothing is overwritten on the way. A login or key that someone stores on either machine during a move stays there, and so does a rule that someone changes on the new one: the move is turned back.

Once home has moved, running the command again changes nothing. Only a login or key that stayed behind still moves, with its route.

Afterwards, restart agents that were running on the old home. They are refused, and not answered, until you do. If you moved with `here`, the old home knows that home moved, but not how to reach it: run `latch home <user@host>` there, and on each other machine that used it.

What a check does not prove:

- An API key for a plain HTTP API is copied and not tried. The list says so.
- A login whose access token is still valid is not renewed, so a dead refresh token shows only later.

What stays on the old machine: the enrolled key that approves, paired phones, browser grants, trusted repositories, spending records, logs, pairings with a Hub, and routes that get cloud credentials from this machine's own issuer (`[oidc_exchange]`). Its local routes stay and go on working there. The settings of the other routes stay in its `config.toml` too, unused.

### If home dies without warning

Logins can't be recovered from a machine that is gone. API keys and routes come back from a `latch backup` file: on a machine that used that home, run `latch home off` before `latch restore`. OAuth logins need signing in again, as a backup never has them.

## Who can approve

An agent on another machine may have an ordinary SSH key to home, and home can't see that machine's processes. So latch does not ask where a call came from. From the first connection of another machine until `latch home off`, every approval at home, also for a call made on home itself, needs a signature from the enrolled phone passkey or Touch ID. With neither enrolled, a call that needs approval is refused at once, with the command that enrolls.

An SSH key that can open a shell at home is still a key to everything there. As your user, whoever has it can:

- read latch's files and use, copy or move every login;
- call any upstream with them, past every gate;
- delete the enrollment, `home.json` or `home-shared`, or enroll a key of their own if none is enrolled.

No approval can protect against that. Give other machines a key that can do one thing. `latch home` prints the line for `~/.ssh/authorized_keys`:

```
restrict,command="/usr/local/bin/latch home serve" ssh-ed25519 AAAA... laptop
```

With this key, `ssh` can do what an agent needs for MCP: list routes, tools and events, search, call a tool, run a script, and follow the task of a call. It can't read logs or what servers write to stderr, see what other agents do, approve, change a setting or move a login. It opens no shell and forwards nothing.

Safer still, give latch a Linux account of its own, which nobody logs in to and no agent runs as:

```sh
sudo useradd --create-home --shell /bin/sh latch
sudo loginctl enable-linger latch
sudo -iu latch latch up --setup
sudo -iu latch latch home
```

Put the restricted line in that account's `authorized_keys`, and use `latch@box` as the destination. A shell of your own on the machine then does not reach the logins, unless it can become root. To move home, run the command in that account, or add a key with a shell for the move and remove it afterwards.

latch always checks the host key. An agent's connection never accepts a new or changed one, and latch stops if the destination is a different machine than before. It forwards no SSH agent, and passes no secret in a command line or the environment.
