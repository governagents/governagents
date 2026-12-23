# A coding agent inside OpenShell, with the Govern Agents hook

[OpenShell](https://github.com/NVIDIA/OpenShell) runs a whole coding agent in a closed container. It sees only the copy of
the project you give it, and reaches only the sites you name. The hook inside still checks every command.

| File | What it is |
| --- | --- |
| `Dockerfile` | The image: Claude Code, the `governagents` command, git, Python and a `make` that works inside |
| `policy.yaml` | What it may reach: the model (the agent only), Govern Agents (our program only), and the public package registries and GitHub |

You need Linux, Docker 28 or later, and OpenShell with its Docker driver. We ran it with OpenShell 0.1.12.

```bash
docker build -t governagents-openshell --target agent infra/openshell
```

```bash
openshell sandbox create --name work --from governagents-openshell --policy infra/openshell/policy.yaml --detach -- sleep infinity
```

```bash
openshell sandbox upload work ./my-project /sandbox
```

```bash
openshell sandbox exec -n work -- governagents init --local --non-interactive
```

`upload` leaves out what `.gitignore` names, such as a secrets file, and the `.git` folder. Add `--no-git-ignore` to take the
history along, and with it every ignored file. Or clone the repository inside.

Then start `claude` in `/sandbox/my-project`. Bring the work back with `openshell sandbox download`, and look at the change
before you keep it. `openshell sandbox delete work` removes the copy and everything in it.

Another model provider, or your own gateway: change the `model` part of `policy.yaml`. Another coding agent: install it in
the image and name its folder there.
