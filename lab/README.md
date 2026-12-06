# AuthLoom lab

Two small computers that run only on your machine. `target` is an SSH server. It writes login events to `/var/log/auth.log`. `attacker` is a second computer with an SSH client. They can talk to each other. They cannot reach the internet.

Both computers use Debian 12.15. That version's SSH server writes `sshd` in the log line, which is the shape AuthLoom already knows how to read.

## Prerequisite

Docker Desktop is running.

## Start

From this folder (`lab/`):

```bash
cp .env.example .env
docker compose up -d --build
```

`.env` holds the lab username and password. It stays on your computer and is not committed. The example user is `labuser` and the example password is `lab-password-not-real`.

## Open a shell on the attacker

```bash
docker compose exec attacker bash
```

You are now inside the attacker computer. `exit` brings you back to your Mac.

## Try a good login and a bad login

The SSH server's name on the lab network is `target`. From the attacker shell:

```bash
ssh -o StrictHostKeyChecking=accept-new labuser@target
```

The first time, this saves target's identity key so a later connection can check it is still the same lab machine. If you rebuild target, that key changes. SSH may then say the host key changed. Inside the attacker, run `ssh-keygen -R target` and connect again. Type the password from `.env`. A second prompt means the password was wrong; try again. When you see a shell prompt on target, the login worked. Type `exit` to leave it.

Run the same `ssh` command again and type a wrong password. That is the bad login. If you changed `LAB_USER` in `.env`, use that name instead of `labuser`.

Type `exit` again to leave the attacker shell.

## View the log

Back on your Mac, from `lab/`:

```bash
docker compose exec target tail -n 20 /var/log/auth.log
```

A good login contains `Accepted password`. A bad login contains `Failed password`.

## Copy the log out

```bash
docker compose cp target:/var/log/auth.log ./auth.log
```

This writes `auth.log` in the `lab/` folder. That copy is gitignored.

## Stop and wipe

```bash
docker compose down -v
```

This stops both computers and removes the lab network.

## Safety

- The lab network is internal. The two computers can reach each other by name and have no path to the internet or to any other machine.
- The username and password are fake. Do not reuse a real password.
- Never point the attacker at any machine outside this lab. It exists only to talk to `target`.
