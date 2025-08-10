# Privilege Escalation Lab (SAFE)

A sandboxed environment for practicing **Linux privilege escalation reconnaissance** with the [`pe-helper-ctf.sh`](./pe-helper-ctf.sh) script.
The lab is designed for **CTF-style** challenges — it provides a non-root `ctf` user and intentionally vulnerable sudo configurations for educational purposes.

---

## Features

* **Non-root** default user (`ctf`)
* Preloaded `sudo` rules for privilege escalation practice
* Preinstalled utilities (`bash`, `python3`, `perl`, `tar`, `find`, etc.)
* **`pe-helper-ctf.sh`** for safe analysis — no real exploitation, just recon
* Optional **AppArmor profile** for limiting access to the flag

---

## Requirements

* Docker & Docker Compose
* Linux host with cgroups (AppArmor optional)
* Internet for the first build (package installation)

---

## Quick Start

```bash
./deploy.sh
```

This will:

1. Check if AppArmor is available and load the profile (if enabled).
2. Launch the `pe-lab` container as user `ctf`.
3. Mount `/test` inside the container with the helper script.

---

## Accessing the Lab

### As `ctf` (default)

```bash
docker compose exec pe-lab bash -l
```

### As `root` (no protections)

This lab does **not** block `docker compose exec -u 0 pe-lab bash -l`.
If you run this command, you **bypass** the whole escalation scenario.

```bash
docker compose exec -u 0 pe-lab bash -l
```

---

## Inside the Lab

Run the helper script:

```bash
bash /test/pe-helper-ctf.sh
```

Example workflow:

1. **Scan** (`sudo -l`)
2. **Analyze vectors**
3. **Benign proof** (write root-owned file)
4. **Check GTFOBins links** for escalation study

---

## Disclaimer

This lab is **for educational use only**.
Do not run in production or on shared infrastructure.

# Author
w01f (Aung Myat Thu)