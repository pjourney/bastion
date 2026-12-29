# Examples

Copy-paste sessions for the workflows people repeat. Each one assumes `bastion` is on your `PATH`. The [user guide](guide.md) explains every flag these commands use. The [FAQ](faq.md) answers the questions that usually come up halfway through.

Use a throwaway directory while you learn, so these examples stay out of your real cases:

```bash
mkdir -p /tmp/bastion-learn
alias bastion-learn='bastion --data-dir /tmp/bastion-learn --config /tmp/bastion-learn/config.toml'
```

Drop the alias when you want the platform data directory again. `bastion-learn config` prints the paths this alias will use.

## Import the demo case (no network)

The bundled archive is a documentation-range fixture with Graph, a resolved identity, playbook output, and cited findings. Walkthrough: [`examples/demo-case/README.md`](../examples/demo-case/README.md).

```bash
bastion-learn import ../examples/demo-case
bastion-learn open "Example Corp"
```

Inside the workbench: `g` Graph, `s` Search Around two hops, `Enter` to focus a node (palette **Object View** for the typed reading), `3` Evidence (cited findings), `t` time lens (playbook timeline). From the clone root the import path is `examples/demo-case`.

## Bastion Showcase (full UI surface)

For the embedded SPA, import the additive [`examples/bastion-showcase/`](../examples/bastion-showcase/) archive. It seeds geo arcs, multi-hop link-prediction leads, ACH hypotheses, two DNS snapshots, a passive watch, and a pending HITL proposal — still documentation-range only.

```bash
bastion-learn import ../examples/bastion-showcase
bastion-learn graph predict "Bastion Showcase"
bastion-learn ui --case "Bastion Showcase"
```

Press `?` in the UI for `g`+key navigation chords. Details: [`examples/bastion-showcase/README.md`](../examples/bastion-showcase/README.md).

## Collect a domain, then read it

`collect` creates the investigation and the page, runs the default collectors, and returns to the shell. For a domain those collectors are DNS, RDAP, HTTP, TLS, certificate transparency, and subdomain expansion.

```bash
bastion-learn collect domain example.com --investigation "Example Corp"
bastion-learn list
bastion-learn report "Example Corp"
bastion-learn open "Example Corp"
```

Inside the workbench:

| Key | What you are looking at |
| --- | --- |
| `1` | Case: the `example.com` target, at-a-glance counts |
| `2` | Entities such as the domain, its addresses, and its nameservers. `Enter` opens Object View |
| `3` | Evidence. Sources (`S-1`) and findings (`●` collected) |
| `4` / `g` | Graph of those entities. `s` Search Around two hops (addresses, nameservers, then ASNs) |
| `t` | Time lens on Evidence or Graph: collection log + imported Events |
| `5` | Review. AI, playbook, and merge proposals wait here |
| `6` | Jobs, if a collector is still running or a previous one failed |
| `/` | Filter the current table, or search the case. Try `kind:ip` on Entities, or `example.com` on Case |

Press `q` to leave the workbench. The case is already saved.

## Run one collector

Use `--collector` when you want a narrower pass. Ids are `dns`, `rdap`, `http`, `tls`, `ct`, `ip`, `repository`, `file`, `email`, `username`, and `subdomain`.

```bash
bastion-learn collect example.com --investigation "Example Corp" --collector dns
bastion-learn collect url https://example.com/ --investigation "Example Corp" --collector http
```

The first command guesses the kind from `example.com`. The second names the kind as `url` because a bare URL is unambiguous only when you pass it as the value.

In the workbench, press `Ctrl+K` and type `dns`, `rdap`, `http`, `tls`, `ct`, `ip`, `email`, `username`, or `subdomain` to run that one collector against the current page. Palette **Ingest file** ingests a STIX, MISP, CSV, JSON, or Evidence Batch file.

## Follow an address the domain just revealed

After the domain collection, open Entities (`2`), note an address, and collect it. An IP runs RDAP and IP intelligence (reverse DNS, origin ASN, prefix, registry country).

```bash
bastion-learn collect ip 192.0.2.15 --investigation "Example Corp"
```

Or, in the workbench, add a page (`n`, type **IP address**, enter the address) and press `c`.

The new page shares the investigation with the domain, so relationships such as `resolves_to` and `announced_by` show up on both.

## Collect an email or a username

The email pack is local (hosted domain + local-part username, `hosted_on` / `associated_with`). The username pack GETs well-known public profile URLs; 2xx responses become `associated_with` links (3xx is not a hit).

```bash
bastion-learn collect email alice@example.com --investigation "Example Corp"
bastion-learn collect username octocat --investigation "Example Corp"
```

## Ingest a STIX or MISP file

```bash
bastion-learn ingest tests/fixtures/ingest/stix-bundle.json --format stix --investigation "Example Corp"
bastion-learn ingest tests/fixtures/ingest/misp-event.json --format misp --investigation "Example Corp"
```

An in-repo sidecar that prints Evidence Batch JSON (no Rust fork): [`examples/connectors/hello-batch/`](../examples/connectors/hello-batch/). Protocol: [connectors.md](connectors.md).

## Inspect a local file

The file collector hashes the file, records its type and timestamps, and adds ExifTool metadata when `exiftool` is on `PATH`. The file is copied into the investigation, up to `storage.max_file_import_bytes` (512 MiB by default).

```bash
bastion-learn collect file ./evidence.pdf --investigation "Example Corp"
```

The page target is the path you passed. The stored artifact lives under the investigation's `files/` directory, content-addressed, so the original path is not required later.

## Run a playbook

Bundled playbooks live under [`playbooks/`](../playbooks/) and in the binary. Collect steps run; finding templates stay pending until you accept them. `--dry-run` prints the plan and writes nothing: it does not create an investigation or investigation directories, and it errors if the named case is missing.

```bash
bastion-learn playbook list
bastion-learn playbook validate domain-infra
bastion-learn playbook run domain-infra --investigation "Example Corp" --target example.com --dry-run
bastion-learn playbook run domain-infra --investigation "Example Corp" --target example.com
bastion-learn watch playbook --playbook domain-infra --investigation "Example Corp" --target example.com --once
```

Inside the workbench, palette **Run playbook**. Left/Right cycles bundled ids. Esc leaves the entity selection in place. Palette **Playbook prompt** seeds the agent question; the agent still only proposes. YAML schema and caps: [playbooks.md](playbooks.md).

## Look at a public repository

This collector needs `git`. `gh` is optional and adds a GitHub summary when the remote is on GitHub. The clone is shallow, stored inside the investigation, and run with an empty credential helper.

```bash
bastion-learn collect repository https://github.com/owner/project --investigation "Example Corp"
```

## Add a passive tool

Built-in tools (`whois`, `dig`, `curl`, …) appear on the Tools screen when their program is on `PATH`. A program bastion does not know about is a `[[tools.custom]]` entry. Arguments are an argv list. `{domain}` and the other placeholders are replaced inside one argument.

Edit the config file (`bastion-learn config` prints its path):

```toml
[[tools.custom]]
name = "subfinder"
program = "subfinder"
args = ["-silent", "-d", "{domain}"]
accepts = ["domain"]
description = "Passive subdomain discovery"
timeout_seconds = 120
parser = "hostnames"
activity = "passive"
```

Restart bastion. The Tools screen lists the tool, or the reason it will not run (missing program, empty `accepts`, `activity = "active"`). Active tools are refused.

Hide a built-in you do not want offered:

```toml
[tools]
disabled = ["dig"]
```

## Ask the local agent

Collection does not need an agent. When you want one, install Claude Code or Codex and confirm `bastion-learn doctor` sees it. The default profile is `claude`.

Switch to Codex in the config file:

```toml
[agent]
active = "codex"
```

Or open the palette (**Configure Agent**) and set the active profile. From any investigation screen, press `a`, ask a question, and press `Ctrl+S`. If the reply contains an `bastion-actions` block, the proposals land in **Review** (`5`). `Shift+A` then `y` accepts the selected one. `x` rejects it. An accepted finding keeps the ◆ glyph.

A generic CLI, with the prompt passed as an argument:

```toml
[agents.myagent]
name = "My agent"
program = "my-agent"
args = ["run", "{prompt}"]
adapter = "text"
input = "argument"

[agent]
active = "myagent"
```

## Write a report and hand the case over

```bash
bastion-learn report "Example Corp" -o /tmp/example-corp.md
bastion-learn report "Example Corp" --format json -o /tmp/example-corp.json
bastion-learn export "Example Corp" -o /tmp/example-corp-export
```

The export directory contains `investigation.osint.json` (format version 6) and a `files/` tree. Markings, audit, and property assertions travel with the archive. GeoJSON and co-occurrence are separate:

```bash
bastion-learn export "Example Corp" --format geojson -o /tmp/example-corp.geojson
bastion-learn geojson "Example Corp" -o /tmp/example-corp.geojson
bastion-learn cooccur "Example Corp"
```

On another machine, or in another data directory:

```bash
bastion --data-dir /tmp/bastion-other import /tmp/example-corp-export
```

If that data directory already has an investigation with the same id, add `--rename` to import a copy.

## See a case from the shell only

`list` prints a short id, plus counts of pages, sources, findings, and entities. `open` and `report` accept the name, the full UUID, or a unique prefix of it.

```bash
bastion-learn list
bastion-learn case "Example Corp"
bastion-learn report "Example Corp" --format markdown
```

`case` prints the same home dashboard as Rail `1`: targets, AT A GLANCE, and NEXT. `review list` / `review accept` / `review reject` are the Review lane; accept and reject need `--yes` or an interactive `y`. There is no non-confirmed AI accept.

```bash
bastion-learn review list "Example Corp"
bastion-learn review accept "Example Corp" X-1 --yes
bastion-learn search-around "Example Corp" --entity E-1 --hops 1
```

`bastion new "Example Corp"` also creates a case, then opens the workbench and stays there until you quit. Use `collect --investigation` when you want the shell back.

## See also

- [User guide](guide.md)
- [FAQ](faq.md)
- [Database tables](schema.md)
- [Ontology Exchange Format](ontology-exchange.md)
- [Playbooks](playbooks.md)
- [Collaboration](collaboration.md)
- [Configuration reference](guide.md#configuration)
