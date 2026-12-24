# Nethric AI

**Policy-governed, evidence-first assistance for *authorized* web, API and AI application
security assessments, self-hosted on your own infrastructure.**

> Release candidate 0.10.0rc1. Not yet published; see [Release notes](release-notes.md)
> and [Release readiness](release-readiness.md).

## What it is

Nethric AI helps an assessment team map an application, plan review work against a
versioned catalog of security objectives, review evidence with specialist agents, and
produce Word reports. Throughout, a deterministic policy service, not a language model,
decides what may happen.

- **People stay in charge.** Agents propose; humans approve. A finding is confirmed only
  by an independent human reviewer.
- **Evidence over assertion.** Every record carries provenance, confidence and its
  limitations. SHA-256 values attest byte integrity only.
- **Private by default.**
  - The dashboard listens on loopback behind TLS.
  - The API containers have no internet route.
  - External model use is off unless both a host allow-list and per-project consent
    permit it.
- **Works without an LLM.** The bundled agents are deterministic and rule-based.

## What it is not

- **No autonomous attacking:** it does not exploit arbitrary targets, and it does not
  evade protective controls.
- **No certifications:** no compliance certification is claimed.
- **No comparative claims:** no benchmark or performance comparison against other
  products is claimed. Evaluation results describe this release on fixed, simulated
  fixtures (see [Evaluations](evaluations.md)).

## Get started

```bash
pipx install nethric-ai     # after publication
nethric-ai doctor
nethric-ai setup
nethric-ai start
nethric-ai status
```

You need a supported Docker host and enough resources. Model provider credentials are
needed only if you choose an external provider. See [Install](install.md) for the
platform support table.

## Get help

- [SUPPORT.md](https://github.com/electra956/NethricAI/blob/main/SUPPORT.md): community
  support; diagnostics stay on your machine.
- [SECURITY.md](https://github.com/electra956/NethricAI/blob/main/SECURITY.md): report
  vulnerabilities privately.
