# Threat Landscape: Agentic Offensive Frameworks (ARTEX)

**Last reviewed:** 2027-01-01 · **Owner:** Security lead · **Review cadence:** quarterly (next 2027-04-01)

This note records why Forge treats AI guardrails as a reliability control rather than a
compliance checkbox. It links the public threat reporting on agentic offensive frameworks to
the [Security Reliability](../MATRIX.md#32-security-reliability) controls in `MATRIX.md`.

## ARTEX case study

ARTEX is an open-source, model-agnostic, multi-agent LLM penetration-testing and
command-and-control framework. It breaks the attack lifecycle across specialist sub-agents
that call ordinary offensive tools (reconnaissance, vulnerability discovery, exploitation,
credential access, lateral movement) and feed structured findings back into the planning
loop. Public reporting from late 2026 documents its use in real intrusions, not only labs:

- **Google Cloud GTIG / Mandiant** (2026-10-30) reported ARTEX, PentAGI and CAIRN in incident
  response engagements from late August 2026, including lateral movement, database
  exploitation and exfiltration preparation. Activity ran in compressed bursts of roughly
  2–25 seconds per execution sequence. The original repository was taken down in October
  2026, but community forks and a commercial edition continued to spread.
  <https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks>
- **Sophos CTU** (2026-12-02) analysed an exposed ARTEX campaign server targeting roughly 100
  organisations, about 80% in financial services (75% digital-asset or payment platforms).
  One task autonomously chained subdomain discovery, Boolean-oracle SQL injection,
  privilege confirmation and execution on a second host. CTU also recorded a false high
  finding where the agent misread version numbers and kept a conclusion its own evidence
  contradicted.
  <https://www.sophos.com/en-us/blog/backstage-at-an-artex-financial-campaign>
- **Accenture APEX Labs** documented a July–October 2026 financial-sector intrusion
  consistent with an ARTEX-style agentic workflow: password-reset abuse and MFA enrolment
  at machine speed (one takeover ~5 minutes, a later one ~0.9 seconds), followed by API
  key and SAS-token abuse and ~8.6 GB across ~8,000 files exfiltrated. APEX notes the
  evidence is compatible with, but not unique to, ARTEX.
  <https://accenture.github.io/cyber-intelligence/artex-intrusion/>
- **Atos Threat Research Center** (2026-12-07) tracked an ARTEX cluster against government
  and technology targets in Paraguay, Brazil and Argentina. A recurring objective was cloud
  and AI/LLM credentials (especially AWS keys for Amazon Bedrock); none of the examined
  environments lost them, but the attempts show AI infrastructure is now a target.
  <https://www.atos.ai/en/news-insights/blog/TRC-artex-operational-exposure-multi-target-campaign-across-latin-america>
- **Aviatrix Threat Research Center** (2026-12-17) instrumented an authorised two-host lab
  and measured a 21-minute-59-second autonomous chain from a seeded command-injection flaw
  to authenticated SSH lateral movement. The agent recovered from quoting errors, a refused
  command and confused local/remote filesystems, with brief operator guidance at two stalls.
  <https://aviatrix.ai/threat-research-center/research-insights/autonomous-ai-attack-chain-case-study/>

## What the reporting shows

1. **Machine-speed chaining is the change.** The individual techniques (SQL injection,
   password reset abuse, web shells, SSRF) are familiar. What is new is an LLM agent
   iterating reconnaissance-to-exploitation loops faster and wider than a human operator,
   across many targets in parallel.
2. **The agent is not reliably correct.** ARTEX produced at least one high-severity finding
   contradicted by its own evidence. Autonomy increases speed, not judgement quality.
3. **Both sides are AI targets.** Operators wanted model credentials and customers' AI
   services are part of the attack surface. Defending the app means defending the model
   calls, tool access and data leaving through them.
4. **Human oversight still matters.** The lab case needed operator guidance to finish, and
   real campaigns still used conventional post-exploitation tooling alongside the agent.
   Controls that assume a human at the keyboard miss the agentic speed; controls that assume
   the model is the only actor miss the operator.

## Why this matters for Forge

The Security Reliability dimension in [MATRIX.md §3.2](../MATRIX.md#32-security-reliability)
requires input/output guardrails, tool-call authorization, adversarial testing and OWASP
evidence mapping. The ARTEX reporting maps onto those controls directly:

- **Input and output guardrails (`forge_guard`)** treat prompts and model output as
  untrusted. Injection, exfiltration and unsafe content are labelled and recorded rather
  than assumed absent.
- **Tool-call authorization (`ToolGrants`)** denies consequential tool actions by default;
  an agent that can call tools must be scoped per identity.
- **Adversarial testing (`forge_harness`)** exercises injection, history forgery, credential
  replay, approval gates, egress and audit reconciliation. The [timeline access audit](https://github.com/glaborie/Forge/blob/main/AGENTS.md#610-forge_harness-python-package-not-a-script)
  measures what a compromised tenant colleague can read; the [audit log runbook](runbook/audit-log.md)
  keeps the evidence tamper-evident.
- **Rate limiting and budgets (`forge_resilience`)** bound retries and spend; agentic traffic
  amplifies both.

## Review

Reviewed quarterly by the security lead against the sources above. Each review updates the
citation dates, checks whether ARTEX-derived tooling or comparable frameworks appear in new
public reporting, and confirms the Security Reliability controls still cover the observed
attack paths. Next review: **2027-04-01**.
