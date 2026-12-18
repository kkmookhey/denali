# AI runtime security market survey and Denali product roadmap

Research cutoff: 2026-12-18

Funding window: 2026-09-19 through 2026-12-18, inclusive

Status: product strategy and delivery plan; vendor capabilities are public vendor claims unless
Denali has independently tested them

Execution backlog and acceptance gates:
[`ai-runtime-security-execution-plan-2027.md`](ai-runtime-security-execution-plan-2027.md)

## Executive decision

Denali should become the independent **runtime identity, evidence, detection, and response plane
for AI agents**. It should not become another generic prompt firewall, LLM proxy, foundation
model, or proprietary kernel sensor.

The canonical evidence graph already exists. The immediate engineering priority is therefore a
**Hosted Runtime Evidence Gateway** that continuously activates Denali's existing OpenShell and
runtime-sensor contracts, then accepts the approved OTLP/Beacon metadata subset. In parallel, the
customer-facing outcome should evolve into the **Denali Runtime Identity & Evidence Graph v2**:

> For every consequential agent action, Denali can prove which agent and deployment performed it,
> under whose authority, using which effective policy, model, tool, skill, credential, and
> destination; show whether the required sensors agreed; detect multi-step deviations; and
> produce a safe, reviewable response.

This direction compounds capabilities already present in the repository:

- provider-neutral inventory and exact AWS AgentCore and Azure Foundry runtime identity;
- metadata-only AgentCore and Foundry runtime activity;
- loss-aware OpenShell OCSF, policy, and prover evidence;
- six deterministic cross-system runtime detections;
- investigation workbench and durable casework;
- bounded OCSF runtime-sensor import for process and network evidence;
- governed `SKILL.md` inventory; and
- provider, source, identity, deployment, posture, and coverage evidence.

It also corrects the largest current product gap: these capabilities are valuable but OpenShell
and process/network sensor ingestion are operator-local, identity and effective-policy coverage is
not universal, and there is no accepted provider-neutral response loop. This is an evolution of
the current graph, detection, casework, and resource-write contracts—not a parallel data model.

## What changed in the market

The category has moved beyond the 2024-2025 idea of an “LLM firewall.” The leading product pattern
now has four layers:

1. **Discover** agents, models, tools, skills, MCP servers, identities, permissions, data, and
   deployment paths.
2. **Understand context** across the task and the complete execution or session, rather than
   classifying one prompt or tool call in isolation.
3. **Control the action point** through an agent hook, gateway, endpoint, network proxy, sandbox,
   workload control, or downstream authorization system.
4. **Investigate and respond** with exact evidence, human approval, reversible actions, and, in
   some products, a kill switch.

The market evidence is strong:

- Kontext evaluates identity, task, action, and target before execution.
- Bay describes per-action decisions using the full session.
- Metano describes a real-time graph connecting tasks, identities, tools, data, and actions.
- Formal controls process-to-destination communication and application operations at network
  proxies while keeping credentials out of the agent.
- Aurascape combines endpoint, network, and API controls specifically to reduce bypass paths.
- Asymptote uses the open-source Beacon project as a normalized cross-harness telemetry layer.
- NVIDIA combines OpenShell sandbox policy with host-independent Sentry/BlueField evidence and
  enforcement.

These are vendor statements, not independent effectiveness tests. They nevertheless show where
customer expectations and investment are converging.

## Research method and limits

This survey prioritized:

- primary company funding announcements and investor announcements;
- official product and architecture documentation;
- official open-source repositories and specifications; and
- established public standards such as OWASP, OpenTelemetry, and OCSF.

Funding dates are announcement dates, not necessarily legal close dates. “Total funding” can
include earlier or previously undisclosed capital, so the table does not add the amounts into a
market total. A capability in the comparison matrix means that a vendor publicly documents it;
it does not mean Denali has tested its coverage, latency, false-positive rate, bypass resistance,
or production maturity. Product names and claims should be revalidated before external use.

## Funding announced in the last 90 days

### Core AI agent runtime, governance, and control companies

| Date | Company | Announced financing | Why it matters to Denali |
| --- | --- | --- | --- |
| 2026-09-24 | [Kontext](https://kontext.security/blog/kontext-raises-4m-funding) | $4M; stage not stated | Task-, identity-, resource-, and action-aware runtime authorization validates the action-point control category. |
| 2026-10-08 | [Rein Security](https://reinsec.io/blog/series-a/) | $25M Series A; $35M total | Positions code-to-action tracing and pre-execution blocking without a gateway as its differentiator. |
| 2026-10-20 | [Asymptote Labs](https://asymptotelabs.ai/blog/asymptote-labs-raises-5-5m-seed-round) | $5.5M seed | Beacon demonstrates demand for an open, cross-harness agent telemetry layer; the commercial layer adds detection and enforcement. |
| 2026-10-21 | [Ultra Security](https://ultra.security/blog/ultra-security-raises-10m-seed-to-secure-autonomous-agents) | $10M seed | Puts every prompt, read, and tool call through an inline control, illustrating both the value and bypass/adoption tradeoff of an intermediary. |
| 2026-11-10 | [WhiteMatter](https://www.prnewswire.com/news-releases/whitematter-raises-20m-series-a-to-close-the-growing-gap-between-ai-autonomy-and-enterprise-governance-302934477.html) | $20M Series A | Combines pre-deployment blueprints, agent/model identity, runtime action governance, and outcome measurement. |
| 2026-11-10 | [Bay](https://www.bay.io/blog/bay-emerges-from-stealth-with-50m-after-fortune-100-companies-used-its-platform-to-triple-autonomous-ai-agent-use-2) | $37M Series A plus a previously undisclosed $13M seed | Combines discovery, posture, session context, real-time enforcement, and investigation from endpoint to cloud. |
| 2026-11-17 | [Pretxt](https://pretxt.ai/news/pretxt-emerges-from-stealth/) | $5M seed | Expands the category from security to business-process supervision and steering against approved operating standards. |
| 2026-11-18 | [Vero Security](https://www.vero.security/blog/vero-raises-11m-to-shape-how-ai-security-engineering-is-done) | $11M seed | Translates security decisions into maintained controls across endpoint, identity, AI, skills, and runtime actions. |
| 2026-11-19 | [Metano](https://metano.ai/newsroom/metano-emerges-from-stealth) | $12M seed | Publicly centers a real-time session graph spanning tasks, identities, tools, data, and actions. |
| 2026-12-01 | [Mint Security](https://www.mint.security/blog/introducing-mint-security) | $35M total disclosed, including its Series A and prior capital | Combines endpoint, SaaS, and cloud discovery with contextual behavior models, policy, skills, MCP, and a kill switch. |
| 2026-12-08 | [Formal](https://www.formal.ai/blog/least-privilege-for-a-world-of-agents/) | $35M Series A | Treats an agent as an untrusted process and enforces identity-, process-, task-, operation-, and field-aware least privilege at network proxies. |
| 2026-12-10 | [Runlayer](https://www.runlayer.com/blog/series-b) | $90M Series B; $132M total | Is expanding from MCP infrastructure into a control layer for agents, models, tools, skills, identity, runtime, and observability. |
| 2026-12-15 | [Aurascape](https://aurascape.ai/resources/news/aurascape-zero-bypass-ai-security-platform-series-b/) | $55M Series B; more than $100M total | Combines endpoint, network proxy, and API enforcement to address bypasses created by any single observation point. |
| 2026-12-15 | [Irregular](https://www.irregular.com/research/frontier-ai-security-cannot-trail-capability) | $200M Series B | Funds frontier-model cyber evaluation plus containment and control infrastructure; it is strategically adjacent to enterprise AIDR. |

### Adjacent rounds worth watching

| Date | Company | Announced financing | Adjacency |
| --- | --- | --- | --- |
| 2026-10-13 | [Pluto Security](https://pluto.security/blog/welcome-to-planet-pluto/) | $42M total disclosed | Workforce/endpoint AI security, MCP and coding-tool adoption, and open security research. |
| 2026-10-14 | [Harmonic Security](https://www.businesswire.com/news/home/20261014886358/en/) | $50M Series B; $76M total | Workforce AI discovery, contextual data protection, desktop/browser coverage, and agentic workflow controls. |
| 2026-10-27 | [Infisical](https://infisical.com/blog/series-b) | $40M Series B | Agent credential brokerage, secrets, certificates, and privileged access are important response and least-privilege integration points. |

Large rounds immediately outside the window reinforce the same direction but are not counted in
the 90-day list: [HiddenLayer's $100M Series B on 2026-09-02](https://www.hiddenlayer.com/news/hiddenlayer-100m-series-b-ai-security)
and [Zenity's $125M Series C on 2026-08-03](https://zenity.io/press-release/zenity-raises-125-million-to-secure-the-era-of-1-billion-ai-agents).

## Commercial market map

### Full-lifecycle incumbents

| Product | Publicly documented control points | Strength | Consequence for Denali |
| --- | --- | --- | --- |
| [Palo Alto Prisma AIRS](https://docs.paloaltonetworks.com/prisma-airs/getting-started/prisma-airs-platform-architecture) | Posture, model and supply-chain scanning, red teaming, API/network interception, agent/MCP security | Broad AI security suite plus existing network and SOC distribution | Do not compete feature-for-feature; provide independent cross-plane evidence and integrate with its controls. |
| [Cisco AI Defense](https://www.cisco.com/c/en/us/products/collateral/security/ai-defense/ai-defense-ds.html) | Discovery, validation, prompt/action inspection, MCP/tool controls, network enforcement | Network distribution and threat intelligence | Export Denali evidence and response recommendations into Cisco environments; retain provider-neutral identity. |
| [Microsoft Defender and Agent 365](https://learn.microsoft.com/en-us/defender-endpoint/ai-agent-runtime-protection-overview) | Multicloud posture, agent inventory, native runtime hooks, endpoint network inspection, prompt/tool/action protection | Windows, M365, Azure, identity, endpoint, and SOC distribution | Denali must be materially better across heterogeneous clouds and non-Microsoft agents and must distinguish GA from preview coverage. |
| [CrowdStrike Falcon Guardian](https://www.crowdstrike.com/en-us/platform/falcon-guardian-aidr/) | Endpoint hooks, network inspection, agent graph, gateway, behavior detection, response | EDR deployment footprint and an established analyst workflow | Treat Falcon as a high-value evidence and response backend, not a sensor Denali should replace. |
| [NVIDIA Open Agent Safety Platform](https://www.nvidia.com/en-us/solutions/ai/agent-safety/) | OpenShell sandbox/policy plus Sentry and BlueField host-independent monitoring and enforcement | Strong reference architecture for independent evidence and containment | Deepen OpenShell policy/evidence support; add response and, later, Sentry evidence adapters without requiring NVIDIA hardware. |
| [AWS AgentCore](https://aws.amazon.com/bedrock/agentcore/faqs/) | Runtime isolation, gateway, identity, traces, registry, policy intercept | Strong native controls inside AgentCore | Preserve exact AgentCore identity and use AgentCore Policy as one response backend; remain cross-cloud. |
| [Google Model Armor](https://cloud.google.com/security/products/model-armor) | Prompt, response, file, URL, PII, and supported agent-interaction filtering | Strong Google-native content boundary | Ingest verdict metadata when available; do not rebuild a generic content scanner as Denali's core. |

### Agent-security specialists

| Product | Primary approach | Strategic observation |
| --- | --- | --- |
| [HiddenLayer](https://www.hiddenlayer.com/platform/ai-runtime-security) | Model supply chain, scanning, red teaming, runtime prompt/tool protection | Full-lifecycle specialist; competes most directly when Denali broadens beyond evidence-led AIDR. |
| [Noma Security](https://noma.security/products/ai-dr) | AISPM, access control, red teaming, session/identity/data/intent context, behavior baselines, and graduated AIDR response | One of the clearest direct full-platform competitors; Denali must be stronger on exact provenance, coverage truth, and cross-system corroboration. |
| [Zenity](https://zenity.io/) | Agent discovery, intent/action analysis, SaaS/cloud/local agents, skills and supply chain | Validates business-intent and action-level control as an enterprise requirement. |
| [Lasso Security](https://www.lasso.security/platform/ai-agents-security) | Cross-cloud agent/tool discovery, attack paths, identity/access, posture, and runtime intent controls | Reinforces that AISPM, attack paths, and AIDR are converging into one buying category. |
| [Pillar Security](https://www.pillar.security/platform/runtime-guardrails) | Discovery/posture, red teaming, gateway guardrails, agent endpoint, intent/behavior, and SIEM streaming | Shows the content-rich inline alternative; Denali should retain its metadata-first independent-evidence wedge. |
| [Bay](https://www.bay.io/) | Session-context decisions across endpoint and cloud without a new persistent endpoint agent | Very close to Denali's intended contextual AIDR story; Denali needs stronger evidence provenance and cross-plane contradiction. |
| [Metano](https://metano.ai/) | Agent/MCP/skill/package discovery, session graph, and guardrails | Direct validation of a graph-based product architecture and runtime skill inventory. |
| [Rein](https://reinsec.io/) | Runtime action control and tracing back to code without traffic rerouting | Raises the bar for code-to-action provenance and low-friction deployment. |
| [Formal](https://www.formal.ai/) | Forward/reverse proxies, credential injection, application-aware policy | Demonstrates why credential-to-action-to-destination evidence and downstream enforcement matter. |
| [Asymptote](https://asymptotelabs.ai/) | Open cross-harness telemetry plus commercial detections and response | Beacon is a likely integration and distribution partner, not functionality to duplicate. |
| [Kontext](https://kontext.security/) | Identity-, task-, action-, and target-aware authorization | A focused action authorization product; Denali should own evidence and response orchestration across multiple enforcement points. |
| [Vero](https://www.vero.security/) | Continuous discovery plus policy translation and runtime enforcement through existing tools | Validates a control-orchestration approach instead of requiring one new inline gateway. |
| [Pretxt](https://pretxt.ai/) | Near-deterministic runtime supervision against business processes | Shows a future expansion from security policy to approved business procedure, with humans approving changes. |
| [Ultra](https://ultra.security/) | Inline bridge for prompts, reads, connectors, and tool calls | Useful enforcement option, but Denali should not require all agent traffic to pass through one proprietary bridge. |
| [Mint](https://www.mint.security/) | Contextual behavior models across endpoint, SaaS, and cloud | Raises customer expectations for agent identity, skills, MCP, supply chain, and a graduated kill switch. |
| [Runlayer](https://www.runlayer.com/) | MCP gateway evolving into AI workforce catalog, IAM, runtime, and observability | An infrastructure/control-platform competitor with strong distribution and broad scope. |
| [WhiteMatter](https://whitematter.io/) | Deployment blueprints, guardian controls, runtime governance, and outcome measurement | Validates joining pre-deployment intent to runtime actions rather than treating runtime as an isolated layer. |

### Endpoint, workload, and network adjacencies

| Product | Relevant capability | Denali relationship |
| --- | --- | --- |
| [Sysdig AI Workload Security](https://www.sysdig.com/ai-workload-security) | Cloud/runtime posture, attack graphs, and eBPF-based workload evidence | Potential source of independent process/network evidence; Denali adds agent identity and semantic execution context. |
| [Falco](https://falco.org/about/) | Cloud-native runtime detection using kernel and eBPF telemetry | Ingest detections and provenance as an alternative sensor path. |
| [Tetragon](https://tetragon.io/docs/overview/) | eBPF process, file, socket, syscall observation and kernel enforcement | Preferred Linux sensor substrate for a Denali adapter; do not build a new kernel driver. |
| [SentinelOne Prompt Security](https://www.sentinelone.com/platform/securing-ai-prompt/) | Workforce AI discovery and data/prompt protection | Potential endpoint evidence and response integration; not a substitute for agent execution identity. |
| [Wiz AI-SPM](https://www.wiz.io/solutions/ai-spm) | AI-BOM, cloud discovery, attack paths, posture, and runtime context | Competes with cloud inventory/posture; integrate findings and differentiate on runtime evidence and casework. |

## Open-source projects and standards

| Project or standard | What it provides | Denali decision |
| --- | --- | --- |
| [Agent Beacon](https://github.com/Asymptote-Labs/agent-beacon) | MIT-licensed telemetry across more than 20 agent harnesses, normalized around an OpenTelemetry-derived model | Build an ingest adapter and contribute upstream where useful; do not duplicate its harness collectors. |
| [NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell) | Sandboxed agent execution, declarative policy, OCSF activity, and prover evidence | Extend the existing importer into durable hosted ingestion and a response adapter. |
| [OpenTelemetry GenAI semantic conventions](https://opentelemetry.io/docs/specs/semconv/registry/attributes/gen-ai/) | Common attributes for model and agent telemetry | Make OTLP ingestion and export a supported interoperability contract while retaining Denali's stricter provenance model. |
| [OCSF](https://ocsf.io/) | Common security event schema | Continue using it at interchange boundaries, not as Denali's internal graph. |
| [Tetragon](https://github.com/cilium/tetragon) | eBPF-based workload observation and enforcement | Build Denali mappings, exact workload binding, health, and provenance; reuse its kernel work. |
| [Falco](https://github.com/falcosecurity/falco) | Runtime rules and event stream | Support as a second sensor and detection source after Tetragon. |
| [NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails) | Input, retrieval, dialog, execution, tool-call, and output rails | Treat as an optional enforcement/verdict adapter, not Denali's detection brain. |
| [Invariant Guardrails](https://github.com/invariantlabs-ai/invariant) | Apache-licensed contextual rules over messages and multi-tool flows, deployable as an MCP/LLM proxy | Reuse or translate useful rule patterns; do not make its proxy a mandatory Denali data path. |
| [OPA](https://www.openpolicyagent.org/) and [Cedar](https://www.cedarpolicy.com/) | General policy evaluation and authorization | Use as enforcement substrates; Denali owns AI-specific policy semantics, policy comparison, evidence, and workflow. |
| [PyRIT](https://github.com/Azure/PyRIT) | Extensible AI red-team orchestration | Use in controlled attack packs and detection validation. |
| [garak](https://github.com/NVIDIA/garak) | Model/application vulnerability scanning | Integrate evaluation results; do not fork another scanner. |
| [Promptfoo](https://github.com/promptfoo/promptfoo) | CI evaluation and red-team tests for prompt injection, tool misuse, and policy | Use as an attack-generation and regression adapter. |
| [Giskard OSS](https://docs.giskard.ai/oss) | Test and vulnerability assessment for models and agents | Optional evaluation adapter. |
| [AgentDojo](https://arxiv.org/abs/2406.13352) | Reproducible tool-agent prompt-injection benchmark | Reuse scenarios to validate Denali telemetry and detections. |
| [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/) | Goal hijack, tool misuse, identity abuse, supply chain, code execution, memory poisoning, inter-agent communication, cascading failure, human trust, and rogue-agent risks | Use as a threat taxonomy and coverage map, not as proof that a control is effective. |

## What eBPF and network telemetry can and cannot do

eBPF and network sensors are essential independent evidence. They can establish:

- process execution and ancestry;
- executable, container, pod, namespace, and workload identity;
- file reads and writes at supported observation points;
- DNS, socket, process-to-destination, and connection metadata;
- credential or namespace changes visible to the kernel; and
- enforcement performed outside the agent framework.

They do not inherently know:

- the task assigned to the agent;
- which human or upstream agent delegated authority;
- whether a tool, skill, model, or destination was approved for that task;
- which model plan caused a syscall;
- the reviewed versus effective MCP/tool policy; or
- whether a sequence of individually allowed actions represents goal hijack or business-process
  deviation.

Denali should therefore treat eBPF/network data as one independent sensor family and correlate it
with provider traces, exact runtime inventory, source declarations, IAM, deployment identity,
OpenShell or downstream policy, skills, and analyst-approved baselines. The sensor is not the AIDR
brain.

## Strategic conclusions

### Confirmed market patterns

1. **The control point has moved from the prompt toward the action.** Tool calls, downstream API
   operations, data access, credential use, and network destinations are now central.
2. **Context is becoming session- and task-aware.** Vendors increasingly claim to evaluate prior
   activity, assigned task, identity, and business procedure.
3. **Gateway-only protection is considered incomplete.** Products increasingly combine agent
   hooks, endpoint, network, API, sandbox, workload, and cloud-native controls.
4. **Skills, MCP servers, and agent packages are first-class supply-chain assets.** Static
   inventory alone is not enough; customers will expect observed runtime use and effective
   permissions.
5. **Incumbents are bundling the lifecycle.** Inventory, posture, supply-chain scanning, red
   teaming, runtime, and response will be available in existing security platforms.
6. **Open telemetry is a plausible distribution wedge.** Beacon and OpenTelemetry reduce the cost
   of cross-harness collection while allowing Denali to focus on identity, evidence, detection,
   and response.
7. **Response is graduated.** Observe, steer, require approval, deny, isolate, revoke, and
   quarantine are replacing a binary alert-versus-autonomous-kill decision.

### Denali's defensible position

Denali should differentiate on five properties that are difficult for any single gateway, cloud,
or endpoint vendor to provide:

1. **Exact cross-plane identity.** Resolve source, artifact, deployment, workload, runtime,
   principal, delegator, model, tool, skill, credential, destination, and effect.
2. **Evidence quality as a product contract.** Every conclusion states provenance, freshness,
   expected versus reporting sensors, exact versus inferred links, contradictions, and what could
   not be evaluated.
3. **Cross-system and multi-step detections.** Detect disagreements and sequences that no single
   control point can see.
4. **Metadata-first privacy.** Derive useful conclusions without requiring prompt, response,
   chain-of-thought, tool-argument, or tool-result retention by default.
5. **Provider-neutral response orchestration.** Coordinate controls the customer already owns,
   with approval, preconditions, verification, rollback, and audit.

The product message should be:

> Denali is the independent AIDR plane that proves what every agent was, what authority and policy
> it actually used, what it did across systems, whether the evidence was complete, and which safe
> response is available.

## Repository audit: do not rebuild what already exists

The following inventory is based on `origin/main` at
`5e06170d4ac0141aaa8d1fd1a12b015e217ffbc4` and open pull requests reviewed on 2026-12-18.

### Capability state

| Capability | Repository state | Roadmap decision |
| --- | --- | --- |
| Canonical evidence graph, coverage contract, and exact deferred links | Merged | Extend the existing assets, assertions, activities, coverage, and relationships. Do not introduce a parallel graph or alert store. |
| Seven-provider onboarding, validation, and durable collection | Broadly merged; dated lifecycle acceptance varies and P0 external gates remain | Complete real provider and operations acceptance rather than adding another provider before the shared contract is proven. |
| Exact code-to-cloud correlation | Merged for supported AWS, Azure, GCP, and Kubernetes forms | Reuse exact `deployed_by` lineage and preserve unmatched/ambiguous evidence; do not create name-based application mapping. |
| AISPM findings, SBOM/vulnerability, and cross-evidence issue engine | Substantial but incomplete | Extend with owners, exceptions, policy packs, permission/data attack paths, and compliance mappings. Do not create a second findings or issue model. |
| Exact AWS AgentCore runtime identity | Merged | Extend into a wider source-to-effect identity graph; do not rebuild the connector. |
| Exact Azure Foundry project, agent, model-deployment, and declared-tool identity | Merged; exact live correlation needs a new acceptance record | Reuse matching provider keys, resolve only exact deferred links, and retain unresolved references. Do not create a parallel Foundry model. |
| Metadata-only AgentCore and Foundry runtime activity | Merged; provider collection has dated hosted acceptance records | Reuse as provider-native sensor families and add health/freshness SLOs. Do not overstate exact identity acceptance. |
| OpenShell OCSF, policy, and prover import | Merged as bounded file ingestion | Add durable hosted transport, checkpointing, and response; retain the existing loss-aware schema and privacy boundary. |
| Deterministic detection engine with 12 rules, including the six cross-system rules | Merged | Generalize the OpenShell-specific rule families, add versioned tuning, and preserve exact evidence. Do not recreate the named rules. |
| Runtime investigation workbench and durable casework | Merged | Make it the analyst surface for graph and response, not a separate investigation product. |
| OCSF process/network runtime-sensor import | Merged as bounded operator-supplied bundles | Add continuous transport and Tetragon/Falco adapters; do not replace normalization. Offline import does not currently trigger evaluation automatically. |
| Governed `SKILL.md` repository inventory | Merged | Add runtime `uses`, version drift, permission, and credential edges rather than another static scanner. |
| Behavioral runtime reasoner | Implemented in [PR #162](https://github.com/transilienceai/denali/pull/162), checks passing, not merged or deployed | Review, merge only with explicit approval, deploy from merged `main`, calibrate in shadow mode, and complete Eiger acceptance. Do not describe it as production. |
| Controlled Eiger attack replay | Implemented in [PR #153](https://github.com/transilienceai/denali/pull/153), not merged | Rebase or reconcile it with current runtime and reasoner contracts, then use it as the first golden validation path. |
| Generic hosted OpenShell, runtime-sensor, OTLP, or Beacon ingestion | Not present as an accepted hosted capability | Build the durable evidence gateway next, reusing the current importers and graph. |
| Continuous eBPF sensor deployment | Not present; only bounded OCSF bundle ingestion exists | Integrate Tetragon rather than developing a kernel driver. |
| Response | Manual runtime response proposals and a separate default-off dual-admin resource-write engine are merged | Converge on the existing write grant/preview/hash/once-only/reconcile design. Do not create a third remediation workflow. |
| Detection disposition and tuning | No analyst resolve, suppress, reopen, comment, or per-tenant rule-tuning API | Add a versioned analyst feedback and detection-as-code control plane before broad behavioral rollout. |
| Signed server-side evidence export and SIEM/SOAR delivery | Not present as a stable machine contract | Replace browser-composed evidence packages with a bounded server contract and add explicit outbound integrations. |
| Named CLI/MCP/Platform capability gateway | Merged and allowlisted | Add reviewed capabilities and a versioned Rainier adapter later; never allow direct database access or arbitrary URL forwarding. |
| Multi-agent delegation and memory lineage | Not present as a complete graph/detection family | Add after single-agent identity, sensor, and response loops are accepted. |

### Code evidence behind the audit

- The canonical asset, assertion, coverage, and relationship vocabulary is in
  [`src/denali/domain/inventory.py`](../../src/denali/domain/inventory.py). Coverage-complete is
  uniquely allowed to withdraw prior evidence; partial, failed, unsupported, and unknown are not.
- Durable activity and exact runtime correlation are built on
  [`007_activity.sql`](../../src/denali/store/migrations/007_activity.sql),
  [`019_aws_agent_runtime_activity.sql`](../../src/denali/store/migrations/019_aws_agent_runtime_activity.sql),
  and [`030_activity_entity_deferred_asset_links.sql`](../../src/denali/store/migrations/030_activity_entity_deferred_asset_links.sql).
- Provider-native runtime normalization already exists in
  [`aws_agent_runtime_activity.py`](../../src/denali/connectors/aws_agent_runtime_activity.py)
  and [`azure_agent_runtime_activity.py`](../../src/denali/connectors/azure_agent_runtime_activity.py);
  exact Foundry inventory is built in
  [`azure_deployments.py`](../../src/denali/connectors/azure_deployments.py).
- The deterministic rules are centralized in
  [`detections/engine.py`](../../src/denali/detections/engine.py), while evaluation persistence,
  rule-specific coverage, and exact links are composed in
  [`store/repository.py`](../../src/denali/store/repository.py).
- OpenShell policy, prover, digest, loss, and OCSF normalization are already implemented in
  [`connectors/openshell.py`](../../src/denali/connectors/openshell.py). The missing capability is
  hosted transport and operations, not another parser.
- The current process/network sensor boundary is
  [`connectors/runtime_sensor.py`](../../src/denali/connectors/runtime_sensor.py). It is an OCSF
  importer, not an eBPF agent or continuous receiver.
- Skill discovery and bounded metadata extraction live in
  [`connectors/repository.py`](../../src/denali/connectors/repository.py). The missing capability is
  exact runtime use, permission, signature, dependency, and drift evidence—not inventory.
- Persistent investigation cases use
  [`032_runtime_investigations.sql`](../../src/denali/store/migrations/032_runtime_investigations.sql)
  and the existing tenant-scoped API. The roadmap extends that case object.
- Safe customer writes already have grants, immutable previews/hashes, two-admin review,
  once-only execution, and reconciliation in
  [`resource_writes/service.py`](../../src/denali/resource_writes/service.py) and
  [`026_resource_write_remediations.sql`](../../src/denali/store/migrations/026_resource_write_remediations.sql).
  Runtime containment should reuse this architecture.
- The protected hosted topology and tenancy contract remains
  [ADR 0028](../architecture/0028-hosted-multi-tenant-runtime.md). Any new external capability must
  also follow the [Platform delivery contract](../development/platform-feature-delivery.md).

### Existing architectural boundaries to preserve

- OCSF remains an interchange format, not the internal inventory or relationship graph.
- A missing observation remains unknown or incomplete, never safe.
- Evidence, coverage, activity, findings, detections, issues, and investigation state remain
  semantically distinct.
- Hosted work that must survive a request uses PostgreSQL jobs and Modal workers with durable
  identifiers.
- The API resolves the Denali tenant from authenticated Clerk organization context; clients do
  not choose tenant identifiers.
- Prompts, responses, chain of thought, raw tool arguments/results, credentials, and arbitrary
  source payloads remain excluded by default.
- A probabilistic model verdict never directly performs an irreversible response.
- Runtime detections, investigation cases, and the dual-admin resource-write service remain the
  authoritative stores and workflows; new work extends them rather than creating replacements.
- The current source-to-cloud and evidence graph is reused. Exact provider-qualified keys are
  required; display names and fuzzy matches never establish runtime identity.

## Build, extend, integrate, and avoid

### Build as Denali's core

- time-aware extensions to the existing runtime identity and evidence graph;
- exact and contradiction-aware entity resolution;
- the expected-versus-observed sensor coverage ledger;
- multi-step and cross-plane detection content;
- evidence-calibrated behavioral reasoning with explicit abstention;
- approved, deployed, effective, and observed policy comparison;
- investigation, case history, and detection feedback;
- convergence of manual response proposals with the existing dual-admin resource-write workflow;
- customer-specific baselines and detection validation; and
- product-quality proof that coverage and response work in the customer's environment.

### Extend existing Denali capability

- AgentCore/Foundry identity into source, artifact, workload, IAM, credential, skill, destination,
  and effect lineage;
- OpenShell file evidence into durable hosted ingestion and response;
- runtime-sensor bundles into continuous health-aware sensor transport;
- static skill inventory into observed runtime skill use and effective permissions;
- six deterministic rules into broader multi-step detection families;
- investigation casework into causal timelines, blast radius, and response workflow; and
- behavioral reasoning into calibrated shadow-mode production use after PR and hosted acceptance;
- the existing resource-write service into exact, reversible containment adapters; and
- browser-composed investigation exports into a signed server-side evidence contract.

### Integrate instead of rebuild

- Beacon and OpenTelemetry for agent-harness telemetry;
- Tetragon first and Falco second for Linux runtime evidence;
- OpenShell, AgentCore Policy, OPA/Cedar, gateways, EDR, IAM, and network systems for enforcement;
- PyRIT, Promptfoo, garak, Giskard, and AgentDojo for attack generation and validation;
- OCSF for SIEM and security-event interoperability; and
- customer SIEM/SOAR, EDR, CNAPP, identity, and ticketing systems for operations.

### Do not build next

- a proprietary kernel driver;
- a generic LLM proxy or AI gateway;
- another basic prompt-injection classifier;
- a general-purpose observability backend;
- a foundation model;
- a replacement for every customer's EDR, network, or IAM control;
- a duplicate set of more than 20 agent-harness collectors already available through Beacon; or
- an autonomous kill switch driven by a single probabilistic verdict.

## Revised roadmap

The phases below are sequential product gates. A later phase may be prototyped, but it is not
complete until the prior phase's exit criteria are met. Time ranges are planning estimates, not
release commitments.

### Phase 0 — close the loop already in flight

Target: 2-4 weeks

Objective: turn current implementation breadth into one truthful, accepted baseline.

Deliverables:

1. Review and, only with explicit approval, merge the behavioral runtime reasoner in PR #162.
2. Deploy it only through the protected production workflow from the exact merged `main` SHA.
3. Reconcile PR #153 with current schemas and execute the Eiger golden attack replay in an isolated
   environment.
4. Close or supersede stale overlapping PRs so roadmap state is unambiguous.
5. Add one product-level coverage view for provider runtime, OpenShell, process/network sensor,
   inventory, IAM/source, and behavioral-reasoner freshness.
6. Record dated hosted acceptance for the new reasoner and replay without claiming unobserved
   evidence or production enforcement.
7. Close or explicitly record the remaining P0 external gates: Neon backup/alert/restore evidence,
   Vercel monitoring, the Clerk member/admin matrix, and incomplete provider lifecycle/retirement
   records. These are acceptance dependencies, not features to simulate in code.
8. Correct the system map and ADR drift around migrations 021-032, the Neon role split, Azure
   deferred-link migration, and the current provider acceptance matrix.

Exit criteria:

- every listed capability has exactly one state: merged, deployed, production accepted, blocked,
  or retired;
- a controlled replay creates deterministic evidence, a reviewable detection or candidate, and a
  complete investigation without customer impact;
- reasoner unavailability or abstention is visible as incomplete coverage, never a safe result;
- no raw prompt, response, tool argument/result, credential, or secret reaches the reasoner; and
- an initial replay corpus records candidate quality, reasoner latency/abstention, and telemetry
  freshness before broad production evaluation.

### Phase 1 — Hosted Runtime Evidence Gateway and Sensor Mesh

Target: 6-10 weeks after Phase 0

Objective: activate Denali's existing evidence contracts continuously without making one inline
gateway mandatory.

Deliverables:

1. A hosted, authenticated, tenant-resolved ingestion path for the existing OpenShell and
   runtime-sensor bundles, backed by PostgreSQL jobs, sequence/checkpoint state, bounded replay,
   deduplication, and loss receipts.
2. Atomic or durably chained detection and issue evaluation after accepted ingestion. Behavioral
   evaluation is chained only when its reviewed configuration is enabled; operators no longer run
   a separate local command to make imported evidence actionable.
3. Durable OTLP ingestion for the approved OpenTelemetry GenAI/OpenInference metadata subset with
   bounded rate, size, retention, authentication, replay, and field allowlists.
4. Agent Beacon ingestion for high-value coding and agent harnesses before writing bespoke
   collectors.
5. A Tetragon adapter and deployable reference package for process ancestry, executable identity,
   file metadata, DNS/socket destinations, workload binding, and enforcement events. Add Falco as
   an alternative source, not a second custom kernel sensor.
6. Cloud/network adapters for high-value audit, flow, DNS, proxy, and IAM authorization metadata
   where customer permissions and privacy boundaries allow.
7. Health, lag, loss, duplication, schema version, clock skew, tamper, enrollment, buffering,
   upgrade, and teardown state for every continuous sensor.

Exit criteria:

- no hosted request relies on process-local queues or result state;
- duplicate and out-of-order delivery is deterministic and idempotent;
- dropped, stale, contradictory, or downgraded telemetry changes coverage visibly;
- a sensor cannot select a tenant from an untrusted body, query string, route, browser session, or
  client-controlled header;
- an API-container replacement does not lose accepted durable evidence or trigger duplicate
  evaluation; and
- the reference workload proves provider/agent-native plus independent process/network evidence
  for the same execution.

### Phase 2 — Runtime Identity & Policy Graph v2

Target: 6-8 weeks after the hosted evidence contract is accepted

Objective: extend the canonical graph so each consequential action is attributable from reviewed
source through observed effect and comparable to effective policy.

Deliverables:

1. Extend existing provider-qualified assets and relationships with time-aware, evidence-backed
   edges for human delegator, upstream agent, workload identity, cloud role/service principal,
   credential class, destination/resource, observed effect, and policy version.
2. Generalize declared, approved, deployed, effective, and observed policy comparison across
   AWS, Azure, and GCP instead of limiting full runtime-policy mismatch to OpenShell.
3. Preserve field/edge provenance, observation time, validity interval, confidence class, and
   contradiction state. Add exact, inferred, ambiguous, unresolved, and contradictory resolution
   outcomes without forcing joins.
4. Version every approved governance boundary with actor, effective time, immutable change history,
   and exception/expiry semantics rather than overwriting only current asset fields.
5. Connect static `SKILL.md` inventory to exact observed `uses` edges, runtime version/digest
   drift, tool invocation, credential use, and destinations.
6. Add automatic, exact sensor-to-workload resolution for supported Kubernetes and cloud
   identities while retaining operator-declared bindings as a clearly labeled source.
7. Extend the deterministic rule families with:
   - runtime identity differs from deployment identity;
   - observed skill/tool absent from the reviewed artifact;
   - source, IAM, or declared-tool policy contradicts runtime access;
   - credential use cannot be explained by the declared task or policy;
   - new delegation or spawned agent exceeds inherited authority; and
   - the observed effect is not attributable to one exact execution.
8. Add “intended versus observed” and “why Denali knows this” graph projections to the existing
   investigation workbench.

Exit criteria:

- at least 95% of accepted AgentCore and Foundry consequential activities resolve to one exact
  runtime and workload, or remain explicitly unresolved with the missing source named;
- a new live Foundry acceptance record proves exact correlation or records the unresolved fields;
- every displayed graph edge links to evidence and coverage;
- ambiguous candidates never silently become exact identities;
- graph replay is deterministic for the same immutable evidence set; and
- cross-tenant and organization-switching tests prove graph isolation.

### Phase 3 — Detection Engine v2 and SOC loop

Target: 6-8 weeks after Graph v2

Objective: make detections tunable, measurable, and operational without weakening evidence
authority.

Deliverables:

1. Detection-as-code policy packs with versioned thresholds, exclusions, suppression windows,
   per-tenant approved boundaries, dry run, and replay before activation.
2. Analyst dispositions for resolve, suppress, reopen, false positive, accepted risk, comment, and
   tuning feedback, all tenant-scoped and append-only.
3. Incremental per-agent, workload, tool, destination, process, and task-window baselines with
   decay, cold-start, and seasonality. Replace tenant-global novelty as the only behavioral
   baseline for high-volume environments.
4. Signal-specific provenance so each behavioral signal links to the exact activities that caused
   it, not merely the entire candidate window.
5. Shadow/canary rollout, benchmark corpus, model/policy revision comparison, latency/cost SLOs,
   circuit breaker, and false-positive calibration around the reasoner in PR #162.
6. Native OWASP Agentic, MITRE ATLAS/ATT&CK, and customer policy mappings on detection versions.
7. AISPM policy packs, owners, exception/expiry workflow, effective permission and sensitive-data
   attack paths, freshness SLAs, and deterministic prioritization over the existing graph.
8. A stable, allowlisted, server-generated evidence package plus explicit OCSF/SIEM, webhook,
   notification, ticket, and SOAR delivery capabilities.

Exit criteria:

- rule and model changes have replay evidence before activation;
- precision, validated recall, latency, coverage, and abstention are measurable by version;
- dispositions never alter immutable source evidence;
- server evidence packages are deterministic, tenant-scoped, and tamper-evident;
- outbound delivery has bounded retry, deduplication, redaction, and no secret leakage; and
- model unavailability remains an explicit coverage failure rather than closing a candidate safe.

### Phase 4 — converged AIDR response

Target: 6-8 weeks after Detection Engine v2

Objective: extend Denali's existing dual-admin resource-write architecture so evidence-backed
detections can drive bounded, reversible control through systems the customer already owns.

Deliverables:

1. Converge manual runtime response proposals with the existing exact grant, immutable preview and
   hash, two-admin review, once-only execution, reconciliation, and audit workflow. Do not create a
   third response store.
2. Add exact preconditions for tenant, execution, workload, identity, policy version, evidence
   freshness, coverage, target, action scope, and expected current state.
3. Initial reversible adapters:
   - OpenShell policy/session containment;
   - AWS AgentCore Policy or runtime control where supported;
   - OPA/Cedar decision or policy integration;
   - scoped temporary-credential revocation;
   - destination deny through an approved network backend; and
   - skill/tool quarantine in a supported registry or gateway.
4. Keep policy recommendation separate from provider mutation; add explicit expiry, verification,
   rollback, failure, and reconcile states.
5. Extend the existing investigation UI with blast-radius preview, evidence basis, missing
   evidence, affected executions, adapter result, verification, and rollback status.

Exit criteria:

- every mutation is admin-only, tenant-scoped, durable, idempotent, precondition-checked, and
  independently verified;
- expired or changed preconditions prevent execution;
- model-only evidence cannot authorize a response;
- rollback is tested for every reversible adapter;
- worker or API replacement cannot duplicate a response; and
- the Eiger golden path proves detect -> investigate -> approve -> contain -> verify -> rollback.

### Phase 5 — continuous detection validation

Target: 6-10 weeks after the first response adapters

Objective: prove that the customer's sensors, detections, investigation, and response path work,
not merely that controls are configured.

Deliverables:

1. A versioned attack-pack format with prerequisites, safety boundary, expected evidence,
   detection, severity, coverage, response simulation, cleanup, and immutable result.
2. Sandboxed adapters for PyRIT, Promptfoo, garak, Giskard, and AgentDojo.
3. Golden paths:
   - prompt injection -> private-data access -> new external destination;
   - repeated deny -> tool/process/path switching -> eventual success;
   - reviewed skill replaced or expanded before execution;
   - memory poisoning -> delayed action in a later session;
   - excessive IAM + approved tool -> unauthorized business effect;
   - telemetry interruption -> mutating action; and
   - delegated agent or spawned worker exceeds inherited authority.
4. A detection coverage score that distinguishes not tested, unsupported, incomplete, failed,
   passed, and contradicted.
5. Regression on policy, sensor, rule, reasoner, and response-adapter changes.

Exit criteria:

- every supported detection family has at least one safe positive and negative validation case;
- replay results identify evidence and response gaps rather than treating absence as success;
- tests cannot reach a production/customer destination or credential;
- false-positive, false-negative, latency, and coverage trends are visible by rule version; and
- customers can export a signed evidence package for a validation run.

### Phase 6 — multi-agent, memory, and customer-controlled data planes

Target: after the single-agent evidence and response loop is proven

Objective: cover the agentic risks least visible to conventional endpoint, cloud, or gateway
tools.

Deliverables:

- human-to-agent and agent-to-agent delegation lineage;
- spawned-agent identity and capability inheritance;
- inter-agent message metadata and trust-boundary crossings;
- shared memory source, write, retrieval, version, and poisoning evidence;
- coordinated low-and-slow and cascading-failure detections;
- business-process supervision packs with human-approved procedures;
- customer-VPC or customer-controlled data plane, regional residency, customer-managed keys, and
  metadata-only retention controls; and
- sensor health attestation for high-assurance environments.

Exit criteria:

- delegated authority is no broader than the approved parent/task boundary, or a detection states
  the exact excess;
- memory-derived actions identify the memory source/version or remain unresolved;
- cross-agent conclusions retain evidence from every involved tenant-owned execution;
- customer-controlled deployments preserve the same auth, tenancy, durability, migration, and
  coverage invariants as hosted Denali.

## The next 90 days

The highest-value sequence is:

| Order | Outcome | Why now |
| --- | --- | --- |
| 1 | Close Phase 0 and produce one safe, repeatable Eiger detection-to-investigation demo | Converts substantial existing code into trusted product proof and removes ambiguity about shipped state. |
| 2 | Ship hosted OpenShell and runtime-sensor ingestion with durable checkpoints, health, and automatic evaluation | Activates substantial merged parsing, provenance, coverage, and detection work instead of creating another schema. |
| 3 | Add bounded OTLP/Beacon ingestion to the same evidence gateway | Gains broad harness visibility without rebuilding collectors or making one proprietary gateway mandatory. |
| 4 | Deliver the first Graph v2 vertical slice: exact execution -> identity -> skill/tool -> credential -> destination -> effective policy | Compounds existing AgentCore/Foundry identity and differentiates Denali from prompt firewalls and static AISPM. |
| 5 | Prove one Tetragon-backed workload path, add detection dispositions/versioning, and prepare the first OpenShell response adapter | Establishes independent evidence and an operational SOC loop before live containment. |

The team should not start broad multi-agent, memory, customer-VPC, or numerous response adapters
until this sequence is accepted end-to-end.

## Product packaging

The underlying graph and evidence contract should remain one platform, exposed in three clear
customer outcomes:

1. **Denali Discover & Posture**
   - AI inventory, source-to-cloud lineage, identities, permissions, skills, MCP, policies,
     vulnerabilities, configuration findings, attack paths, and evidence coverage.
2. **Denali Detect & Investigate**
   - runtime identity, session/execution graph, deterministic and behavioral detections, causal
     timeline, contradictions, blast radius, casework, and SIEM/SOAR export.
3. **Denali Respond & Validate**
   - response recommendations and adapters, approval/rollback, golden attack paths, replay,
     detection coverage, and continuous assurance.

This packaging explains an AISPM-to-AIDR expansion without creating three separate truth models.

## Success metrics

### Evidence and identity

- exact identity resolution rate by provider and activity type;
- unresolved and ambiguous identity rate, with named missing source;
- percentage of displayed edges backed by immutable evidence;
- expected sensor coverage, reporting coverage, freshness, loss, and contradiction rate; and
- percentage of consequential actions attributable from source revision to observed effect.

### Detection quality

- precision by rule/version after analyst disposition;
- validated recall on versioned attack packs;
- deterministic candidate-to-detection conversion rate for behavioral reasoning;
- abstention/inconclusive rate and cause;
- mean time from observation to detection; and
- percentage of detections that name both evidence and missing evidence.

### Investigation and response

- mean time to explain and disposition;
- percentage of detections with exact blast radius;
- percentage with at least one safe response plan;
- approval-to-enforcement and enforcement-to-verification latency;
- response failure, stale-precondition, duplicate-suppression, and rollback success rates; and
- number of customer environments with a passing detect-to-rollback golden path.

### Product adoption

- active governed agents and consequential executions, not raw event volume alone;
- percentage of agents with exact source, deployment, identity, policy, and runtime coverage;
- time to first exact runtime detection;
- number of integrated sensor and response families actively reporting; and
- investigation and validation outcomes exported to existing security operations systems.

## Product principles and anti-goals

1. **Truth before breadth.** “Unknown” and “unsupported” are product states, not errors to hide.
2. **Evidence before model judgment.** Models explain or classify bounded evidence; they do not
   invent identity or authorize irreversible action.
3. **Independent corroboration.** Agent self-report is a claim until corroborated where possible.
4. **Metadata first.** Content collection requires a separately designed, explicit boundary.
5. **One graph, many controls.** Denali coordinates OpenShell, cloud policy, gateways, EDR, IAM,
   and network systems rather than replacing them all.
6. **Detection-first adoption.** Customers can observe and validate before enforcing.
7. **Reversible response.** Preconditions, approval, verification, rollback, and audit are part of
   the feature, not operational afterthoughts.
8. **No synthetic certainty.** Missing telemetry, ambiguous joins, and contradictory observations
   remain visible in the UI, API, export, and reasoner input.

## Decisions to revisit at each phase gate

- Whether Beacon's schema and license remain suitable for the supported harness set.
- Whether Tetragon alone covers the first Linux deployment profiles or Falco must launch beside it.
- Which OpenShell, AgentCore Policy, gateway, EDR, IAM, and network actions are both reversible and
  stable enough for supported response adapters.
- Whether customer demand justifies opt-in content verdicts before the metadata-only detection
  loop is mature.
- Whether graph scale and latency require a specialized projection after PostgreSQL-backed
  correctness and tenancy are proven. PostgreSQL remains the durable source of truth unless a
  reviewed architecture decision changes that boundary.
- Whether any business-process supervision capability can remain deterministic and reviewable
  enough to meet Denali's evidence contract.

## Bottom line

The market is crowded, heavily funded, and converging on agent inventory plus inline runtime
control. Denali wins by being the trusted cross-system record that those control points cannot be
individually: exact identity, complete provenance, explicit coverage, contradiction detection,
privacy-preserving behavioral reasoning, investigation, and safe response orchestration.

The immediate next build is not “more detections” or another graph in isolation. It is the Hosted
Runtime Evidence Gateway that continuously activates Denali's existing graph, importers, coverage,
detections, and casework. The strategic product outcome is Runtime Identity & Evidence Graph v2,
which makes every future sensor, investigation, validation, and response more credible.
