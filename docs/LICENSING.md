# Licensing FAQ — zemtik-core

zemtik-core v0.25.0+ is distributed under the **Business Source License 1.1 (BUSL-1.1)**.
This document answers the most common questions about what that means in practice.

See [`LICENSE`](../LICENSE) for the authoritative legal text and [`NOTICE`](../NOTICE)
for historical MIT version information.

---

## Q1: What does BUSL-1.1 mean for me if I was using zemtik-core under MIT?

Versions 0.1 through 0.24.0 remain MIT-licensed. If you cloned or forked
zemtik-core before v0.25.0, your use continues under MIT irrevocably.
BUSL-1.1 applies only to v0.25.0 and later.

---

## Q2: Can I still self-host zemtik-core in production?

Yes. The Additional Use Grant in [`LICENSE`](../LICENSE) explicitly permits use in
production for your own **internal business operations** without a Zemtik
commercial license.

"Internal business operations" means running zemtik-core to protect your own
LLM calls — for your own employees, services, or products. You are not offering
zemtik-core as a service to third parties.

---

## Q3: Can a system integrator deploy zemtik-core for my company?

Yes, provided your company holds a **valid Zemtik commercial subscription**
covering the features being deployed. The SI does not need a separate license —
your subscription covers it.

Zemtik publishes current subscription tiers and scope at **zemtik.com/pricing**.
The deploying SI is responsible for verifying that each end customer's active
subscription covers the features being deployed.

---

## Q4: What requires a commercial license?

Offering zemtik-core (or a product built on it) as a **service to third parties**
— where your customers are the end users of the zemtik-core functionality —
requires a commercial license.

Examples that require a commercial license:
- Offering "LATAM AI compliance powered by zemtik-core" as a managed SaaS
- Reselling zemtik-core deployments without a Zemtik subscription per end customer
- Embedding zemtik-core in a product sold to customers who do not hold their own
  Zemtik subscriptions

Contact **david@zemtik.com** for commercial license options.

---

## Q5: Will the license change again after four years?

The BUSL-1.1 includes a Change Date of **2030-05-25**. On that date, zemtik-core
v0.25.0 and all subsequent versions released before 2030-05-25 automatically
become available under the **Apache License 2.0** — no action required from you
or Zemtik.

---

## Q6: Why the change from MIT?

MIT was the right choice when the goal was maximum developer adoption with no
friction. As zemtik-core matures, the risk of a well-resourced competitor offering
the LATAM PII validation work as a competing managed service — without contributing
back — became concrete.

BUSL-1.1 preserves:
- **Source access** — DPOs can still read and audit all CURP/RFC validation logic
- **SI embedding rights** — with a commercial subscription per end customer
- **Self-hosted internal use** — free, no license required

It closes the SaaS fork loophole that MIT could not address.

---

## Q7: I'm a researcher or OSS contributor. Can I still contribute?

Yes. Contributions to the repo are welcome. By contributing, you agree your
contributions are licensed under the BUSL-1.1 terms of the project. A formal
CLA is not required for contributions from a single individual.

For questions about research use, academic licensing, or contributions involving
substantial independent work, contact **david@zemtik.com**.
