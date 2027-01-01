# VetLock Go-To-Market (GTM) Strategy

**Status:** **DRAFT STRATEGY — NO EXTERNAL OUTREACH OR PUBLISHING WITHOUT MAINTAINER APPROVAL**

---

## 1. Motion: Open-Source Bottom-Up → Security-Led Design Partners

Because AI coding tools (Cursor, Claude Code, Codex, Copilot) are adopted bottom-up by developers before IT/Security catches up, VetLock's GTM starts with **developer trust and technical proof**, then converts security champions into enterprise governance pilots:

```mermaid
flowchart LR
    A["1. Public OSS Launch\n(GitHub + PyPI + HN + Blog)\nZero-friction offline CLI"] --> B["2. Organic Developer & AppSec Usage\n(CI SARIF + policy check + explain)"]
    B --> C["3. Discovery Interviews (20)\n(AppSec, CISOs, Platform Leads)"]
    C --> D["4. Design Partners (5)\n(Real IDE & MDM Staging Feedback)"]
    D --> E["5. Controlled Pilots (3)\n(Self-Hosted Fleet Governance MVP)"]
    E --> F["6. First Paying Customer\n(Validated Team/Enterprise Contract)"]
```

---

## 2. Primary Acquisition Channels (Organic, Evidence-Driven)

1. **GitHub & PyPI (`pip install vetlock` / `pipx install vetlock` once published):** Clean README, 5-minute quickstart, copy-paste GitHub Actions SARIF workflow (`examples/github-actions-vetlock.yml`), and clear `vetlock explain` UX.
2. **Original Empirical Security Research (High-Leverage Launch Story):**
   - Running VetLock's read-only Observatory & offline scanner ethically across public MCP catalogs (respecting `--opt-out-file`, transparent `User-Agent`, responsible disclosure) to publish concrete, reproducible findings on real-world MCP tool drift and skill supply-chain hygiene — *never fabricating numbers or exposing unpatched zero-days*.
3. **Technical Deep-Dive Writing (Hacker News, DevSecOps newsletters, LinkedIn, engineering blog):**
   - Focus on concrete engineering topics AppSec engineers care about: *Why we refused silent TOFU pinning*, *Cross-IDE policy compilation caveats across Claude Code/Copilot/Cursor*, *Why offline-first matters for AI security tools*, and *Catching Windows long-path & WDAC traps in Python security CLIs*.
4. **Community & Ecosystem Integration:**
   - GitHub Security / SARIF Code Scanning integration guide
   - Complementary guides showing VetLock alongside Docker MCP Gateway, IBM ContextForge, and Jamf/Intune MDM

---

## 3. Core Messaging Rules (Trust First)

- **Lead with verifiability, never hype:** Link directly to `docs/known-limitations.md`, `docs/threat-model.md`, and `docs/evaluation-governance.md`. Security engineers immediately trust tools that state their limits plainly.
- **Never overclaim:** No fabricated adoption counts, no unverified "99.9% detection accuracy" claims, no uncertified compliance badges.
- **Highlight the contrast cleanly without attacking competitors:** Emphasize **100% offline-by-default**, **Apache-2.0**, **cross-IDE policy compilation**, and **zero-source-code fleet inventory**.
