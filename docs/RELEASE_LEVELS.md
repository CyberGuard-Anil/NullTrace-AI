# Release Levels

Four levels, each with explicit acceptance criteria. A level is claimed
only when every criterion is genuinely met and verifiable.

## Research Release — **MET**

For security research, education, and demos.
- [x] Broad-ish versioned probe corpus (v1.1 since 0.6.0) and depth profiles
- [x] Evidence-attributed findings; human-review gating
- [x] Deterministic offline test suite, ruff, strict mypy (counts in
      IMPLEMENTATION_STATUS.md)
- [x] Internal synthetic benchmark with no false positives/negatives
- [x] CLI + local dashboard + Demo Lab
- [x] Honest documentation of limitations

## Internal Production Release — **MET (local/trusted)**

For a single team running it on a trusted local/VPN host.
- [x] Authentication + RBAC + sessions
- [x] Audit logging of security events
- [x] Reproducible install (uv) and Docker image, container-smoke-tested
- [x] Professional reports (exec summary, methodology, scope, limits)
- [x] CI gates (tests, lint, types, benchmark, frontend build, docker)
- [x] First-run auth bootstrap; secrets never stored/returned/logged
- Constraint: bind to localhost / private network only.

## Professional Engagement Release — **NOT MET (gaps listed)**

For authorized client security engagements.
- [x] Multi-turn attack chains; repeated-sampling confidence model
- [x] Black-box-capable checks documented and separated from
      instrumented ones
- [ ] **Expanded probe corpus** validated against external vulnerable
      LLM apps with **measured** precision/recall (currently internal
      synthetic only)
- [ ] **Repeated sampling validated against real nondeterministic
      models** (implemented, not field-measured)
- [ ] **Real-system adapters** for the tool/authz/RAG/agent modules
      (beyond synthetic). 0.6.0 adds real adapters for the *chat* surface
      (OpenAI-compatible, Anthropic, any HTTP/JSON endpoint) with
      declared markers; tool execution, authorization and retrieval on a
      real system are still only testable through declared markers, and
      the tool-execution checks are skipped on HTTP targets
- [ ] **Live verification against hosted commercial providers** (0.6.0
      was run live only against local Ollama models)
- [ ] **Detector error rate on an independent labelled set** (only an
      in-sample figure exists)
- [x] Sign-in attempt limits, API request limits, Content-Security-Policy,
      two-step sign-in (0.7.0; in-process, see
      [ACCOUNT_SECURITY.md](ACCOUNT_SECURITY.md))
- [ ] **Session hardening** (token bound to nothing but its secrecy; kept
      in browser session storage) and limits that survive a restart or
      span several processes
- [ ] **Independent external security review** of the transport and web
      platform

## Enterprise Deployment Release — **NOT MET (gaps listed)**

For multi-tenant, internet-facing, SLA-backed deployment.
- [ ] PostgreSQL backend + migrations + load testing (a `backup` command
      exists since 0.7.0)
- [ ] SSO, self-service password reset (workspaces, per-workspace roles
      and two-step sign-in exist)
- [ ] Dependency-vulnerability scanning in CI; SBOM
- [ ] Horizontal scaling / background job durability
- [ ] Completed and remediated independent external review
- [ ] Operational runbooks, monitoring, incident response

## Current overall classification

**Internal Production Release (local/trusted).** 0.6.0 and 0.7.0 do not
change this classification: 0.6.0 makes real assistants testable, and
0.7.0 adds workspaces, encryption at rest, account protections and
service limits, but neither adds external validation or review. The
product meets the
Research and Internal Production criteria with verifiable evidence. It
does **not** yet meet Professional Engagement or Enterprise criteria;
the unchecked boxes above are the exact gates, each tracked in
IMPLEMENTATION_STATUS.md, KNOWN_LIMITATIONS.md, and
`SECURITY_REVIEW.md`.
