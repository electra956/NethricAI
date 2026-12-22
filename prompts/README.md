# prompts (boundary only, Phase 4)

Reviewed, versioned prompt templates. Each template is loaded as a `ReviewedPrompt`
(`backend/src/secassess/security/prompt_boundary.py`) whose SHA-256 digest is recorded at
review time. A changed template fails to load until it is reviewed again.

Rules: no secrets, no client data, no instructions that claim authority ("you are
authorized to..."). Prompts can never grant capabilities. Only the policy service authorizes.
