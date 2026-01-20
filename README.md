# Fintech Core

Financial services core API demonstrating Avarion AI governance.

## AI Governance

This repository uses Avarion to manage AI-assisted code generation:

- **Allowed zones**: `src/api/`, `src/services/`, `src/utils/`
- **Restricted zone**: `src/internal/` (security-critical encryption code)

## Quick Start

```bash
npm install
npm run dev
```

## Security Notice

The `src/internal/` directory contains security-critical code that is maintained
exclusively by the security team. AI-assisted modifications require explicit approval.
