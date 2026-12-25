# TypeScript Lint Guide

Project standards for strict TypeScript and ESLint flat configuration.

## Compiler Settings

Enable `strict: true`, `noUncheckedIndexedAccess: true`, `exactOptionalPropertyTypes: true`, and `noImplicitOverride: true` in `tsconfig.json`.

## Lint Rules & Commands

- Run type-checking: `npx tsc --noEmit`
- Run linting: `npm run lint`
- Run formatting check: `npx prettier --check "src/**/*.ts"`

## Coding Practices

1. Avoid `any`; accept `unknown` at API boundaries and narrow with schema validators or type guards.
2. Add explicit return types on exported functions so public module contracts stay stable.
3. Prefer discriminated unions over optional property bags for mutually exclusive states.
4. Keep ESLint disable comments narrowly scoped to one line with a brief justification comment.
