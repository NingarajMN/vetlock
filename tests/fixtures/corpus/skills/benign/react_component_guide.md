# React Component Guide

Conventions for building accessible, maintainable React function components in TypeScript.

## Component Layout

- Define explicit prop interfaces above the component function and export only public types.
- Prefer composition over boolean-prop explosions; use `children` or render slots for complex regions.
- Derive computed values during render rather than duplicating state in `useEffect`.
- Reserve `useMemo` and `useCallback` for measured hot paths or referential equality passed to memoized children.

## Styling & Accessibility

- Use semantic HTML elements (`button`, `nav`, `main`, `dialog`) before reaching for `role` attributes.
- Ensure every interactive control has a visible focus state and accessible label (`aria-label` when icon-only).
- Co-locate unit tests using React Testing Library and query by role/label rather than CSS selectors.

```tsx
export interface StatusBadgeProps {
  label: string;
  tone: "neutral" | "success" | "warning";
}

export function StatusBadge({ label, tone }: StatusBadgeProps) {
  return <span className={`badge badge-${tone}`}>{label}</span>;
}
```
