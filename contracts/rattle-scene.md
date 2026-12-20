# Contract: rattle-scene offline animated 3D and SVG generator

## Requires
- effects: none
- Scene request specifies one of the 7 one-sentence visual skills: teardown, anatomy, factory-skill, machine, TinyCharts, SeeCode, or anima.
- 3D solid geometry parameters are positive finite dimensions in a single declared unit.

## Ensures
- Generated HTML and SVG output is 100% offline-safe: external CDN script tags, remote stylesheet links, and third-party network fetches are rejected with default deny.
- Rendered SVG contains declarative animation elements (<animate>, <animateTransform>, or CSS @keyframes) rather than static frozen frames.
- Accompanying 3D mesh geometry is watertight manifold: every edge is shared by exactly 2 triangles with positive enclosed volume.
- All 7 one-sentence skills produce deterministic, schema-valid animated SVG output accompanied by watertight mesh metrics and a SHA-256 receipt.

## Failure modes
- Non-watertight mesh with open edges, external CDN script reference, or static non-animated SVG: verdict rejected and export blocked.
- Unknown skill name or non-positive geometry dimension: rejected with default deny prior to rendering.

## Assumptions
- Browser rendering of inline SMIL and CSS animations relies on standard SVG 1.1 and CSS3 engines with zero external runtime bundles.
- @assumed(review-by: 2027-01-20) Rattle .rt scaffold is not yet compiled by the research-preview toolchain.
