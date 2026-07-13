# Screenshots and media

This repository intentionally does not include fabricated product screenshots.
The SVGs under `docs/assets/` are original abstract artwork and contain no
Ghidra, NSA, upstream PseudoForge, or third-party logos.

## Requested screenshots

Real captures may be added later for:

1. The PseudoForge result provider in `simple` preview mode.
2. The `side_by_side` preview with original and cleaned pseudocode.
3. The rename review dialog before any change is applied.
4. A headless run showing the command and non-sensitive summary output.

Suggested filenames are `preview-simple.png`, `preview-side-by-side.png`,
`rename-review.png`, and `headless-summary.png` under `docs/images/`.

## Capture checklist

- Use a synthetic or freely redistributable test program, preferably the source
  in `testdata/pseudoforge_smoke.c`.
- Crop out usernames, project paths, machine names, license information, API
  keys, and unrelated programs.
- Do not show proprietary code or a binary whose license forbids publication.
- Record the Ghidra and extension versions in the image caption or pull request.
- Use native-resolution PNG where text must remain readable; do not upscale.
- Add concise alt text describing what the image demonstrates.
- Do not add fake terminal output, usage counters, stars, testimonials, or
  performance figures.

## Social preview

`docs/assets/pseudoforge-social.svg` is a 1280 by 640 source asset suitable for
export to PNG for GitHub's social preview setting. GitHub repository settings
must be changed manually by an owner; committing the asset does not publish it.

## Suggested GitHub topics

Repository owners may consider these factual discovery topics:

`ghidra`, `ghidra-extension`, `reverse-engineering`, `decompiler`, `pseudocode`,
`pcode`, `static-analysis`, `java`, `python`

Topics are repository metadata and must be added manually in GitHub. Avoid
topics that imply official upstream status or unsupported compatibility.
