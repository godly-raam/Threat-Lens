# GitHub profile README setup

The special profile repository already exists: https://github.com/doog-listener/doog-listener.

Its README is now the live profile README. The custom artwork lives in that repository's assets folder:

- `assets/profile-hero.svg` — animated neon/circuit header.
- `assets/profile-tagline.svg` — animated rotating developer tagline.
- `assets/profile-footer.svg` — animated circuit footer.
- `README.md` — profile content, projects, toolkit and public activity widgets.

The profile README template in this repository mirrors the current live profile. If you update the profile later, update the template here too.

## Visual system

- Custom self-hosted SVG artwork provides the main visual identity and avoids relying on third-party hero generators.
- SVG animation includes a moving neon scan bar, pulsing circuit nodes, and rotating radar arcs.
- Skill Icons displays the toolkit.
- GitHub Readme Stats, Streak Stats, Activity Graph, and Profile Trophy provide optional public activity panels.
- All query-string ampersands in HTML image attributes are written as `&amp;` to avoid XML parsing errors in GitHub's image proxy.

Third-party activity widgets can be rate-limited or temporarily unavailable. The profile remains readable without them.
