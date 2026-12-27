# Release checklist

Use this checklist for a candidate release. A GitHub merge is not the same as a Hugging Face, Vercel, or Microsoft Store deployment.

## 1. Before merge

- [ ] Review the full PR diff, not only the summary.
- [ ] Confirm GitHub Actions is green for the latest PR commit.
- [ ] Run `ruff check .`, `mypy main.py modules scripts`, Python tests, and Node extension tests.
- [ ] Confirm `VERSION`, `extension/manifest.json`, and `extension/config.js` versions match.
- [ ] Test the unpacked extension in Edge.
- [ ] Test Gmail preview and download flows.
- [ ] Test WhatsApp Web attachment flows.
- [ ] Test clean, suspicious, spoofed, unsupported, large, and partial files.
- [ ] Verify PDF and image manual overrides are explicit, one-file actions and are absent for disallowed cases.
- [ ] Verify dashboard uploads against the current Hugging Face backend.
- [ ] Confirm documentation and privacy wording match current behavior.
- [ ] Confirm no secrets, private files, or real malware samples were committed.

## 2. Merge to main

1. Mark the draft PR ready for review only when the manual gates above are complete.
2. Review the Files changed tab and resolve comments.
3. Wait for required checks and reviews.
4. Use GitHub's Merge pull request action with the repository's preferred merge strategy.
5. Confirm the PR shows Merged and the changes are on main.

Do not merge while the PR is still a draft or while checks are pending/failed.

## 3. Deploy the backend

1. Deploy main.py, app.py, VERSION, requirements.txt, index.html, assets/, privacy.html, and modules/ to the Hugging Face Space.
2. Preserve the existing launcher configuration, model checkpoint, class mapping, and Space hardware settings. The checkpoint is not in Git.
3. Wait for the Space rebuild.
4. Verify GET /health, GET /docs, and real /api/analyze requests.
5. Confirm the reported version and response fields match the candidate source.

## 4. Deploy the dashboard

1. Confirm Vercel is linked to the intended repository and production branch.
2. Verify the latest production deployment.
3. Test dashboard uploads against the deployed backend.
4. Verify the privacy page and public links.

## 5. Publish the Edge extension

1. Download the Edge ZIP artifact from the successful GitHub Actions run.
2. Inspect the ZIP; manifest.json must be at the archive root.
3. Confirm the manifest version and permissions.
4. Upload the package to the existing Microsoft Partner Center listing.
5. Update release notes and review Store listing/privacy information.
6. Submit for certification and wait for Microsoft's decision.
7. After approval, install the Store version and run a final smoke test.

## Version tracking

Keep backend, dashboard, Edge source, and Store publication versions explicit. A source version is not a Store release until Microsoft has approved and published it.
