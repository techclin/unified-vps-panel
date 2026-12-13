# Releasing a version

Versions are plain `X.Y.Z`, written in exactly one place in the code:
`SCRIPT_VERSION` in `install.sh`. `versions.json` on `main` is the release
manifest every installed server checks; an entry there is what makes a
version released, not a tag and not the code landing on `main`.

## Choosing the number

- **Patch** (`1.0.1`) — a bug fix.
- **Minor** (`1.1.0`) — a feature, or a new Ubuntu release supported.
- **Major** (`2.0.0`) — something breaking: state, ports, accounts or the
  way people connect changes in a way an update cannot just absorb.
- README-only or test-only changes get **no bump** and no manifest entry.

A version number is never reused and never moved. Once `versions.json`
names a commit for a version, that entry stays exactly as it is forever —
a mistake is fixed by releasing the next patch, not by editing history.

## The sequence

1. Bump `SCRIPT_VERSION` in `install.sh` and add the version to
   `CHANGELOG.md`. Refresh the component SHA-256 pins in `install.sh` for
   anything that changed.
2. Test: the local test suites, and a real install on a throwaway VPS.
   Say plainly what remains untested.
3. Push the **code commit** to `main`. Note its full 40-character commit.
4. Push a second, **manifest commit** that only adds the entry to
   `versions.json`:

   ```json
   {
     "version": "1.0.0",
     "commit": "<the code commit, 40 lowercase hex>",
     "installer_sha256": "<sha256 of install.sh at that commit>",
     "released": "YYYY-MM-DD",
     "state_version": 2
   }
   ```

   - `version` is plain `X.Y.Z`, no `v`.
   - `installer_sha256` is of the exact file at the code commit, not of
     your working copy: `git show <commit>:install.sh | sha256sum`.
   - `state_version` is `STATE_VERSION` in `manage.py` at that commit.
     Servers whose state is already newer refuse that installer plainly,
     so getting this wrong either blocks a good rollback or allows a bad
     one.
5. Optionally tag the code commit `vX.Y.Z`. The tag is a courtesy for
   humans; servers resolve the manifest's commit, so a moved or missing
   tag changes nothing. Never move a tag either.

Two commits on purpose: the manifest cannot name the commit it is part of,
and the installer hash must be of a commit that already exists. Between
the two pushes, servers simply see the previous manifest.

## The first release

`versions.json` starts empty because 1.0.0's code commit does not exist
until it is pushed. Push the versioning code, then add the 1.0.0 entry
exactly as above. Until then every server honestly reports that no
versions are released yet.
